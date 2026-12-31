from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import android
import build
import evidence
import catalog
import component_licenses
import fetch
import frozen
import managed
import notices
import providers
import update


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads((fetch.ROOT / 'sources.json').read_text())
        self.inventory = json.loads((fetch.ROOT / 'inventory.json').read_text())

    def test_inputs_are_pinned(self):
        errors = catalog.audit(self.lock, self.inventory)
        self.assertFalse([e for e in errors if e.startswith(('invalid', 'missing', 'incomplete'))])
        for name in self.lock:
            self.assertEqual(Path(name).name, name)
        self.assertEqual(self.lock['jadx-mcp']['sha256'],
                         '4b9a01c23845c123c217840182d2b5f2c26a7ca20dec3d08810b310fc80a2372')

    def test_original_notice_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp)/'raw', Path(tmp)/'notice'
            source.write_bytes(b'bGljZW5zZQo=')
            pin = dict(notice_format='gitiles', sha256=fetch.digest(source),
                       payload_sha256=hashlib.sha256(b'license\n').hexdigest())
            notices.install_text(source, dest, pin)
            self.assertEqual(dest.read_bytes(), b'license\n')
            with self.assertRaises(ValueError):
                notices.install_text(source, dest, pin | {'payload_sha256': '0'*64})
            source.write_bytes(b'/* The author disclaims copyright. */\nint main();')
            header = b'/* The author disclaims copyright. */\n'
            notices.install_text(source, dest, dict(
                notice_format='header', sha256=fetch.digest(source),
                payload_sha256=hashlib.sha256(header).hexdigest()))
            self.assertEqual(dest.read_bytes(), header)

    def test_notice_coverage_includes_supplements(self):
        files = {'legal/notices/'+name: pin.get('payload_sha256', pin['sha256'])
                 for name, pin in self.lock.items() if name.endswith(('-notice', '-license'))}
        files['legal/notices/lzma-build.json'] = fetch.digest(fetch.ROOT/'packaging/lzma-build.json')
        for name in notices.WHEEL_LOCKS:
            files['legal/notices/'+name+'-wheel.lock'] = '1'*64
        notices.check(self.lock, files)
        for name in ('aapt2-system-core-libutils-notice', 'frida-deps-notice', 'frida-ref-v8-LICENSE-notice',
                     'reference-oxc-license', 'reference-ascii_tree-0.1.1-license',
                     'kuna-cargo-notice', 'lzma-build.json', 'lzallright-wheel.lock'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                notices.check(self.lock, files | {'legal/notices/'+name: ''})

    def test_cargo_evidence_rejects_unreviewed_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/'legal/notices'
            folder.mkdir(parents=True)
            for key in ('kuna', 'wakaru', 'yr'):
                (folder/(key+'-cargo-notice')).write_text('package = []')
            for key in notices.WHEEL_LOCKS:
                (folder/(key+'-wheel.lock')).write_text('package = []')
            lzma = fetch.ROOT/'packaging/lzma-build.json'
            shutil.copyfile(lzma, folder/'lzma-build.json')
            items = list(notices.build_manifests(Path(tmp), self.lock))
            self.assertEqual(len(items), 48)
            with self.assertRaisesRegex(ValueError, 'LZMA'):
                list(notices.build_manifests(Path(tmp), self.lock | {'lzma': {'sha256': '0'*64}}))
            (folder/'wakaru-cargo-notice').write_text(
                '[[package]]\nname="new"\nversion="1.0.0"\nsource="git+https://example.org/unknown"')
            with self.assertRaisesRegex(ValueError, 'Unreviewed Cargo'):
                list(notices.build_manifests(Path(tmp), self.lock))

    def test_release_gates_are_independent(self):
        self.inventory['pending'] = {'unknown': 'review required'}
        self.inventory['reviewed_lock'] = fetch.digest(fetch.ROOT/'sources.json')
        self.assertIn('unknown', catalog.audit(self.lock, self.inventory))
        self.inventory['pending'].clear()
        self.inventory['reviewed_lock'] = 'stale'
        self.assertTrue(catalog.audit(self.lock, self.inventory))

    def test_candidate_decisions_are_required_and_consistent(self):
        self.assertEqual(set(self.inventory['decisions']), catalog.CANDIDATES)
        approved = self.inventory | {'reviewed_lock': catalog.review_digest(), 'pending': {}}
        self.assertEqual(catalog.audit(self.lock, approved), [])
        for name in catalog.CANDIDATES:
            with self.subTest(candidate=name):
                other = dict(approved['decisions'])
                row = other.pop(name)
                missing = approved | {'decisions': other}
                self.assertTrue(catalog.audit(self.lock, missing))
                self.assertEqual(catalog.audit(self.lock, missing | {'pending': {name: 'review'}}), [name])
                for bad in ({'reason': ''}, {'evidence': []}, {'license': ''}, {'decision': 'bundled'}):
                    broken = approved | {'decisions': other | {name: row | bad}}
                    self.assertTrue(catalog.audit(self.lock, broken))
                duplicate = approved | {'pending': {name: 'review'}}
                self.assertIn(f'Conflicting review for {name}', catalog.audit(self.lock, duplicate))

    def test_native_files_follow_package_mapping(self):
        key = 'adb.deb'
        pkg = self.lock[key]
        row = dict(input=key, member='usr/'+pkg['files']['adb'], sha256='0'*64)
        evidence.check_native({key: pkg}, {'native/bin/adb': row})
        for change in ({'input': 'wrong'}, {'member': 'wrong'}, {'sha256': ''}):
            with self.assertRaises(ValueError):
                evidence.check_native({key: pkg}, {'native/bin/adb': row | change})

    def test_frozen_archive_member_integrity(self):
        raw = b'test member'
        data = zlib.compress(raw)
        name = b'example.so\0'
        record = struct.pack('!IIIIBc', 18+len(name), 0, len(data), len(raw), 1, b'b') + name

        def bundle(payload, index):
            cookie = struct.pack('!8sIIII64s', b'MEI\014\013\012\013\016', len(payload)+len(index)+88,
                                 len(payload), len(index), 315, b'libpython3.15.so.1.0')
            return b'executable'+payload+index+cookie+b'trailing ELF data'

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'binary'
            path.write_bytes(bundle(data, record))
            self.assertEqual(frozen.native_members(path), {'example.so': hashlib.sha256(raw).hexdigest()})
            for bad in (bundle(data, record*2), bundle(data[:-1], record), bundle(data, b'\0'*18), b''):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    frozen.native_members(path)

    def test_maven_coordinates_require_consistent_identity(self):
        with tempfile.TemporaryDirectory() as folder, ZipFile(Path(folder)/'test.jar', 'w') as jar:
            raw = b'# generated\r\nversion=1\r\ngroupId=com.example\r\nartifactId=dep\r\n'
            jar.writestr('META-INF/maven/com.example/dep/pom.properties', raw)
            self.assertEqual(set(android.coordinates(jar)), {'com.example:dep:1'})
            jar.writestr('META-INF/maven/com.example/other/pom.properties', raw)
            with self.assertRaises(ValueError):
                android.coordinates(jar)

    def test_maven_placeholder_is_not_installed_code(self):
        self.assertEqual(list(android.components({}, {android.EMPTY: {}})), [])
        row = dict(input='library', notices={'LICENSE': 'sha'}, parents={'apktool.jar': 'sha'})
        lock = {'library': dict(license='MIT', maven='example:library:1'), 'apktool': {'resources': {}}}
        packages = {'example:library:1': row}
        data = dict(android=dict(packages=packages, resources={}), notice_files={'LICENSE': 'sha'})
        sbom = dict(components=list(android.components(lock, packages)))
        android.check(lock, data, sbom)
        for incomplete in ({'notice_files': {}}, {'android': dict(packages={}, resources={})}):
            with self.assertRaises(ValueError):
                android.check(lock, data | incomplete, sbom)
        with self.assertRaises(ValueError):
            android.check(lock, data, {'components': []})

    def test_refresh_preserves_open_reviews(self):
        def next_patch(tool):
            major, minor, point = self.inventory['tools'][tool]['version'].split('.')
            return f'{major}.{minor}.{int(point)+1}'

        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            project = Path(folder)
            for filename in ('inventory.json', 'sources.json'):
                # The Nix store is read-only. The updater writes to its temporary checkout.
                shutil.copyfile(fetch.ROOT/filename, project/filename)
            new_rea = next_patch('rea')
            node = self.inventory['tools']['node']['version'].encode()
            with (patch.object(update, 'release', return_value=(new_rea, {})),
                  patch.object(update, 'data', return_value=node),
                  patch.object(update, 'discover', return_value={})):
                update.update(project, new_rea)
            updated = json.loads((project/'inventory.json').read_text())
            self.assertEqual(updated['pending'], self.inventory['pending'])
            observed = {k: self.inventory['tools'][k]['version'] for k in ('node', 'yr', 'apktool', 'mitmdump')}
            observed['mitmdump'] = next_patch('mitmdump')
            (project/'providers.json').write_text(json.dumps(observed))
            with patch.object(providers, 'get', return_value=b'updated provider'):
                providers.propose(project)
            refreshed = json.loads((project/'inventory.json').read_text())
            self.assertEqual(refreshed['tools']['rea']['version'], new_rea)
            self.assertEqual(refreshed['tools']['mitmdump']['version'], observed['mitmdump'])
            for key in ('pending', 'decisions', 'reviewed_components', 'external', 'verification_tools', 'upstream_credits'):
                self.assertEqual(refreshed[key], self.inventory[key])
            self.assertEqual(refreshed.get('reviewed_lock'), self.inventory.get('reviewed_lock'))

    def test_yr_refresh_hashes_only_build_materials_for_payload(self):
        def pin(version, fixture):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w') as archive:
                for name, raw in [('Cargo.lock', version), ('lib/tests/testdata/input', fixture)]:
                    member = tarfile.TarInfo('yr/'+name)
                    member.size = len(raw)
                    archive.addfile(member, io.BytesIO(raw))
            with patch.object(providers, 'get', return_value=buffer.getvalue()):
                return providers.pin_yr_source('https://example.org/yr')

        first = pin(b'v1', b'foo')
        second = pin(b'v1', b'bar')
        self.assertNotEqual(first['sha256'], second['sha256'])
        self.assertEqual(first['payload_sha256'], second['payload_sha256'])
        self.assertNotEqual(first['payload_sha256'], pin(b'v2', b'bar')['payload_sha256'])

    def test_classify_every_upstream_credit_once(self):
        discovery = json.loads((fetch.ROOT/'discovery.json').read_text())
        catalog.check_credits(self.inventory, discovery)
        for label in ('New provider', discovery['credits'][0]):
            self.inventory['upstream_credits']['test'] = [label]
            with self.assertRaises(ValueError):
                catalog.check_credits(self.inventory, discovery)

    def test_release_reviews_require_current_reports(self):
        lock = {'library.whl': {'wheel': 'library'}, 'crate-test-src': {'crate': 'test'},
                'runtime-src': {}, 'example.nupkg': {'nuget': 'Example/1'}}
        records = {name+'/1': dict(name=name, kind='project', input='ilspycmd', files={name+'.dll': 'sha'},
                                   notices={'LICENSE': 'digest'}, dependencies=[])
                   for name in managed.PROJECTS | {'Example'}}
        records['Example/1'].update(kind='package', input='example.nupkg')
        components = [{'name': row['name'], 'bom-ref': 'ilspy:'+key, 'licenses': component_licenses.names(['MIT'])}
                      for key, row in records.items()]
        graph = [{'ref': c['bom-ref'], 'dependsOn': []} for c in components]
        bom = dict(bomFormat='CycloneDX', components=components, dependencies=graph)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertTrue(catalog.report_errors(lock, root))
            sbom = root/'sbom.json'
            sbom.write_text(json.dumps(bom))
            report = dict(review_digest=catalog.review_digest(), sbom_sha256=fetch.digest(sbom),
                          packages={'library.whl': {'sources': ['lib-src']}}, jars={'file.jar': {}}, unmapped_jars=[],
                          runtime_sources=['runtime-src'], wheel_binaries={'test.so': {'wheel': 'library.whl'}},
                          wheel_sources={'library.whl': {'lib-src': {}}}, ilspy=records,
                          jdk_modules={'test': ['LICENSE']}, dotnet={'files': {'test.dll': 'sha'}, 'notices': {'file': 'sha'}},
                          notice_files={'LICENSE': 'digest'}, missing_wheel_notices=[],
                          rea={'packages': {'test': 'test'}, 'licenses': {'test': 'MIT'}, 'attributions': {'file': 'digest'}},
                          binwalk={'packages': {'crate-test-src': {'archive_notices': [], 'supplements': ['LICENSE']}},
                                   'missing_notices': []})

            def validate(**changes):
                (root/'licensing.json').write_text(json.dumps(report | changes))
                return catalog.report_errors(lock, root)

            self.assertEqual(validate(), [])
            self.assertTrue(validate(review_digest='stale'))
            self.assertTrue(validate(packages={}))
            self.assertIn('Missing supplemental evidence for crate-test-src', validate(binwalk={
                'packages': {'crate-test-src': {'archive_notices': [], 'supplements': ['absent']}}, 'missing_notices': []}))
            self.assertTrue(validate(unmapped_jars=['file.jar']))
            self.assertTrue(validate(missing_wheel_notices=['library.whl']))
            self.assertTrue(validate(binwalk=report['binwalk'] | {'missing_notices': ['test']}))
            for key in ('wheel_sources', 'ilspy', 'jdk_modules', 'notice_files'):
                with self.subTest(key=key):
                    self.assertTrue(validate(**{key: {}}))
            self.assertTrue(validate(notice_files={'LICENSE': 'changed'}))
            self.assertTrue(validate(rea=report['rea'] | {'licenses': {}}))
            for bad_bom in (bom | {'dependencies': graph[1:]},
                            bom | {'components': [components[0] | {'licenses': []}, *components[1:]]}):
                sbom.write_text(json.dumps(bad_bom))
                self.assertTrue(validate(sbom_sha256=fetch.digest(sbom)))
            sbom.write_text('{"bomFormat":"CycloneDX","components":[{"name":"changed"}]}')
            self.assertTrue(validate())

    def test_license_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            notice = root/'example'
            notice.write_text('License: MIT\n\nLicense: GPL-2+\nLicense: MIT\n')
            self.assertEqual(component_licenses.native(notice)[0], ['GPL-2+', 'MIT'])
            notice.rename(root/'base-files')
            with self.assertRaisesRegex(ValueError, 'changed native notice'):
                component_licenses.native(root/'base-files')
            path = 'ghidra/GPL/DMG/LICENSE.txt'
            (root/path).parent.mkdir(parents=True)
            (root/path).write_text('GPL 3:\n\ndata/lib/a.jar\n\nLGPL 2.1:\n\ndata/lib/b.jar\n')
            record = {'parent_evidence': {path: 'digest'}}
            self.assertEqual(component_licenses.ghidra(root, root/'b.jar', record)[0], 'LGPL 2.1')
            with self.assertRaisesRegex(ValueError, 'Review DMG'):
                component_licenses.ghidra(root, root/'other.jar', record)
            with self.assertRaisesRegex(ValueError, 'undeclared npm'):
                component_licenses.npm({'name': 'commander', 'version': '2.0.0'}, 'MIT')
            with self.assertRaisesRegex(ValueError, 'missing wheel'):
                component_licenses.wheel('mdurl', 'See wheel metadata', [])

    def test_nuget_runtime_and_notice_match(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            app = root/'app'
            (app/'ilspy').mkdir(parents=True)
            identity = 'Example/1'
            target = {identity: {'runtime': {'lib/Example.dll': {}}}}
            manifest = dict(runtimeTarget={'name': 'net'}, targets={'net': target},
                            libraries={identity: {'sha512': 'recorded'}})
            (app/'ilspy/ilspycmd.deps.json').write_text(json.dumps(manifest))
            dll = app/'ilspy/Example.dll'
            dll.write_bytes(b'original')
            key = 'example.nupkg'
            lock = {key: dict(nuget=identity, content_hash='wrong')}
            with ZipFile(root/key, 'w') as z:
                z.writestr('lib/Example.dll', b'original')
                z.writestr('Example.nuspec', '<package/>')
                z.writestr('LICENSE', 'original notice')
            with self.assertRaisesRegex(ValueError, 'content hash'):
                managed.install_notices(app, lock, root)
            lock[key]['content_hash'] = 'recorded'
            managed.install_notices(app, lock, root)
            notices = app/'legal/notices/nuget'/key
            self.assertEqual({p.name for p in notices.iterdir()}, {'LICENSE', 'package.nuspec'})
            self.assertEqual((notices/'LICENSE').read_text(), 'original notice')
            shutil.rmtree(notices)
            dll.write_bytes(b'substituted')
            with self.assertRaisesRegex(ValueError, 'asset differs'):
                managed.install_notices(app, lock, root)

    def test_native_source_coverage(self):
        lock = {k: v for k, v in self.lock.items() if 'files' in v or v.get('source') != 'binutils'}
        self.assertTrue(any('missing source' in msg for msg in catalog.audit(lock, self.inventory)))

    def test_distribution_scope(self):
        catalog.check_scope(self.lock, self.inventory)
        for key, row in [('docker-cli-src', {}), ('chromium', {}), ('cutter', {}), ('jadx', {}), ('frida', {}),
                         ('extra.deb', {'files': {'mke2fs': 'sbin/mke2fs'}}),
                         ('extra.whl', {'environment': 'agent'}),
                         ('unused.tar.gz', {'sdist': 'unused', 'version': '1'})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                catalog.check_scope(self.lock | {key: row}, self.inventory)
        commands = {name for entry in self.lock.values() for name in entry.get('files', {})}
        self.assertTrue({'ps', 'prlimit', 'debugfs', 'yara'} <= commands)
        self.assertTrue({'yr', 'jadx-mcp', 'jadx-core-license', 'jdk-src'} <= self.lock.keys())

    def test_host_integrations_have_no_defaults_and_preserve_overrides(self):
        discovery = json.loads((fetch.ROOT/'discovery.json').read_text())
        host = set(discovery['host_settings'])
        verification = set(discovery['verification_settings'])
        self.assertEqual(verification, {'REA_DTC_PATH', 'REA_FIRMWARE_MKE2FS_COMMAND'})
        self.assertEqual(set(self.inventory['verification_tools']), {'dtc', 'mke2fs'})
        self.assertTrue(verification.isdisjoint(host | set(discovery['bundled_settings']) | set(discovery['settings'])))
        self.assertTrue({'REA_DOCKER_COMMAND', 'REA_BROWSER_EXECUTABLE', 'REA_CUTTER_BRIDGE_DIR',
                         'REA_AGENT_ENV_COMMAND', 'REA_BUILD_COMPUTER_REA_ARCHIVE', 'REA_PWNDBG_GDB',
                         'REA_PWNDBG_VENV_PATH', 'REA_PWNTOOLS_PYTHON', 'REA_IDA_MCP_CONFIG'} <= host)
        self.assertTrue({'REA_JADX_MCP_JAR', 'REA_WABT_BIN_DIRECTORY'} <= set(discovery['bundled_settings']))
        with tempfile.TemporaryDirectory() as folder:
            app = Path(folder)
            shutil.copy(fetch.ROOT/'packaging/AppRun', app)
            node = app/'node/bin/node'
            node.parent.mkdir(parents=True)
            node.write_text('#!/bin/sh\nenv\n')
            node.chmod(0o755)
            for overrides in [{}, {key: '/host tools/' + key for key in host | verification}]:
                output = subprocess.check_output(['sh', str(app/'AppRun')], text=True,
                                                 env={'PATH': os.environ['PATH'], **overrides})
                settings = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
                self.assertEqual({k: settings[k] for k in host | verification if k in settings}, overrides)

    def test_reject_bad_cache(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            (cache/'rea').write_bytes(b'corrupt')
            for name in ['rea', 'node', '../outside']:
                with self.assertRaises(ValueError):
                    fetch.check(name, self.lock['rea'], cache, True)

    def test_registration_anchors_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                build.patch_rea(Path(folder))

    def test_no_appimage_dependency_on_nix(self):
        for name in ['native', 'AppRun']:
            text = (fetch.ROOT / 'packaging' / name).read_text()
            self.assertTrue(text.startswith('#!/bin/sh\n'))
            self.assertNotIn('/nix/', text)
            self.assertNotIn('npx ', text)


if __name__ == '__main__':
    unittest.main()
