import base64
from contextlib import redirect_stdout
import io
import hashlib
import json
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import fetch
import notices
import providers
import refresh_android
import refresh_frozen


def archive(files):
    data = BytesIO()
    with ZipFile(data, 'w') as jar:
        for name, raw in files.items():
            jar.writestr(name, raw)
    return data.getvalue()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RefreshTests(unittest.TestCase):
    def test_snapshot_fallback_and_integrity(self):
        url = fetch.UBUNTU+'pool/demo.deb'
        pin = dict(url=url, sha256=sha(b'good'))
        urls = []

        def curl(cmd):
            urls.append(cmd[-1])
            Path(cmd[-2]).write_bytes(b'good')
            return subprocess.CompletedProcess(cmd, 0 if cmd[-1].startswith('https://snapshot.ubuntu.com/') else 22)

        with tempfile.TemporaryDirectory() as d, patch.object(fetch.subprocess, 'run', side_effect=curl):
            cache = Path(d)
            fetch.check('demo', pin, cache, False)
            self.assertEqual(urls[0], url)
            self.assertRegex(urls[1], r'^https://snapshot\.ubuntu\.com/ubuntu/\d{8}T\d{6}Z/pool/demo.deb$')
            with self.assertRaisesRegex(ValueError, 'wrong hash'):
                fetch.check('demo', pin | {'sha256': '0'*64}, cache, False)
            self.assertEqual((cache/'demo').read_bytes(), b'good')
            with self.assertRaises(subprocess.CalledProcessError):
                fetch.check('other', pin | {'url': 'https://other.invalid/demo'}, cache, False)
        self.assertEqual(list(fetch.mirrors('https://other.invalid/')), ['https://other.invalid/'])

    def test_maven_shared_and_obsolete_versions(self):
        lock = {'maven-a-1': dict(maven='example:a:1', license='MIT'),
                'maven-b-1': dict(maven='example:b:1', license='MIT'), 'maven-b-1-headers': {}}
        jar = archive({'META-INF/maven/example/a/pom.properties': b'groupId=example\nartifactId=a\nversion=2',
                       'META-INF/LICENSE': b'notice'})
        refresh_android.refresh_maven(lock, {'example:a:1', 'example:a:2'}, lambda url: jar)
        self.assertEqual(set(lock), {'maven-a-1', 'maven-a-2'})
        self.assertEqual(lock['maven-a-2']['sha256'], sha(jar))
        with self.assertRaisesRegex(ValueError, 'Unexpected Maven reference'):
            refresh_android.refresh_maven(lock, {'example:a:3'}, lambda url: jar)
        with self.assertRaisesRegex(ValueError, 'Review Maven notices'):
            refresh_android.refresh_maven(lock, {'unknown:b:1'}, lambda url: jar)

    def test_android_build_branches_and_host_libraries(self):
        for version in ('16', '17'):
            lock = {'aapt2-linux-clang-notice': dict(notice_format='gitiles',
                                                    url=f'https://test/android-{version}.0.0_r1/LICENSE')}
            libs = set(notices.AAPT2) - {'libc++_static'}
            target = ''
            if version == '17':
                libs -= {'libprotobuf-cpp-full', 'liblog'}
                libs |= {'libprotobuf-cpp-lite', 'android.content.res.flags-aconfig-cc-host-ro'}
                target = 'target: {host: { static_libs: ["liblog"], }, android: {static_libs: ["device"]}}'
            guide = f" * aapt2 - `android-{version}-release`"
            bp = ('name: "aapt2_defaults",\n' + target + '\n    static_libs: ' + json.dumps(sorted(libs))
                  + ',\n    stl: "libc++_static"\n}\nname: "aapt2",\n    static_executable: true,\n}')
            notices.validate_aapt2(bp, guide, lock)
            for bad in (bp.replace('libpng', 'libother'), bp.replace('true', 'false')):
                with self.assertRaises(ValueError):
                    notices.validate_aapt2(bad, guide, lock)
            with self.assertRaises(ValueError):
                notices.validate_aapt2(bp, guide.replace(version, '18'), lock)

    def test_wheel_matches_exact_embedded_members(self):
        raw = archive({'demo/new.so': b'binary', 'demo-2.dist-info/METADATA': b'Name: demo\nVersion: 2\n',
                       'demo-2.dist-info/licenses/LICENSE': b'notice'})
        ref = dict(url='https://files.pythonhosted.org/packages/demo-manylinux_x86_64.whl', hash='sha256:'+sha(raw))
        package = dict(name='demo', version='2', wheels=[ref])
        previous = dict(url='old', license='MIT', members={'demo/old.so': 'obsolete'})
        native = {'demo/new.so': sha(b'binary')}
        row = refresh_frozen.wheel_pin(package, previous, native, {}, lambda u: raw)
        self.assertEqual(row['members'], native)
        with self.assertRaisesRegex(ValueError, 'No matching'):
            refresh_frozen.wheel_pin(package, previous, {}, {}, lambda u: raw)
        with self.assertRaisesRegex(ValueError, 'checksum'):
            refresh_frozen.wheel_pin(package, previous, native, {}, lambda u: b'changed')

    def test_local_speedups_require_record(self):
        encoded = base64.urlsafe_b64encode(hashlib.sha256(b'ext').digest()).decode().rstrip('=')
        record = f'module.so,sha256={encoded},3\n'.encode()
        files = {'module.so': b'ext', 'RECORD': record}
        self.assertEqual(refresh_frozen.local_extensions(files, 'RECORD', 'module.so'), {'module.so': sha(b'ext')})
        with self.assertRaisesRegex(ValueError, 'RECORD'):
            refresh_frozen.local_extensions(files | {'module.so': b'diff'}, 'RECORD', 'module.so')

    def test_remove_only_unshared_rust_references(self):
        lock = {'reference-old-1.0': dict(mitmdump_only=True, reference='old-1.0'),
                'reference-shared-1.0': dict(reference='shared-1.0', sha256='known')}
        refresh_frozen.refresh_references(lock, {}, None)
        self.assertEqual(list(lock), ['reference-shared-1.0'])
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            refresh_frozen.refresh_references(lock, {('shared', '1.0'): 'new'}, None)
        with self.assertRaisesRegex(ValueError, 'Wrong crate hash'):
            refresh_frozen.refresh_references(lock, {('new', '1.0'): 'bad'}, lambda url: b'other')

    def test_hold_failed_provider_without_partial_changes(self):
        def resolve(name, item, tag, lock, components):
            lock[name]['url'] = 'new'
            if name == 'apktool':
                components[0]['version'] = 'stale'
                lock['unexpected'] = {}
                raise ValueError('unmapped dependency')

        with tempfile.TemporaryDirectory() as folder, patch.object(providers, 'resolve', side_effect=resolve):
            root = Path(folder)
            (root/'packaging').mkdir()
            names = ['apktool', 'mitmdump', 'node', 'yr']
            tools = {k: {'version': '1.0.0'} for k in [*names, 'rea']}
            rules = {k: {'requires': '^1.0.0'} for k in names if k != 'yr'}
            for file, obj in [('inventory', {'tools': tools}), ('discovery', {'compatibility': rules}),
                              ('sources', {k: {'url': 'old'} for k in names}),
                              ('providers', {k: '1.1.0' for k in names}),
                              ('packaging/components', [{'version': 'old'}])]:
                (root/(file+'.json')).write_text(json.dumps(obj))
            with redirect_stdout(io.StringIO()):
                held = providers.propose(root)
            self.assertEqual(len(held), 1)
            self.assertIn('unmapped dependency', held[0])
            self.assertEqual(json.loads((root/'packaging/components.json').read_text())[0]['version'], 'old')
            pins = json.loads((root/'sources.json').read_text())
            self.assertEqual(pins, {k: {'url': 'old' if k == 'apktool' else 'new'} for k in names})
            versions = json.loads((root/'inventory.json').read_text())['tools']
            self.assertEqual(versions['apktool']['version'], '1.0.0')
            self.assertEqual(versions['mitmdump']['version'], '1.1.0')

            # A failed release feed must not advance from an old observation.
            with redirect_stdout(io.StringIO()):
                held = providers.propose(root, {k: {'error': 'timeout'} for k in names})
            self.assertEqual(len(held), len(names))
            self.assertEqual(json.loads((root/'providers.json').read_text()), {k: '1.1.0' for k in names})
            self.assertEqual(json.loads((root/'sources.json').read_text()), pins)
