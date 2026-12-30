import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build
import catalog
import fetch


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

    def test_release_gates_are_independent(self):
        self.inventory['pending'] = {'unknown': 'review required'}
        self.inventory['reviewed_lock'] = fetch.digest(fetch.ROOT/'sources.json')
        self.assertIn('unknown', catalog.audit(self.lock, self.inventory))
        self.inventory['pending'].clear()
        self.inventory['reviewed_lock'] = 'stale'
        self.assertTrue(catalog.audit(self.lock, self.inventory))

    def test_classify_every_upstream_credit_once(self):
        discovery = json.loads((fetch.ROOT/'discovery.json').read_text())
        catalog.check_credits(self.inventory, discovery)
        for label in ('New provider', discovery['credits'][0]):
            self.inventory['upstream_credits']['test'] = [label]
            with self.assertRaises(ValueError):
                catalog.check_credits(self.inventory, discovery)

    def test_release_reviews_require_current_reports(self):
        lock = {'library.whl': {'wheel': 'library'}, 'crate-test-src': {'crate': 'test'},
                'runtime-src': {}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertTrue(catalog.report_errors(lock, root))
            sbom = root/'sbom.json'
            sbom.write_text('{"bomFormat":"CycloneDX","components":[{"name":"test"}]}')
            report = dict(review_digest=catalog.review_digest(), sbom_sha256=fetch.digest(sbom),
                          packages={'library.whl': {}}, jars={'file.jar': {}}, unmapped_jars=[],
                          runtime_sources=['runtime-src'], wheel_binaries={'test.so': {}},
                          notice_files={'LICENSE': 'digest'}, missing_wheel_notices=[],
                          rea={'packages': {'test': 'test'}, 'attributions': {'file': 'digest'}},
                          binwalk={'packages': {'crate-test-src': {'archive_notices': [], 'supplements': ['LICENSE']}},
                                   'missing_notices': []})

            def validate(**changes):
                (root/'licensing.json').write_text(json.dumps(report | changes))
                return catalog.report_errors(lock, root)

            self.assertEqual(validate(), [])
            self.assertTrue(validate(review_digest='stale'))
            self.assertTrue(validate(packages={}))
            self.assertIn('Missing supplemental evidence for crate-test-src', validate(notice_files={'unrelated': 'digest'}))
            self.assertTrue(validate(unmapped_jars=['file.jar']))
            self.assertTrue(validate(missing_wheel_notices=['library.whl']))
            self.assertTrue(validate(binwalk=report['binwalk'] | {'missing_notices': ['test']}))
            sbom.write_text('{"bomFormat":"CycloneDX","components":[{"name":"changed"}]}')
            self.assertTrue(validate())

    def test_native_source_coverage(self):
        lock = {k: v for k, v in self.lock.items() if 'files' in v or v.get('source') != 'binutils'}
        self.assertTrue(any('missing source' in msg for msg in catalog.audit(lock, self.inventory)))

    def test_distribution_scope(self):
        catalog.check_scope(self.lock, self.inventory)
        for key, row in [('docker-cli-src', {}), ('chromium', {}), ('cutter', {}), ('jadx', {}),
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
            for overrides in [{}, {key: '/host tools/' + key for key in host}]:
                output = subprocess.check_output(['sh', str(app/'AppRun')], text=True,
                                                 env={'PATH': os.environ['PATH'], **overrides})
                settings = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
                self.assertEqual({k: settings[k] for k in host if k in settings}, overrides)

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
