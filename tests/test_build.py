import json
from pathlib import Path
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

    def test_native_source_coverage(self):
        lock = {k: v for k, v in self.lock.items() if 'files' in v or v.get('source') != 'binutils'}
        self.assertTrue(any('missing source' in msg for msg in catalog.audit(lock, self.inventory)))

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
