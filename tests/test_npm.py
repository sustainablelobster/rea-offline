"""Test the optional Node runtime against a synthetic upstream lock."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import npm


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        def package(name, version, **deps):
            return dict(resolved=f'https://registry.npmjs.org/{name}/-/{name}.tgz',
                        license='MIT', version=version, dependencies=deps, integrity='sha512-test')

        self.packages = {
            '': {'optionalDependencies': {'frida': '1.2.3'}},
            'node_modules/frida': package('frida', '1.2.3', minimatch='^10', **{'prebuild-install': '*'}),
            'node_modules/minimatch': package('minimatch', '11.1.0', helper='*'),
            'node_modules/helper': package('helper', '1'),
            'node_modules/unrelated': package('unrelated', '1'),
        }

    def pins(self):
        with patch.object(npm, 'data', return_value=json.dumps(dict(packages=self.packages))):
            return npm.runtime(None)

    def test_preserves_lock_overrides_and_skips_installer(self):
        pins = self.pins()
        self.assertEqual(set(pins), {'frida', 'npm-minimatch', 'npm-helper'})
        self.assertEqual(pins['npm-minimatch']['version'], '11.1.0')
        self.assertFalse(npm.runtime_file('package/install.js'))
        self.assertTrue(npm.runtime_file('package/build/src/frida.js'))

    def test_rejects_mismatch_or_ambiguous_install(self):
        for change in ({'version': '1.2.4'}, {'resolved': 'file:///tmp/package'},
                       {'dependencies': {'../outside': '*'}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                with patch.dict(self.packages['node_modules/frida'], change):
                    self.pins()
        self.packages['node_modules/frida/node_modules/minimatch'] = {}
        with self.assertRaisesRegex(ValueError, 'Nested'):
            self.pins()

    def test_checks_upstream_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'archive'
            path.write_bytes(b'published')
            integrity = base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode()
            pin = dict(integrity='sha512-'+integrity)
            npm.verify(path, pin)
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'integrity'):
                npm.verify(path, pin)
