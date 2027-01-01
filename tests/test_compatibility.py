"""Exercise REA admission and atomic updates without contacting any upstream service."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import compatibility
import providers


class Requirements(unittest.TestCase):
    def test_stable_ranges(self):
        engines = '^22.23.4 || ^24.22.1 || >=26.12.1'
        for version in ['22.23.4', '24.24.0', '26.12.1']:
            self.assertTrue(compatibility.accepts(version, engines))
        for version in ['22.23.3', '24.22.0', '25.0.0', '26.12.0']:
            self.assertFalse(compatibility.accepts(version, engines))
        self.assertTrue(compatibility.accepts('1.0.43', '>=1.0.42 <1.1.0'))
        self.assertFalse(compatibility.accepts('1.1.0', '>=1.0.42 <1.1.0'))
        self.assertFalse(compatibility.accepts('0.2.0', '^0.1.0'))
        self.assertFalse(compatibility.accepts('0.0.2', '^0.0.1'))
        for value in ['', '1.x', '>=1.0.0 || unknown', '1.0.0 ||', '1.0.0-beta']:
            with self.assertRaises(ValueError):
                compatibility.accepts('1.0.0', value)

    def test_bridge_and_identity_must_agree(self):
        bridge = 'PROFILE = "1.0.0"\n    if version.VERSION != PROFILE:'
        files = {'package.json': '{}', compatibility.BRIDGE: bridge,
                 'browser/history/CaptureProviderIdentities':
                     'MITMPROXY_CAPTURE_PROVIDER_IDENTITY = {version: "1.1.0"}'}
        with self.assertRaisesRegex(ValueError, 'Conflicting mitmproxy'):
            compatibility.extract(files)
        for value in [bridge.splitlines()[0], bridge + '\n' + bridge]:
            files[compatibility.BRIDGE] = value
            with self.assertRaisesRegex(ValueError, 'Review changed'):
                compatibility.extract(files)

    def test_java_bounds_and_advisory_baselines(self):
        bounds = 'application.java.min=24\napplication.java.max=26'
        compatibility.check_java(bounds, '25.0.5.1+2')
        compatibility.check_java('application.java.min=24\napplication.java.max=', '27')
        for major in ['23', '27']:
            with self.assertRaises(ValueError):
                compatibility.check_java(bounds, major)
        compatibility.validate({'jdk': {'verified_major': 24}, 'kuna': {'verified': '2.0'}},
                               {'jdk': {'version': '25'}, 'kuna': {'version': '1.0'}}, {})

    def test_jadx_digest(self):
        with self.assertRaisesRegex(ValueError, 'JAR'):
            compatibility.validate({'jadx-mcp': dict(requires='0.8.0', sha256='known')},
                                   {'jadx-mcp': dict(version='0.8.0')}, {'jadx-mcp': dict(sha256='other')})


class CompatibleUpdates(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder/'packaging').mkdir()
        self.versions = dict(rea='7.2.0', node='24.22.1', apktool='3.0.3', yr='1.25.0',
                             mitmdump='12.3.1', frida='1.0.0')
        self.observed = dict(node='v24.24.0', apktool='v3.1.0', yr='v1.25.0', mitmdump='v12.3.2')
        self.rules = dict(node=dict(requires='^24.22.1'), apktool=dict(requires='>=2.7.0'),
                          mitmdump=dict(requires='12.3.1'), frida=dict(requires='1.0.0'))
        self.lock = {'mitmdump': {'sha256': 'old'}, 'frozen': {'version': 'old'},
                     'frida': {'version': '1.0.0'}, 'sigrok-cli.deb': {'version': '0.7.2-1', 'source': 'sigrok'}}
        self.write('discovery', dict(compatibility=self.rules))
        self.write('inventory', dict(tools={k: dict(version=v) for k, v in self.versions.items()}))
        self.write('providers', self.observed)
        self.write('sources', self.lock)
        self.write('packaging/components', [dict(parent='mitmdump', version='unchanged')])
        (self.folder/'packaging/ubuntu-snapshot').write_text('old\n')
        self.calls = []

    def read(self, name):
        return json.loads((self.folder/(name+'.json')).read_text())

    def write(self, name, value):
        (self.folder/(name+'.json')).write_text(json.dumps(value))

    def prepare(self, inv, lock, requested):
        inv['tools']['rea']['version'] = '7.3.0'
        inv['tools']['frida']['version'] = '1.1.0'
        lock['frida']['version'] = '1.1.0'
        rules = deepcopy(self.rules)
        rules['frida']['requires'] = '1.1.0'
        rules['mitmdump']['requires'] = '12.3.2'
        return dict(compatibility=rules)

    def resolve(self, name, item, tag, lock, components):
        self.calls.append((name, tag))
        lock[name] = {'sha256': tag}

    def run_proposal(self, **options):
        with (redirect_stdout(StringIO()), patch.object(providers, 'prepare', self.prepare),
              patch.object(providers, 'resolve', self.resolve)):
            return providers.propose(self.folder, self.observed, **options)

    def test_pr7_and_idempotence(self):
        for _ in range(2):
            self.assertEqual(self.run_proposal(), ['mitmdump 12.3.2 held — REA 7.2.0 requires exactly 12.3.1'])
        self.assertEqual(self.calls, [('node', 'v24.24.0'), ('apktool', 'v3.1.0')])
        for key, row in self.lock.items():
            self.assertEqual(self.read('sources')[key], row)
        self.assertEqual(self.read('providers'), self.observed)
        self.assertEqual(self.read('packaging/components')[0]['version'], 'unchanged')

    def test_pin_between_installed_and_latest(self):
        self.observed['mitmdump'] = 'v12.3.4'
        held = self.run_proposal(update_rea=True)
        self.assertIn('requires exactly 12.3.2', held[0])
        self.assertIn(('mitmdump', 'v12.3.2'), self.calls)
        self.assertEqual(self.read('inventory')['tools']['rea']['version'], '7.3.0')
        self.assertEqual(self.read('sources')['frida']['version'], '1.1.0')

    def test_unavailable_required_tool_rolls_back_entire_rea_graph(self):
        resolve = self.resolve

        def unavailable(name, item, tag, lock, components):
            if name == 'mitmdump':
                lock['frozen']['version'] = components[0]['version'] = 'partial'
                raise ValueError('missing wheel')
            resolve(name, item, tag, lock, components)

        self.resolve = unavailable
        held = self.run_proposal(update_rea=True)
        self.assertIn('REA held at 7.2.0', held[0])
        self.assertIn('mitmdump', held[0])
        self.assertIn('missing wheel', held[0])
        self.assertEqual(self.read('discovery')['compatibility'], self.rules)
        versions = {k: row['version'] for k, row in self.read('inventory')['tools'].items()}
        self.assertEqual(versions, self.versions | dict(node='24.24.0', apktool='3.1.0'))
        self.assertEqual(self.read('packaging/components')[0]['version'], 'unchanged')
        for key, row in self.lock.items():
            self.assertEqual(self.read('sources')[key], row)

    def test_unrecognized_upstream_rule_keeps_existing_release(self):
        def unknown(*args):
            raise ValueError('unknown profile')
        self.prepare = unknown
        self.assertIn('unknown profile', self.run_proposal(update_rea=True)[0])
        self.assertEqual(self.read('inventory')['tools']['node']['version'], '24.24.0')
        self.assertEqual(self.read('inventory')['tools']['rea']['version'], '7.2.0')

    def test_native_packages_and_snapshot_move_together(self):
        self.rules['sigrok-cli'] = dict(requires='0.7.2')
        self.write('discovery', dict(compatibility=self.rules))
        for version, stamp in [('0.8.0-1', 'old'), ('0.7.2-2', 'new')]:
            packages = {'sigrok-cli.deb': dict(version=version, source='sigrok')}
            held = self.run_proposal(native=(packages, 'new'))
            self.assertEqual((self.folder/'packaging/ubuntu-snapshot').read_text(), stamp+'\n')
            self.assertEqual(any('Native package' in reason for reason in held), stamp == 'old')
            expected = '0.7.2-1' if stamp == 'old' else version
            self.assertEqual(self.read('sources')['sigrok-cli.deb']['version'], expected)
