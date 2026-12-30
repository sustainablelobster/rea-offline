from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from providers import newer
from update import release


class UpdatePolicyTests(unittest.TestCase):
    def test_compatible_upgrades(self):
        self.assertTrue(newer('1.2.9', 'v1.2.10'))
        self.assertTrue(newer('24.22.1', 'v24.24.0'))
        for tag in ['v24.22.1', '24.22.0', '25.0.0', '24.24.0-rc.1', 'continuous']:
            self.assertFalse(newer('24.22.1', tag))

    def test_release_selectors_are_not_urls(self):
        for name in ['7.2.0-beta', '@scope/dep', '../latest', 'v7.2.0']:
            with self.assertRaises(ValueError):
                release(name, None)
