import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from transport import IMAGE, prepare


class TransportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.image = self.folder / IMAGE
        self.payload = bytes(range(100))
        self.image.write_bytes(self.payload)
        self.checksum = self.folder / 'SHA256SUMS'
        self.checksum.write_text(f'{hashlib.sha256(self.payload).hexdigest()}  {IMAGE}\n')

    def split(self):
        self.assertTrue(prepare(self.folder, 100, 43))
        self.image.unlink()
        return sorted(self.folder.glob('*.part*'))

    def restore(self, success=False):
        result = subprocess.run(['sh', 'restore.sh'], cwd=self.folder, capture_output=True)
        self.assertEqual(success, result.returncode == 0, result.stderr)

    def test_direct_and_bad_input(self):
        self.assertFalse(prepare(self.folder, 101, 43))
        self.image.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            prepare(self.folder, 101, 43)

    def test_restore_and_no_overwrite(self):
        parts = self.split()
        self.assertEqual([p.stat().st_size for p in parts], [43, 43, 14])
        self.restore(True)
        self.assertEqual(self.image.read_bytes(), self.payload)
        self.image.write_bytes(b'keep')
        self.restore()
        self.assertEqual(self.image.read_bytes(), b'keep')

    def test_reject_missing_corrupt_and_reordered(self):
        a, b, c = self.split()
        a.rename(self.folder/'swap')
        b.rename(a)
        (self.folder/'swap').rename(b)
        self.restore()
        a.write_bytes(self.payload[:43])
        b.write_bytes(self.payload[43:86])
        c.write_bytes(b'bad')
        self.restore()
        c.unlink()
        self.restore()
        self.assertFalse(self.image.exists())

    def test_reject_wrong_final_checksum(self):
        self.split()
        self.checksum.write_text('0'*64 + f'  {IMAGE}\n')
        self.restore()
        self.assertFalse(self.image.exists())
