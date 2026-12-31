from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import catalog
import release
from fetch import digest


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dist = Path(tmp.name)
        self.image = self.dist/release.IMAGE
        self.image.write_bytes(b'image')
        self.sources = self.dist/release.SOURCES
        self.sources.write_bytes(b'archive')
        (self.dist/'licensing.json').write_text(json.dumps({'sources_sha256': digest(self.sources)}))
        (self.dist/'SHA256SUMS').write_text(f'{digest(self.image)}  {release.IMAGE}\n')

    def test_release_integrity(self):
        with redirect_stdout(io.StringIO()):
            release.verify(self.dist)
            for asset in self.image, self.sources, self.dist/'SHA256SUMS':
                original = asset.read_bytes()
                asset.write_bytes(b'bad')
                with self.assertRaises(ValueError):
                    release.verify(self.dist)
                asset.write_bytes(original)

    def test_asset_limit_is_exclusive(self):
        with redirect_stdout(io.StringIO()), patch.object(release, 'LIMIT', 7), self.assertRaises(ValueError):
            release.verify(self.dist)

    def test_reproducible_sources(self):
        root = self.dist/'inputs'
        root.mkdir()
        script = root/'relink.sh'
        script.write_bytes(b'example')
        script.chmod(0o755)
        release.pack_sources(root, self.sources, 42)
        first = digest(self.sources)
        script.touch()
        script.chmod(0o555)
        release.pack_sources(root, self.sources, 42)
        self.assertEqual(digest(self.sources), first)
        with tarfile.open(self.sources) as tar:
            member = tar.getmember('REA-sources/relink.sh')
            self.assertEqual((member.mode, member.mtime, member.uid), (0o755, 42, 0))
            self.assertEqual(tar.extractfile(member).read(), b'example')

    def test_source_download_matches_pins(self):
        root = self.dist/'inputs'
        (root/'sources').mkdir(parents=True)
        source = root/'sources/example-src'
        source.write_bytes(b'upstream')
        lock = {source.name: {'sha256': digest(source)}}
        with patch.object(release, 'project_files', return_value=[]):
            release.pack_sources(root, self.sources, 42)
            release.check_archive(self.sources, lock)
            source.write_bytes(b'wrong')
            release.pack_sources(root, self.sources, 42)
            with self.assertRaisesRegex(ValueError, 'Unexpected source'):
                release.check_archive(self.sources, lock)
            source.unlink()
            release.pack_sources(root, self.sources, 42)
            with self.assertRaisesRegex(ValueError, 'Missing sources'):
                release.check_archive(self.sources, lock)

    def test_runtime_digest(self):
        original = release.tree_digest(self.dist)
        self.image.chmod(0o755)
        executable = release.tree_digest(self.dist)
        self.assertNotEqual(original, executable)
        self.image.write_bytes(b'changed')
        self.assertNotEqual(executable, release.tree_digest(self.dist))
        link = self.dist/'link'
        link.symlink_to(self.image.name)
        linked = release.tree_digest(self.dist)
        link.unlink()
        link.symlink_to(self.sources.name)
        self.assertNotEqual(linked, release.tree_digest(self.dist))
        link.unlink()
        link.symlink_to('..')
        with self.assertRaises(ValueError):
            release.tree_digest(self.dist)

    def test_reject_build_tree_in_appimage(self):
        (self.dist/'legal/sources').mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, 'build files'):
            catalog.check_payload(self.dist)
