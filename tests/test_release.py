from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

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
        (self.dist/'licensing.json').write_text(json.dumps(
            {'sources_file': release.SOURCES, 'sources_sha256': digest(self.sources)}))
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

    def test_gplv2_only_sources(self):
        cache = self.dist/'cache'
        cache.mkdir()
        with ZipFile(cache/'ghidra', 'w') as ghidra:
            ghidra.writestr('ghidra/licenses/GPL_2_With_Classpath_Exception.txt', b'license')
        for name, path in [('jdk-src', 'build'), ('javahelp-src', 'javahelp_nbproject/build.xml')]:
            with tarfile.open(cache/name, 'w:gz') as tar:
                if name == 'javahelp-src':
                    tar.addfile(tarfile.TarInfo('javahelp-src/jhMaster/JavaHelp/demos/extra.jar'))
                script = tarfile.TarInfo(f'{name}/{path}')
                script.mode = 0o755
                script.size = 3
                tar.addfile(script, io.BytesIO(b'run'))
        lock = {}
        for file in ('e2fsprogs_a.dsc', 'e2fsprogs_a.debian.tar.xz', 'e2fsprogs_a.orig.tar.gz'):
            (cache/file).write_bytes(file.encode())
            lock[file] = {'source': 'e2fsprogs'}
        # Unrelated pins need no files here, including the native binary itself.
        lock.update({'e2fsprogs.deb': {'source': 'e2fsprogs', 'package': 'e2fsprogs'},
                     'wireshark_v.dsc': {'source': 'wireshark'}, 'runtime-libfuse-src': {},
                     'rizin-sigdb-src': {}, 'wheel.tar.gz': {'sdist': 'wheel'}})
        release.pack_sources(cache, lock, self.sources, 42)
        first = digest(self.sources)
        (cache/'jdk-src').touch()
        release.pack_sources(cache, lock, self.sources, 42)
        self.assertEqual(first, digest(self.sources))
        with tarfile.open(self.sources, 'r:xz') as tar:
            root = 'REA-GPLv2-only-sources/'
            self.assertEqual(set(tar.getnames()), {root+path for path in (
                'javahelp-src/javahelp_nbproject/build.xml', 'JavaHelp-LICENSE.txt',
                'jdk-src/build', 'e2fsprogs/e2fsprogs_a.dsc',
                'e2fsprogs/e2fsprogs_a.debian.tar.xz', 'e2fsprogs/e2fsprogs_a.orig.tar.gz')})
            member = tar.getmember(root+'jdk-src/build')
            self.assertEqual((member.mode, member.mtime, member.uid), (0o755, 42, 0))
            self.assertEqual(tar.extractfile(member).read(), b'run')
        del lock['e2fsprogs_a.dsc']
        with self.assertRaisesRegex(ValueError, 'Missing source descriptor'):
            release.pack_sources(cache, lock, self.sources, 42)

    def test_reject_unsafe_source_path(self):
        with tarfile.open(self.dist/'jdk-src', 'w:gz') as tar:
            tar.addfile(tarfile.TarInfo('../escape'))
        with self.assertRaisesRegex(ValueError, 'Unexpected source member'):
            release.pack_sources(self.dist, {}, self.sources, 42)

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

    def test_reject_embedded_release_sbom(self):
        (self.dist/'legal').mkdir()
        (self.dist/'legal/sbom.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'build files'):
            catalog.check_payload(self.dist)

    def test_reject_build_tree_in_appimage(self):
        (self.dist/'legal/sources').mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, 'build files'):
            catalog.check_payload(self.dist)
