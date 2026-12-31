"""Check the two source-based Binwalk notice supplements without network access."""
from io import BytesIO
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import crates


def archive(path, files):
    with tarfile.open(path, 'w') as tar:
        for name, text in files.items():
            entry = tarfile.TarInfo('root/' + name)
            data = text.encode()
            entry.size = len(data)
            tar.addfile(entry, BytesIO(data))


class CrateNotices(unittest.TestCase):
    lock = {'crc': {'crate': 'crc32c', 'version': '1'},
            'geometry': {'crate': 'pathfinder_geometry', 'version': '1'},
            'zlib.orig.tar.gz': {'source': 'zlib'}}

    def test_geometry_requires_matching_source_and_both_texts(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            for key in crates.PATHFINDER_LICENSES:
                (cache/key).write_text(key)
            sources = {f'src/{n}.rs': f'// {n} The Pathfinder Project Developers LICENSE-APACHE LICENSE-MIT\n\ncode'
                       for n in range(9)}
            archive(cache/'geometry', sources | {'Cargo.toml.orig': 'original', 'Cargo.toml': 'generated'})
            reference = {'geometry/'+name: data for name, data in sources.items()}
            reference.update({'geometry/Cargo.toml': 'original', 'LICENSE-MIT': crates.PATHFINDER_LICENSES[0],
                              'LICENSE-APACHE': crates.PATHFINDER_LICENSES[1]})
            ref = cache/'pathfinder-geometry-reference'
            archive(ref, reference)
            crates.check_pathfinder(cache, self.lock)
            self.assertEqual(crates.geometry_notice(cache, self.lock).count('The Pathfinder Project Developers'), 9)
            for name in ('geometry/Cargo.toml', 'geometry/src/1.rs', 'LICENSE-MIT', 'LICENSE-APACHE'):
                archive(ref, reference | {name: 'changed'})
                with self.subTest(name=name), self.assertRaises(ValueError):
                    crates.check_pathfinder(cache, self.lock)

    def test_crc_requires_upstream_grant_and_matched_zlib_notice(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder)
            grant = '## License\nhttps://www.apache.org/licenses/LICENSE-2.0 at your option'
            translation = '//! translation\n//! Original notice\n\ncode'
            archive(cache/'crc', {'README.md': grant, 'src/combine.rs': translation})
            original = {'crc32.c': '/* Original notice\n */', 'zlib.h': '/* This notice may not be removed */'}
            archive(cache/'zlib.orig.tar.gz', original)
            notice = crates.crc_notice(cache, self.lock)
            self.assertIn('//! Original notice', notice)
            self.assertIn(original['zlib.h'], notice)
            for name in original:
                archive(cache/'zlib.orig.tar.gz', original | {name: 'changed'})
                with self.subTest(name=name), self.assertRaises(ValueError):
                    crates.crc_notice(cache, self.lock)
            archive(cache/'zlib.orig.tar.gz', original)
            archive(cache/'crc', {'README.md': 'changed', 'src/combine.rs': translation})
            with self.assertRaises(ValueError):
                crates.crc_notice(cache, self.lock)
