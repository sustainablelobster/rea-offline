"""Match Binwalk's cargo-auditable build graph to its upstream Cargo.lock."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import zlib

from fetch import ROOT, digest

PATHFINDER_LICENSES = ['pathfinder_simd-mit-license', 'pathfinder_simd-apache-license']
APACHE_TEXT = 'rea/licenses/Apache-2.0.txt'


def crate_key(lock, name):
    key, = [k for k, v in lock.items() if v.get('crate') == name]
    return key


def members(archive, include):
    """Read selected regular files under the archive's top-level directory."""
    files = {}
    with tarfile.open(archive) as tar:
        for item in tar:
            name = item.name.partition('/')[2]
            if item.isfile() and include(name):
                if name in files:
                    raise ValueError(f'Duplicate {name} in {archive}')
                files[name] = tar.extractfile(item).read()
    return files


def check_pathfinder(cache, lock):
    # The crate's recorded Git commit is unavailable. Verify the entire
    # geometry subtree of a surviving revision before using its root licenses.
    reference = members(cache/'pathfinder-geometry-reference',
                        lambda n: n.startswith('geometry/') or n in ('LICENSE-MIT', 'LICENSE-APACHE'))
    for name, key in zip(('LICENSE-MIT', 'LICENSE-APACHE'), PATHFINDER_LICENSES):
        if reference.pop(name) != (cache/key).read_bytes():
            raise ValueError(f'Pathfinder {name} differs between revisions')
    published = members(cache/crate_key(lock, 'pathfinder_geometry'), lambda n: n not in ('Cargo.toml', '.cargo_vcs_info.json'))
    published['Cargo.toml'] = published.pop('Cargo.toml.orig')
    if not published or {'geometry/'+k: v for k, v in published.items()} != reference:
        raise ValueError('Pathfinder geometry sources do not match the license reference')


def crc_notice(sources, lock):
    crc = crate_key(lock, 'crc32c')
    zlib_source, = [k for k, v in lock.items() if v.get('source') == 'zlib' and '.orig.tar.' in k]
    files = members(sources/crc, lambda n: n in ('README.md', 'src/combine.rs'))
    license_section = files['README.md'].decode().partition('## License\n')[2].strip()
    if 'https://www.apache.org/licenses/LICENSE-2.0' not in license_section or 'at your option' not in license_section:
        raise ValueError('Review crc32c license choice')
    translation = files['src/combine.rs'].decode().split('\n\n', 1)[0]
    zlib = members(sources/zlib_source, lambda n: n in ('crc32.c', 'zlib.h'))
    # Compare the complete original notice, ignoring C vs Rust comment markers.
    original = zlib['crc32.c'].decode().split('*/', 1)[0].strip().splitlines()
    lines = [line.removeprefix('//!').strip() for line in translation.splitlines()]
    if [line[3:].strip() for line in original] != lines[-len(original):] or 'translation' not in translation:
        raise ValueError('Review the zlib notice in crc32c')
    header, end, _ = zlib['zlib.h'].decode().partition('*/')
    if not end or 'This notice may not be removed' not in header:
        raise ValueError('Missing zlib.h license')
    return (f'crc32c {lock[crc]["version"]}\n\nREADME.md\n{license_section}\n\n'
            f'Apache License 2.0 text in {APACHE_TEXT}\n\n'
            f'src/combine.rs\n{translation}\n\nMatching zlib.h notice from {zlib_source}\n{header}{end}\n')


def geometry_notice(sources, lock):
    geometry = crate_key(lock, 'pathfinder_geometry')
    files = members(sources/geometry, lambda n: n.endswith('.rs'))
    if not files:
        raise ValueError('Review Pathfinder geometry files')
    sections = []
    for name, raw in sorted(files.items()):
        notice = raw.decode().split('\n\n', 1)[0]
        if not all(term in notice for term in ('The Pathfinder Project Developers', 'LICENSE-APACHE', 'LICENSE-MIT')):
            raise ValueError(f'Review Pathfinder attribution in {name}')
        sections.append(notice)
    return (f'pathfinder_geometry {lock[geometry]["version"]}\n\nMatching upstream texts in legal/notices/\n'
            + '\n'.join(PATHFINDER_LICENSES) + '\n\n' + '\n\n'.join(sections) + '\n')


def supplements(sources, lock):
    return {crate_key(lock, 'crc32c'): crc_notice(sources, lock),
            crate_key(lock, 'pathfinder_geometry'): geometry_notice(sources, lock)}


def notice_path(key):
    return 'legal/notices/binwalk-src/' + key.removeprefix('crate-').removesuffix('-src') + '.txt'


def graph(binary):
    table = subprocess.check_output(['readelf', '-SW', binary], text=True)
    (offset, size), = re.findall(r'\] \.dep-v0\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)', table)
    with binary.open('rb') as f:
        f.seek(int(offset, 16))
        raw = zlib.decompress(f.read(int(size, 16)))
    return json.loads(raw)['packages']


def pins(binary, source):
    with tarfile.open(source) as tar:
        cargo, = [m for m in tar if m.name.partition('/')[2] == 'Cargo.lock']
        packages = tomllib.loads(tar.extractfile(cargo).read().decode())['package']
    hashes = {(p['name'], p['version']): p['checksum'] for p in packages if 'checksum' in p}
    roots = {(p['name'], p['version']) for p in packages if 'source' not in p}
    result = {}
    nodes = graph(binary)
    root, = [p for p in nodes if p.get('root')]
    if root['name'] != 'binwalk' or ('binwalk', root['version']) not in roots:
        raise ValueError('Binwalk executable and source disagree')
    for node in nodes:
        if node is root:
            continue
        name, version = node['name'], node['version']
        if node['source'] != 'crates.io' or (name, version) not in hashes:
            raise ValueError(f'Unmatched Rust dependency {name} {version}')
        result[f'crate-{name}-{version}-src'] = dict(
            crate=name, version=version, sha256=hashes[name, version],
            url=f'https://static.crates.io/crates/{name}/{name}-{version}.crate')
    if not result:
        raise ValueError('Empty Binwalk graph')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    path = ROOT/'sources.json'
    lock = json.loads(path.read_text())
    if digest(args.source) != lock['binwalk-src']['sha256']:
        raise ValueError('Unexpected Binwalk source')
    lock = {key: row for key, row in lock.items() if 'crate' not in row}
    lock.update(pins(args.binary, args.source))
    path.write_text(json.dumps(lock, sort_keys=True, indent=2)+'\n')
