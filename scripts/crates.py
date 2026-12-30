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
