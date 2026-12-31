"""Propose compatible updates. Keep REA-specific verified providers pinned."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tempfile

import evidence
from fetch import ROOT, digest
from update import get


def newer(old, observed):
    def parse(text):
        if not re.fullmatch(r'\d+\.\d+\.\d+', text):
            return None
        return tuple(map(int, text.split('.')))
    a, b = parse(old), parse(observed.removeprefix('v'))
    return b and a and b[0] == a[0] and b > a


def pin(url):
    return {'url': url, 'sha256': hashlib.sha256(get(url)).hexdigest()}


def pin_yr_source(url):
    with tempfile.TemporaryDirectory() as folder:
        source, subset = Path(folder)/'archive', Path(folder)/'src.tar'
        source.write_bytes(get(url))
        evidence.yr_sources(source, subset)
        return dict(url=url, sha256=digest(source), payload_sha256=digest(subset))


def propose(folder):
    inv = json.loads((folder/'inventory.json').read_text())
    lock = json.loads((folder/'sources.json').read_text())
    observed = json.loads((folder/'providers.json').read_text())
    for name in ['node', 'apktool', 'yr', 'mitmdump']:
        item = inv['tools'][name]
        old, tag = item['version'], observed[name]
        if not newer(old, tag):
            continue
        version = tag.removeprefix('v')
        if name == 'node':
            # A minor update can also require a more recent glibc. CI checks both baselines.
            host = f'https://nodejs.org/dist/v{version}'
            archive = f'node-v{version}-linux-x64.tar.xz'
            entry = pin(f'{host}/{archive}')
            if f"{entry['sha256']}  {archive}" not in get(host+'/SHASUMS256.txt').decode().splitlines():
                raise ValueError('Node release checksum mismatch')
        else:
            entry = pin(lock[name]['url'].replace(old, version))
            if name != 'mitmdump':
                release = json.loads(get(f"https://api.github.com/repos/{item['github']}/releases/tags/{tag}"))
                asset, = [a for a in release['assets'] if a['browser_download_url'] == entry['url']]
                if asset.get('digest') != 'sha256:' + entry['sha256']:
                    raise ValueError(f"Missing or inconsistent upstream digest for {name}")
            if name == 'mitmdump':
                entry['local_extensions'] = lock[name]['local_extensions']
                lock['mitmdump-src'] = pin(lock['mitmdump-src']['url'].replace(old, version))
            if name == 'apktool':
                # Compare the new nested resources with the last reviewed set.
                entry['resources'] = lock[name]['resources']
                if 'aapt2-build-notice' in lock:
                    guide = lock['aapt2-build-notice']
                    guide.update(pin(guide['url'].replace(old, version)))
            if name == 'yr':
                if 'yr-cargo-notice' in lock:
                    cargo = lock['yr-cargo-notice']
                    cargo.update(pin(cargo['url'].replace(old, version)))
                lock['yr-src'] = pin_yr_source(lock['yr-src']['url'].replace(old, version))
            key = name + '-license'
            lock[key] = pin(lock[key]['url'].replace(old, version))
        print(f"{name}: {old} -> {version}")
        lock[name] = entry
        item['version'] = version
    for filename, document in [('sources.json', lock), ('inventory.json', inv)]:
        (folder/filename).write_text(json.dumps(document, indent=2, sort_keys=filename=='sources.json')+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=ROOT)
    propose(parser.parse_args().project)
