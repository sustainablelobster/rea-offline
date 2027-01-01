"""Propose compatible updates. Commit each provider and its dependencies together."""
import argparse
import csv
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import zlib
from zipfile import BadZipFile

import refresh_android
import refresh_frozen
from fetch import ROOT
from update import get


def newer(old, observed):
    def parse(text):
        if not re.fullmatch(r'\d+\.\d+\.\d+', text):
            return None
        return tuple(map(int, text.split('.')))
    a, b = parse(old), parse(observed.removeprefix('v'))
    return b and a and b[0] == a[0] and b > a


def resolve(name, item, tag, lock, components):
    old, version = item['version'], tag.removeprefix('v')
    pinned = {row['url']: row['sha256'] for row in lock.values()}

    def download(url):
        if url.startswith(refresh_android.MAVEN):
            mirror = url.replace(refresh_android.MAVEN, 'https://maven-central.storage-download.googleapis.com/maven2/')
            try:
                raw = get(mirror)
            except subprocess.CalledProcessError:
                raw = get(url)
        else:
            raw = get(url)
        if not raw or (url in pinned and hashlib.sha256(raw).hexdigest() != pinned[url]):
            raise ValueError(f'Empty download or changed pinned bytes at {url}')
        return raw

    def replace(key):
        row = lock[key]
        url = row['url'].replace(old, version)
        raw = download(url)
        row.update(url=url, sha256=hashlib.sha256(raw).hexdigest())
        return raw

    blob = replace(name)
    entry = lock[name]
    if name == 'node':
        base, archive = entry['url'].rsplit('/', 1)
        if f"{entry['sha256']}  {archive}" not in download(base+'/SHASUMS256.txt').decode().splitlines():
            raise ValueError('Node release checksum mismatch')
        return

    if name != 'mitmdump':
        release = json.loads(download(f"https://api.github.com/repos/{item['github']}/releases/tags/{tag}"))
        asset, = [a for a in release['assets'] if a['browser_download_url'] == entry['url']]
        if asset.get('digest') != 'sha256:' + entry['sha256']:
            raise ValueError(f"Missing or inconsistent upstream digest for {name}")
    replace(name+'-license')
    if name == 'mitmdump':
        source = replace('mitmdump-src')
        entry.update(refresh_frozen.refresh(lock, components, blob, source, download))
    elif name == 'apktool':
        entry.update(refresh_android.refresh(lock, components, version, blob, download))
    elif name == 'yr':
        replace('yr-cargo-notice')
        replace('yr-src')


def propose(folder, observations=None):
    inv = json.loads((folder/'inventory.json').read_text())
    lock = json.loads((folder/'sources.json').read_text())
    previous = json.loads((folder/'providers.json').read_text())
    observed = previous if observations is None else observations
    component_path = folder/'packaging/components.json'
    components = json.loads(component_path.read_text())
    held = [f"{name} release check failed — {tag['error']}" for name, tag in observed.items()
            if isinstance(tag, dict)]
    for name in ['node', 'apktool', 'yr', 'mitmdump']:
        item = inv['tools'][name]
        old, tag = item['version'], observed[name]
        if not isinstance(tag, str) or not newer(old, tag):
            continue
        version = tag.removeprefix('v')
        candidate, embedded = deepcopy(lock), deepcopy(components)
        try:
            resolve(name, item, tag, candidate, embedded)
        except (ValueError, KeyError, IndexError, BadZipFile, tarfile.TarError, csv.Error, zlib.error,
                subprocess.CalledProcessError) as error:
            message = f'{name} {version} held at {old} — {error}'
            print(message)
            held.append(message)
            continue
        print(f"{name}: {old} -> {version}")
        lock, components = candidate, embedded
        item['version'] = version
    # Keep the last successful observation for failed feeds without proposing it.
    feeds = {k: v if isinstance(v, str) else previous[k] for k, v in observed.items()
             if isinstance(v, str) or k in previous}
    for filename, document in [('sources.json', lock), ('inventory.json', inv),
                               ('packaging/components.json', components), ('providers.json', feeds)]:
        (folder/filename).write_text(json.dumps(document, indent=2, sort_keys=filename!='inventory.json')+'\n')
    return held


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=ROOT)
    parser.add_argument('--observations', type=Path)
    args = parser.parse_args()
    parent = args.project
    held = propose(parent, json.loads(args.observations.read_text()) if args.observations else None)
    (parent/'tmp').mkdir(exist_ok=True)
    (parent/'tmp/held-updates.md').write_text(''.join(f'- {message}\n' for message in held))
