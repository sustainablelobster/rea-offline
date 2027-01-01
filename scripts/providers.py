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

import compatibility
import refresh_android
import refresh_frozen
from fetch import ROOT
from update import get, prepare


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


RESOLUTION_ERRORS = (ValueError, KeyError, IndexError, BadZipFile, tarfile.TarError, csv.Error,
                     zlib.error, subprocess.CalledProcessError)


def select(tools, rules, lock, components, observed, held):
    for name in ['node', 'apktool', 'yr', 'mitmdump']:
        item = tools[name]
        old, tag = item['version'], observed[name]
        if not isinstance(tag, str) or not newer(old, tag):
            continue
        version = tag.removeprefix('v')
        if name != 'yr':  # REA selects YARA-X by command name and has no version constraint.
            requirement = rules[name]['requires']
            if not compatibility.accepts(version, requirement):
                exact = re.fullmatch(compatibility.STABLE, requirement)
                reason = ('exactly ' if exact else '') + requirement
                held.append(f"{name} {version} held — REA {tools['rea']['version']} requires {reason}")
                # The newest release may already be beyond the new bridge profile.
                if not exact or not newer(old, requirement) or newer(version, requirement):
                    continue
                version = requirement
                tag = ('v' if tag.startswith('v') else '') + version
        candidate, embedded = deepcopy(lock), deepcopy(components)
        try:
            resolve(name, item, tag, candidate, embedded)
        except RESOLUTION_ERRORS as error:
            held.append(f'{name} {version} held at {old} — {error}')
            continue
        lock, components = candidate, embedded
        item['version'] = version
    return lock, components


def propose(folder, observations=None, *, update_rea=False, native=None):
    def read(name):
        return json.loads((folder/name).read_text())

    previous = read('providers.json')
    observed = previous if observations is None else observations
    held = [f"{name} release check failed — {tag['error']}" for name, tag in observed.items()
            if isinstance(tag, dict)]
    original = read('inventory.json')['tools']
    current = original['rea']['version']

    def attempt(upgrade):
        inv, lock = read('inventory.json'), read('sources.json')
        info = prepare(inv, lock, 'latest') if upgrade else read('discovery.json')
        rules, tools = info['compatibility'], inv['tools']
        reasons = []
        components = read('packaging/components.json')
        if observations is not None or not native:
            lock, components = select(tools, rules, lock, components, observed, reasons)
        snapshot = None
        if native:
            # The Ubuntu packages share libraries and source archives. Apply the whole set or none.
            packages, stamp = native
            pinned = {key: row for key, row in lock.items() if 'source' not in row}
            if packages.keys() & pinned.keys():
                raise ValueError('Native update collides with another input')
            try:
                compatibility.validate(rules, tools, pinned | packages)
            except ValueError as error:
                reasons.append(f'Native package refresh held — {error}')
            else:
                if lock != pinned | packages:
                    lock, snapshot = pinned | packages, stamp
        try:
            compatibility.validate(rules, tools, lock)
        except ValueError as error:
            context = ' — '.join([str(error), *reasons])
            raise ValueError(f"REA {tools['rea']['version']} — {context}") from error
        files = {'sources.json': lock, 'inventory.json': inv, 'discovery.json': info,
                 'packaging/components.json': components}
        return files, snapshot, reasons

    try:
        files, snapshot, reasons = attempt(update_rea)
    except RESOLUTION_ERRORS as error:
        if not update_rea:
            raise
        held.append(f'REA held at {current} — {error}')
        # Restart with the committed graph, including all embedded libraries and notices.
        files, snapshot, reasons = attempt(False)
    held.extend(reasons)
    for name, row in files['inventory.json']['tools'].items():
        if row['version'] != original[name]['version']:
            print(f"{name}: {original[name]['version']} -> {row['version']}")
    for message in held:
        print(message)
    # A release feed is a record of availability, independent of the selected version.
    files['providers.json'] = {k: v if isinstance(v, str) else previous[k] for k, v in observed.items()
                               if isinstance(v, str) or k in previous}
    for filename, document in files.items():
        (folder/filename).write_text(json.dumps(document, indent=2, sort_keys=filename!='inventory.json')+'\n')
    if snapshot:
        (folder/'packaging/ubuntu-snapshot').write_text(snapshot+'\n')
    return held


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=ROOT)
    parser.add_argument('--observations', type=Path)
    parser.add_argument('--update-rea', action='store_true')
    parser.add_argument('--refresh-native', action='store_true')
    args = parser.parse_args()
    parent = args.project
    native = None
    native_error = None
    if args.refresh_native:
        try:
            output = subprocess.check_output([ROOT/'scripts/refresh-native.sh', '--resolve'])
            packages = json.loads(output)
            native = packages['packages'], packages['snapshot']
        except RESOLUTION_ERRORS as error:
            if not args.observations:
                raise
            native_error = f'Native package refresh held — {error}'
    held = propose(parent, json.loads(args.observations.read_text()) if args.observations else None,
                   update_rea=args.update_rea, native=native)
    if native_error:
        held.append(native_error)
    (parent/'tmp').mkdir(exist_ok=True)
    (parent/'tmp/held-updates.md').write_text(''.join(f'- {message}\n' for message in held))
