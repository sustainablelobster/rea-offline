"""Report upstream provider changes, input coverage and review blockers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

from fetch import ROOT, digest


def discover(archive):
    names = set()
    result = {}
    with tarfile.open(archive) as data:
        for item in data:
            path = item.name.partition('/')[2]
            if not item.isfile():
                continue
            if path not in ['THIRD_PARTY_NOTICES.md', '.gitmodules', 'package.json', 'LICENSE'] and not (
                path.startswith(('src/', 'docs/', '.agents/skills/reverse-engineer-anything/'))
                and path.endswith(('.ts', '.md')) and '.test.' not in path
            ):
                continue
            raw = data.extractfile(item).read()
            if path in ['THIRD_PARTY_NOTICES.md', 'LICENSE', '.gitmodules', 'package.json']:
                result[path] = hashlib.sha256(raw).hexdigest()
            names.update(s.decode() for s in re.findall(
                rb'\bREA_[A-Z0-9_]+_(?:COMMAND|PATH|JAR|EXECUTABLE|BIN_DIRECTORY|PYTHON|GDB)\b', raw))
    result['settings'] = sorted(names)
    return result


def report(lock, inventory, app):
    components = []
    for name, meta in inventory['tools'].items():
        components.append(dict(type='application', name=name, version=meta['version'],
            licenses=[{'license': {'name': meta['license']}}],
            hashes=[{'alg': 'SHA-256', 'content': lock[name]['sha256']}]))
    for name, entry in lock.items():
        if 'wheel' in entry:
            components.append(dict(type='library', name=entry['wheel'], version=entry['version'],
                licenses=[{'license': {'name': entry['license']}}],
                hashes=[{'alg': 'SHA-256', 'content': entry['sha256']}]))
        if 'package' in entry:
            components.append(dict(type='library', name=entry['package'], version=entry['version'],
                hashes=[{'alg': 'SHA-256', 'content': entry['sha256']}]))
    for folder in [app/'rea/node_modules', app/'node/lib/node_modules']:
        for path in sorted(folder.rglob('package.json')):
            if path.parent.parent.name != 'node_modules' and not path.parent.parent.name.startswith('@'):
                continue
            pkg = json.loads(path.read_text())
            if 'version' in pkg and 'name' in pkg:
                components.append(dict(type='library', name=pkg['name'], version=pkg['version']))
    return dict(bomFormat="CycloneDX", specVersion="1.5", version=1, components=components)


def audit(lock, inventory):
    failures = list(inventory['pending'])
    source_names = {entry.get('source') for entry in lock.values() if 'files' not in entry}
    for name, entry in lock.items():
        if not re.fullmatch('[0-9a-f]{64}', entry['sha256']) or not entry['url'].startswith('https://'):
            failures.append(f"invalid lock entry {name}")
        if 'package' in entry and entry['source'] not in source_names:
            failures.append(f"missing source for {name}")
    for name, entry in inventory['tools'].items():
        if name not in lock or not entry['license'] or not entry['version']:
            failures.append(f"incomplete metadata for {name}")
    if inventory.get('reviewed_lock') != digest(ROOT / 'sources.json'):
        failures.append("Redistribution review does not cover the current lock")
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', action='store_true')
    parser.add_argument('--scan', type=Path)
    args = parser.parse_args()
    if args.scan:
        print(json.dumps(discover(args.scan), indent=2, sort_keys=True))
    else:
        lock = json.loads((ROOT/'sources.json').read_text())
        inv = json.loads((ROOT/'inventory.json').read_text())
        failures = audit(lock, inv)
        print(json.dumps({'inputs': len(lock), 'sha256': digest(ROOT/'sources.json'),
                          'release_blockers': failures, 'inventory': inv}, indent=2))
        if args.release and failures:
            raise SystemExit(1)
