"""Resolve a published REA release to exact tarballs and review the resulting diff."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

import compatibility
import npm
from catalog import discover
from fetch import ROOT, digest
from npm import data


def get(url):
    return subprocess.check_output(['curl', '--proto', '=https', '-fsSL', '--retry', '3', url])


def release(requested, folder):
    if requested != 'latest' and not re.fullmatch(r'\d+\.\d+\.\d+', requested):
        raise ValueError('Expected a stable npm release')
    meta = json.loads(get('https://registry.npmjs.org/rea-agents/' + requested))
    version = meta['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+', version) or requested not in ('latest', version):
        raise ValueError(version)
    tag = 'refs/tags/rea-agents-' + version
    matches = subprocess.check_output(['git', 'ls-remote', 'https://github.com/morluto/rea.git',
                                       tag, tag + '^{}'], text=True).splitlines()
    commit = matches[-1].split()[0]
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError(commit)
    urls = {'rea': f'https://registry.npmjs.org/rea-agents/-/rea-agents-{version}.tgz',
            'upstream': 'https://codeload.github.com/morluto/rea/tar.gz/' + commit}
    with ThreadPoolExecutor(max_workers=2) as pool:
        for name, blob in zip(urls, pool.map(get, urls.values())):
            (folder / name).write_bytes(blob)
    integrity = base64.b64encode(hashlib.sha512((folder/'rea').read_bytes()).digest()).decode()
    if 'sha512-' + integrity != meta['dist']['integrity']:
        raise ValueError('npm integrity mismatch')
    for key in urls:
        package = json.loads(data(folder/key, 'package.json'))
        if package['version'] != version or package['name'] != 'rea-agents' or not meta['license'] or package['license'] != meta['license']:
            raise ValueError(f'Package identity or licensing changed in {key}')
    pins = {k: dict(url=u, sha256=digest(folder/k)) for k, u in urls.items()}
    pins['rea']['apache_sha256'] = hashlib.sha256(data(folder/'rea', 'licenses/Apache-2.0.txt')).hexdigest()
    return version, meta['license'], pins


def prepare(inv, lock, requested):
    # Keep REA and its npm graph private until all required tools have resolved.
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        version, license_name, pins = release(requested, folder)
        old = inv['tools']['rea']['version']
        if version == old and any(lock[key] != value for key, value in pins.items()):
            raise ValueError('Upstream changed an already locked release')
        info = discover(folder/'upstream')
        compatibility.check_package(folder/'rea', info['compatibility'])
        inv['tools']['rea'].update(version=version, license=license_name)
        npm.refresh(folder, lock, inv['tools'], get)
        lock.update(pins)
        return info


def update(project, requested):
    inv = json.loads((project/'inventory.json').read_text())
    lock = json.loads((project/'sources.json').read_text())
    info = prepare(inv, lock, requested)
    compatibility.validate(info['compatibility'], inv['tools'], lock)
    for name, obj in [('sources', lock), ('discovery', info), ('inventory', inv)]:
        (project / (name + '.json')).write_text(json.dumps(obj, indent=2, sort_keys=name != 'inventory')+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('version', nargs='?', default='latest')
    parser.add_argument('--project', type=Path, default=ROOT)
    args = parser.parse_args()
    update(args.project, args.version)
