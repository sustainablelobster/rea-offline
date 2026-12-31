"""Check an extracted AppDir before running its commands in a clean container."""
from pathlib import Path
import argparse
import json
import os
from fetch import ROOT, digest
from catalog import check_payload, check_scope, licensing, report as make_sbom


def verify_image(app, sbom):
    app = app.resolve()
    for path in app.rglob('*'):
        if path.is_symlink():
            if os.path.isabs(os.readlink(path)) or not path.resolve(strict=True).is_relative_to(app):
                raise ValueError(f'Non-relocatable link {path}')
    files = ['inventory.json', 'discovery.json', 'sources.json', 'flake.lock', 'flake.nix']
    for directory in ('scripts', 'packaging', 'tests'):
        files.extend(p.relative_to(ROOT) for p in (ROOT/directory).rglob('*')
                     if p.is_file() and '__pycache__' not in p.parts)
    for name in files:
        if digest(app/'legal'/name) != digest(ROOT/name):
            raise ValueError(f"Image and checkout disagree on {name}")
    lock = json.loads((ROOT/'sources.json').read_text())
    inventory = json.loads((ROOT/'inventory.json').read_text())
    check_scope(lock, inventory)
    check_payload(app)
    reviewed = licensing(lock, app)
    if make_sbom(lock, inventory, app, reviewed) != json.loads(sbom.read_text()):
        raise ValueError('SBOM does not match installed components')
    if digest(app/'legal/sbom.json') != digest(sbom):
        raise ValueError('SBOM mismatch')
    if digest(app/'legal/licensing.json') != digest(sbom.with_name('licensing.json')):
        raise ValueError('Licensing report mismatch')
    report = json.loads((app/'legal/licensing.json').read_text())
    reviewed['sbom_sha256'] = digest(sbom)
    if reviewed != report:
        raise ValueError('Rebuilt license evidence does not match the packaged report')
    sources = notices = 0
    for name, entry in lock.items():
        if name.endswith(('-license', '-notice')) and digest(app/'legal/notices'/name) != entry.get('payload_sha256', entry['sha256']):
            raise ValueError(f'Unexpected notice {name}')
        if 'package' in entry:
            notice = app/'legal/notices'/entry['package']
            if notice.stat().st_size == 0 or digest(notice) != report['packages'][name]['sha256']:
                raise ValueError(f'Missing or changed native notice for {name}')
            notices += 1
        if name in ('nativeaot', 'upstream') or 'sdist' in entry or name.endswith('-src') or ('source' in entry and 'package' not in entry):
            expected = entry['payload_sha256'] if name == 'yr-src' else entry['sha256']
            if digest(app/'legal/sources'/name) != expected:
                raise ValueError(f'Unexpected embedded source {name}')
            sources += 1
    if sources != len(list((app/'legal/sources').iterdir())):
        raise ValueError('Unexpected source files')
    print(f'Verified {sources} source files, {notices} native notices and embedded manifests')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('sbom', type=Path)
    args = parser.parse_args()
    verify_image(args.directory, args.sbom)
