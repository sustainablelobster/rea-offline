"""Check an extracted AppDir before running its commands in a clean container."""
from pathlib import Path
import argparse
import json
import os
from fetch import ROOT, digest
from catalog import check_payload, check_scope, report as make_sbom


def verify_image(app, sbom):
    app = app.resolve()
    for path in app.rglob('*'):
        if path.is_symlink():
            if os.path.isabs(os.readlink(path)) or not path.resolve(strict=True).is_relative_to(app):
                raise ValueError(f'Non-relocatable link {path}')
    for name in ['inventory.json', 'discovery.json', 'sources.json']:
        if digest(app/'legal'/name) != digest(ROOT/name):
            raise ValueError(f"Image and checkout disagree on {name}")
    lock = json.loads((ROOT/'sources.json').read_text())
    inventory = json.loads((ROOT/'inventory.json').read_text())
    check_scope(lock, inventory)
    check_payload(app)
    if make_sbom(lock, inventory, app) != json.loads(sbom.read_text()):
        raise ValueError('SBOM does not match installed components')
    if digest(app/'legal/sbom.json') != digest(sbom):
        raise ValueError('SBOM mismatch')
    if digest(app/'legal/licensing.json') != digest(sbom.with_name('licensing.json')):
        raise ValueError('Licensing report mismatch')
    report = json.loads((app/'legal/licensing.json').read_text())
    for name, entry in report['jars'].items():
        if digest(app/name) != entry['sha256']:
            raise ValueError(f'JAR digest mismatch for {name}')
    for name, expected in report['firmware'].items():
        if digest(app/name) != expected:
            raise ValueError(f'Firmware digest mismatch for {name}')
    sources = notices = 0
    for name, entry in lock.items():
        if name.endswith(('-license', '-notice')) and digest(app/'legal/notices'/name) != entry['sha256']:
            raise ValueError(f'Unexpected notice {name}')
        if 'package' in entry:
            notice = app/'legal/notices'/entry['package']
            if notice.stat().st_size == 0 or digest(notice) != report['packages'][name]['sha256']:
                raise ValueError(f'Missing or changed native notice for {name}')
            notices += 1
        if name in ('nativeaot', 'upstream') or 'sdist' in entry or name.endswith('-src') or ('source' in entry and 'package' not in entry):
            if digest(app/'legal/sources'/name) != entry['sha256']:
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
