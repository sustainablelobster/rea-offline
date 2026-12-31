"""Verify the runnable image against the checkout and the build's external reports."""
from pathlib import Path
import argparse
import json

from fetch import ROOT, digest
from catalog import check_payload, check_scope, report_errors
from release import tree_digest


def verify_image(app, sbom):
    lock = json.loads((ROOT/'sources.json').read_text())
    check_scope(lock, json.loads((ROOT/'inventory.json').read_text()))
    check_payload(app)
    errors = report_errors(lock, sbom.parent)
    if errors:
        raise ValueError(errors)
    report = json.loads(sbom.with_name('licensing.json').read_text())
    if digest(app/'legal/sbom.json') != digest(sbom):
        raise ValueError('SBOM mismatch')
    for path, expected in report['notice_files'].items():
        if digest(app/path) != expected:
            raise ValueError(f'Missing or changed notice for {path}')
    if tree_digest(app) != report['payload_sha256']:
        raise ValueError('AppImage contents differ from the verified build')
    print(f"Verified runtime files, SBOM and {len(report['notice_files'])} notices")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('sbom', type=Path)
    args = parser.parse_args()
    verify_image(args.directory, args.sbom)
