"""Resolve binary wheels for the embedded Jammy interpreter. Run only during review."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import tempfile
from packaging.tags import compatible_tags, cpython_tags
from packaging.utils import parse_wheel_filename

from fetch import ROOT
from update import get

platforms = [f'manylinux_2_{minor}_x86_64' for minor in range(28, 4, -1)]
platforms.extend(['manylinux2014_x86_64','manylinux2010_x86_64','manylinux1_x86_64'])
tags = list(cpython_tags((3,10), abis=['cp310'], platforms=platforms))
tags += list(compatible_tags((3,10), interpreter='cp310', platforms=platforms))


def wheel(line):
    name, version = line.split('==')
    details = json.loads(get(f'https://pypi.org/pypi/{name}/{version}/json'))
    candidates = []
    for obj in details['urls']:
        if obj['packagetype'] != 'bdist_wheel' or obj['yanked']:
            continue
        supported = parse_wheel_filename(obj['filename'])[-1]
        for idx, tag in enumerate(tags):
            if tag in supported:
                candidates.append((idx, obj['filename'], obj))
                break
    if not candidates:
        raise ValueError(line)
    _, filename, obj = min(candidates)
    return filename, dict(url=obj['url'], sha256=obj['digests']['sha256'],
                          wheel=name, version=version,
                          license=details['info'].get('license_expression') or 'See wheel metadata')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        req = Path(folder)/'requirements.in'
        req.write_text('unblob==26.6.4\nsetuptools<81\n')
        result = subprocess.check_output(['uv','pip','compile','--python-version','3.10',
            '--python-platform','x86_64-manylinux_2_28','--only-binary=:all:',
            '--no-annotate','--no-header',req], text=True)
        with ThreadPoolExecutor(max_workers=5) as pool:
            wheels = dict(pool.map(wheel, result.strip().splitlines()))
        path = ROOT/'sources.json'
        base = {k: v for k,v in json.loads(path.read_text()).items() if 'wheel' not in v}
        path.write_text(json.dumps(base | wheels, indent=2, sort_keys=True)+'\n')
