"""Resolve binary wheels for the embedded Jammy and AgentEnv interpreters. Run only during review."""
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
def resolve(line, minor):
    abi = f'cp3{minor}'
    tags = list(cpython_tags((3, minor), abis=[abi], platforms=platforms))
    tags += list(compatible_tags((3, minor), interpreter=abi, platforms=platforms))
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
    key = filename if minor == 10 else 'agent-' + filename
    wheel = dict(url=obj['url'], sha256=obj['digests']['sha256'], wheel=name, version=version,
                 license=details['info'].get('license_expression') or 'See wheel metadata')
    if minor == 12:
        wheel.update(environment='agent', filename=filename)
    source, = [s for s in details['urls'] if s['packagetype']=='sdist' and not s['yanked']]
    return {key: wheel, 'pypi-'+source['filename']: dict(url=source['url'],
            sha256=source['digests']['sha256'], sdist=name, version=version)}


def refresh():
    path = ROOT/'sources.json'
    pins = {k:v for k,v in json.loads(path.read_text()).items() if 'wheel' not in v and 'sdist' not in v}
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=5) as pool:
        for minor, requirements in [(10, 'unblob==26.6.4\npyelftools==0.33\nsetuptools<81\n'),
                                    (12, 'agentenv-framework==0.9.1485\n')]:
            req = Path(folder)/'requirements.in'
            req.write_text(requirements)
            result = subprocess.check_output(['uv','pip','compile','--python-version',f'3.{minor}',
                '--python-platform','x86_64-manylinux_2_28','--only-binary=:all:',
                '--no-annotate','--no-header',req], text=True)
            for future in [pool.submit(resolve, line, minor) for line in result.strip().splitlines()]:
                for key, item in future.result().items():
                    if key in pins and pins[key] != item:
                        raise ValueError(f'Conflicting pin {key}')
                    pins[key] = item
    path.write_text(json.dumps(pins, indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    refresh()
