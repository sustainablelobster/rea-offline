"""Collect original license texts and keep upstream build inputs separate from installed software."""
import base64
import hashlib
import json
import re
import tarfile
import tomllib

import crates
from fetch import ROOT, digest

AAPT2 = {
    'libandroidfw': 'framework-notice', 'libutils': 'system-core-libutils-notice',
    'liblog': 'system-logging-liblog-notice', 'libcutils': 'system-core-libcutils-notice',
    'libexpat': 'external-expat-copying-notice', 'libziparchive': 'framework-notice',
    'libpng': 'libpng-license', 'libbase': 'system-libbase-notice',
    'libprotobuf-cpp-full': 'external-protobuf-license-notice', 'libz': 'external-zlib-license-notice',
    'libbuildversion': 'framework-notice', 'libidmap2_policies': 'framework-notice',
    'libc++_static': 'external-libcxx-license.txt-notice',
}
WHEEL_LOCKS = {'lzallright', 'pyperscan', 'cryptography', 'pydantic-core', 'unblob', 'zstandard'}
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
TINYZIP = '26cdbc441d5db08ac26bfbd7ba23557707d8524a'


def install_text(source, target, pin):
    """Gitiles serves base64. Pin the download and the actual notice independently."""
    kind = pin.get('notice_format', 'text')
    if kind == 'gitiles':
        text = base64.b64decode(source.read_bytes(), validate=True)
    elif kind == 'debian-copyright':
        with tarfile.open(source) as archive:
            text = archive.extractfile('debian/copyright').read()
    elif kind == 'header':
        header, end, _ = source.read_bytes().partition(b'*/')
        if not header.startswith(b'/*') or not end or b'disclaims copyright' not in header:
            raise ValueError('Review the SQLite copyright dedication')
        text = header + end + b'\n'
    elif kind == 'text':
        text = source.read_bytes()
    else:
        raise ValueError(f'Unsupported notice format {kind}')
    if not text.strip() or hashlib.sha256(text).hexdigest() != pin.get('payload_sha256', pin['sha256']):
        raise ValueError(f'Unexpected notice content for {source.name}')
    target.parent.mkdir(exist_ok=True, parents=True)
    target.write_bytes(text)


def install_inputs(app, lock, cache):
    folder = app/'legal/notices'
    if crates.members(cache/'yr-src', lambda p: p == 'Cargo.lock')['Cargo.lock'] != (folder/'yr-cargo-notice').read_bytes():
        raise ValueError('YARA-X Cargo.lock differs from the release source')
    for key, pin in lock.items():
        name = pin.get('sdist', '').replace('_', '-')
        if name in WHEEL_LOCKS:
            files = crates.members(cache/key, lambda path: path == 'Cargo.lock')
            (folder/f'{name}-wheel.lock').write_bytes(files['Cargo.lock'])
    (folder/'lzma-build.json').write_bytes((ROOT/'packaging/lzma-build.json').read_bytes())

    # The author supplies the SPDX declaration but no copyright line. Preserve
    # authorship evidence and the MIT conditions without inventing such a line.
    files = crates.members(cache/'reference-tinyzip-0.4.0',
                           lambda path: path in {'.cargo_vcs_info.json', 'Cargo.toml'})
    if (json.loads(files['.cargo_vcs_info.json'])['git']['sha1'] != TINYZIP or
            tomllib.loads(files['Cargo.toml'].decode())['package']['license'] != 'MIT'):
        raise ValueError('Review the tinyzip attribution')
    terms = (app/'rea/licenses/MIT-template.txt').read_text()
    (folder/'tinyzip-MIT.txt').write_text(
        'tinyzip 0.4.0\nMIT License\n\n'
        'Author credited in the upstream Git history for this release — Ophir LOJKINE\n'
        f'https://github.com/lovasoa/tinyzip/commits/{TINYZIP}/\n'
        'The crate declares MIT. Its archive contains no separate copyright notice.\n'
        'The following terms are reproduced from REA’s MIT template.\n\n'
        + terms[terms.index('Permission is hereby granted'):])


def build_manifests(app, lock):
    folder = app/'legal/notices'
    for path in sorted([folder/f'{k}-cargo-notice' for k in ('yr', 'kuna', 'wakaru')] +
                       [folder/f'{k}-wheel.lock' for k in WHEEL_LOCKS]):
        packages = tomllib.loads(path.read_text())['package']
        for item in packages:
            origin = item.get('source')
            if origin is None:
                continue  # first-party workspace member
            if origin == REGISTRY:
                yield path, item['name']+'-'+item['version'], item['checksum']
            elif not (origin.startswith('git+https://github.com/oxc-project/oxc.git?') and
                      item['name'].startswith('oxc_') and
                      lock['reference-oxc-license']['url'] ==
                      'https://raw.githubusercontent.com/oxc-project/oxc/'+origin.split('#')[-1]+'/LICENSE'):
                raise ValueError(f'Unreviewed Cargo dependency {origin}')
    path = folder/'lzma-build.json'
    lzma = json.loads(path.read_text())
    if (lzma['npm_sha256'] != lock['lzma']['sha256'] or
            not lock['lzma-src']['url'].endswith('/'+lzma['revision']) or not lzma['registry']):
        raise ValueError('Refresh LZMA release job evidence')
    rows = [lzma['first_party']]
    for name in lzma['registry']:
        rows.append(' '.join(name.rsplit('-', 1)))
    normalized = ''.join(line+'\n' for line in sorted(rows)).encode()
    if hashlib.sha256(normalized).hexdigest() != lzma['cache_origin']['normalized_list_sha256']:
        raise ValueError('LZMA inventory differs from upstream job records')
    for name, sha in lzma['registry'].items():
        yield path, name, sha


def validate_upstream(app, lock):
    folder = app/'legal/notices'
    bp = (folder/'aapt2-blueprint-notice').read_text()
    defaults = bp.split('name: "aapt2_defaults",', 1)[1].split('\n}', 1)[0]
    static = defaults.split('static_libs: [', 1)[1].split(']', 1)[0]
    if set(re.findall(r'"(lib[^"]+)"', static)) != AAPT2.keys() - {'libc++_static'} or (
            'stl: "libc++_static"' not in defaults or 'static_executable: true' not in bp):
        raise ValueError('Review the aapt2 static libraries')
    if 'android-16-release' not in (folder/'aapt2-build-notice').read_text():
        raise ValueError('Review the Apktool Android build branch')
    projects = tomllib.loads((folder/'frida-deps-notice').read_text())
    projects.pop('dependencies')
    for name, dep in projects.items():
        repo = dep['url'].removeprefix('https://github.com/').removesuffix('.git')
        prefix = f'https://raw.githubusercontent.com/{repo}/{dep["version"]}/'
        docs = [p for p in lock.values() if p.get('project') == name and p.get('notice_for') == 'Frida']
        if not docs or any(not p['url'].startswith(prefix) for p in docs):
            raise ValueError(f'Review Frida dependency notices for {name}')
    return sorted(projects)


def check(lock, files):
    expected = {'aapt2-'+suffix for suffix in AAPT2.values()}
    expected.update({'aapt2-darwin-clang-notice', 'aapt2-linux-clang-notice', 'aapt2-mingw-notice',
                     'aapt2-build-notice', 'aapt2-blueprint-notice', 'frida-deps-notice',
                     'reference-oxc-license', 'kuna-cargo-notice', 'wakaru-cargo-notice', 'yr-cargo-notice'})
    if expected - lock.keys():
        raise ValueError('Incomplete upstream license inputs')
    for key, pin in lock.items():
        if key.endswith(('-notice', '-license')):
            if files.get('legal/notices/'+key) != pin.get('payload_sha256', pin['sha256']):
                raise ValueError(f'Missing or altered upstream notice {key}')
    if files.get('legal/notices/lzma-build.json') != digest(ROOT/'packaging/lzma-build.json'):
        raise ValueError('Unrecognized LZMA build record')
    if any(not files.get('legal/notices/'+name+'-wheel.lock') for name in WHEEL_LOCKS):
        raise ValueError('Missing wheel Cargo lock')
