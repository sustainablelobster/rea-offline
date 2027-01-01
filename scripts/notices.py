"""Collect original license texts and keep upstream build inputs separate from installed software."""
import base64
import hashlib
import json
import re
import tarfile
import tomllib
from pathlib import Path
from zipfile import ZipFile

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
    key, = [k for k, v in lock.items() if v.get('reference', '').startswith('tinyzip-') and 'revision' in v]
    revision = lock[key]['revision']
    files = crates.members(cache/key,
                           lambda path: path in {'.cargo_vcs_info.json', 'Cargo.toml'})
    if (json.loads(files['.cargo_vcs_info.json'])['git']['sha1'] != revision or
            tomllib.loads(files['Cargo.toml'].decode())['package']['license'] != 'MIT'):
        raise ValueError('Review the tinyzip attribution')
    terms = (app/'rea/licenses/MIT-template.txt').read_text()
    (folder/'tinyzip-MIT.txt').write_text(
        f"{lock[key]['reference'].replace('-', ' ')}\nMIT License\n\n"
        'Author credited in the upstream Git history for this release — Ophir LOJKINE\n'
        f'https://github.com/lovasoa/tinyzip/commits/{revision}/\n'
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


def android_release(guide):
    releases = re.findall(r'^\s*\* aapt2 - `android-(\d+)-release`\s*$', guide, re.M)
    if releases not in (['16'], ['17']):
        raise ValueError('Review the Apktool Android build branch')
    return releases[0]


def aapt2_libraries(lock):
    tags = set()
    for key, row in lock.items():
        if key.startswith('aapt2-') and row.get('notice_format') == 'gitiles':
            tag, = re.findall(r'/android-(\d+)\.0\.0_r1/', row['url'])
            tags.add(tag)
    if tags == {'16'}:
        return AAPT2
    if tags != {'17'}:
        raise ValueError('Inconsistent aapt2 notice versions')
    libs = AAPT2.copy()
    libs['libprotobuf-cpp-lite'] = libs.pop('libprotobuf-cpp-full')
    libs['android.content.res.flags-aconfig-cc-host-ro'] = 'framework-notice'
    return libs


def validate_aapt2(bp, guide, lock):
    release = android_release(guide)
    if f'/android-{release}.0.0_r1/' not in lock['aapt2-linux-clang-notice']['url']:
        raise ValueError('Android notices differ from the build branch')
    defaults = bp.split('name: "aapt2_defaults",', 1)[1].split('\n}', 1)[0]
    binary = bp.split('name: "aapt2",', 1)[1].split('\n}', 1)[0]
    # Both releases have common defaults. Android 17 moves some libraries to
    # target.host and adds device-only dependencies that do not ship here.
    common, = re.findall(r'^    static_libs: \[([^\]]+)\]', defaults, re.M)
    host = re.findall(r'\bhost: \{\s*static_libs: \[([^\]]+)\]', defaults)
    libs = set(re.findall(r'"([^"]+)"', common + ''.join(host)))
    if (libs != aapt2_libraries(lock).keys() - {'libc++_static'} or
            'stl: "libc++_static"' not in defaults or 'static_executable: true' not in binary):
        raise ValueError('Review the aapt2 static libraries')


def validate_upstream(app, lock):
    folder = app/'legal/notices'
    validate_aapt2((folder/'aapt2-blueprint-notice').read_text(),
                   (folder/'aapt2-build-notice').read_text(), lock)


def check(lock, files):
    expected = {'aapt2-'+suffix for suffix in AAPT2.values()}
    expected.update({'aapt2-darwin-clang-notice', 'aapt2-linux-clang-notice', 'aapt2-mingw-notice',
                     'aapt2-build-notice', 'aapt2-blueprint-notice', 'frida-ref-frida-COPYING-notice',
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


def ghidra_licenses(ghidra, target):
    for path in ghidra.rglob('*-src.zip'):
        with ZipFile(path) as archive:
            for name in archive.namelist():
                if not name.endswith('/') and re.match(r'license|notice|copying|copyright', Path(name).name, re.I):
                    dest = target/path.name/Path(name).name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with dest.open('xb') as f:
                        f.write(archive.read(name))


def firmware_licenses(sources, target):
    """Keep the firmware notices when the Nix sources move out of the image."""
    for name in ('libdeflate/COPYING', 'sasquatch/COPYING', 'sasquatch/squashfs-tools/LICENSE',
                 'sasquatch/debian/copyright', 'nixpkgs/COPYING'):
        (target/name).parent.mkdir(parents=True, exist_ok=True)
        (target/name).write_bytes((sources/name).read_bytes())
    for package in ('xz', 'glibc', 'erofs-utils'):
        archive, = sources.glob(package + '-*.tar.*')
        terms = crates.members(archive, lambda p: '/' not in p and p.startswith(('COPYING', 'LICENSE')))
        if not terms:
            raise ValueError(f'Missing {package} notices')
        (target/package).mkdir()
        for name, data in terms.items():
            (target/package/name).write_bytes(data)


def crate_licenses(sources, lock, app):
    """Preserve license files even when a crate has no separate notice download."""
    supplements = crates.supplements(sources, lock)
    for key, pin in lock.items():
        if 'crate' not in pin:
            continue
        if key in supplements:
            text = supplements[key].encode()
        elif pin['crate'] == 'pathfinder_simd':
            text = b'\n'.join((app/'legal/notices'/name).read_bytes() for name in crates.PATHFINDER_LICENSES)
        else:
            files = crates.members(sources/key, lambda p: re.match(
                r'licen[cs]e|copying|copyright|unlicense|notice', p.split('/')[-1], re.I))
            text = b'\n\n'.join(name.encode() + b'\n' + data for name, data in sorted(files.items()))
        if not text.strip():
            raise ValueError(f'Missing license for {key}')
        (app/crates.notice_path(key)).write_bytes(text)
