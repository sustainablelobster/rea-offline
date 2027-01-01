"""Match native mitmdump files to the release's Python lock, without running installers."""
import base64
import csv
from email.parser import BytesParser
import hashlib
from io import BytesIO
import json
import re
import tarfile
import tomllib
from zipfile import ZipFile

import evidence
import frozen


def member(blob, suffix):
    with tarfile.open(fileobj=BytesIO(blob)) as archive:
        item, = (m for m in archive if m.isfile() and (m.name == suffix or m.name.endswith('/'+suffix)))
        return archive.extractfile(item).read()


def download(ref, get):
    if not ref['url'].startswith('https://files.pythonhosted.org/packages/'):
        raise ValueError('Unexpected wheel or source location')
    raw = get(ref['url'])
    sha = hashlib.sha256(raw).hexdigest()
    if ref['hash'] != 'sha256:'+sha:
        raise ValueError(f"Invalid uv.lock checksum for {ref['url'].rsplit('/', 1)[1]}")
    return raw, dict(url=ref['url'], sha256=sha)


def wheel_references(wheel, references):
    for path in wheel.namelist():
        if '.dist-info/sboms/' not in path or not path.endswith('.cyclonedx.json'):
            continue
        for component in json.loads(wheel.read(path))['components']:
            if component['bom-ref'].startswith('path+file:'):
                continue
            name, version = component['name'], component['version']
            if (not component['bom-ref'].startswith('registry+https://github.com/rust-lang/crates.io-index#')
                    or not re.fullmatch(r'[a-zA-Z0-9_-]+', name)
                    or not re.fullmatch(r'[0-9]+[.][a-zA-Z0-9.+_-]+', version)):
                raise ValueError(f'Unsupported Rust reference {name}')
            sha, = (h['content'] for h in component['hashes'] if h['alg'] == 'SHA-256')
            if references.setdefault((name, version), sha) != sha:
                raise ValueError(f'Conflicting Rust checksums for {name}')


def refresh_references(lock, references, get):
    # A crate also used by another binary or manifest must outlive this wheel.
    expected = {f'{name}-{version}' for name, version in references}
    for key, row in list(lock.items()):
        if row.get('mitmdump_only') and row['reference'] not in expected:
            del lock[key]
    for (name, version), sha in sorted(references.items()):
        identity = f'{name}-{version}'
        key = 'reference-'+identity
        existing = lock.get(key) or lock.get('crate-'+identity+'-src')
        if existing:
            if existing['sha256'] != sha:
                raise ValueError(f'Conflicting Rust reference {identity}')
            continue
        url = f'https://static.crates.io/crates/{name}/{identity}.crate'
        raw = get(url)
        if hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError(f'Wrong crate hash for {identity}')
        row = dict(url=url, sha256=sha, reference=identity, mitmdump_only=True)
        with tarfile.open(fileobj=BytesIO(raw)) as archive:
            evidence.rust_notice(archive, row)
        lock[key] = row


def wheel_pin(package, previous, native, references, get):
    # An unchanged wheel is reusable only if it still owns the same bytes.
    for ref in sorted(package['wheels'], key=lambda w: (w['url'] != previous['url'], w['url'])):
        url = ref['url']
        if 'manylinux' not in url or 'x86_64' not in url:
            continue
        raw, pin = download(ref, get)
        with ZipFile(BytesIO(raw)) as wheel:
            members = {}
            for path in wheel.namelist():
                name = path.split('.data/scripts/')[-1]
                if frozen.native_member(name):
                    if name in members:
                        raise ValueError(f'Duplicate wheel member {name}')
                    members[name] = hashlib.sha256(wheel.read(path)).hexdigest()
            if not members or not members.items() <= native.items():
                continue
            metadata, = (p for p in wheel.namelist() if p.endswith('.dist-info/METADATA'))
            meta = BytesParser().parsebytes(wheel.read(metadata), headersonly=True)
            if (meta['Name'].lower().replace('_', '-') != package['name'] or meta['Version'] != package['version']
                    or not any('.dist-info/' in p and p.endswith('/LICENSE') for p in wheel.namelist())):
                raise ValueError(f"Review wheel metadata for {package['name']}")
            wheel_references(wheel, references)
            return dict(pin, members=members, frozen=package['name'], version=package['version'],
                        license=meta.get('License-Expression') or previous['license'])
    raise ValueError(f"No matching Linux wheel for {package['name']} {package['version']}")


def local_extensions(files, record, name):
    # MarkupSafe is built from source by upstream. Only its existing extension
    # is allowed here, and its installed RECORD must account for the exact file.
    row, = (row for row in csv.reader(files[record].decode().splitlines()) if row[0] == name)
    sha = hashlib.sha256(files[name]).digest()
    encoded = base64.urlsafe_b64encode(sha).decode().rstrip('=')
    if row[1:] != ['sha256='+encoded, str(len(files[name]))]:
        raise ValueError('MarkupSafe differs from its installed RECORD')
    return {name: sha.hex()}


def refresh_runtime(lock, components, files, get):
    python, = (c for c in components if c['parent'] == 'mitmdump' and c['name'] == 'CPython')
    openssl, = (c for c in components if c['parent'] == 'mitmdump' and c['name'] == 'OpenSSL')
    abi = python['version'].rsplit('.', 1)[0]
    data = files[f'libpython{abi}.so.1.0']
    py, = set(re.findall(rb'\x00(' + re.escape(abi.encode()) + rb'\.\d+)\x00', data))
    ssl, = set(re.findall(rb'OpenSSL (\d+\.\d+\.\d+) \d+ [A-Za-z]+ \d{4}', data))
    for item, version, key in [(python, py.decode(), 'mitmdump-python-license'),
                               (openssl, ssl.decode(), 'mitmdump-openssl-license')]:
        if item['version'] != version:
            url = lock[key]['url'].replace(item['version'], version)
            lock[key] = dict(url=url, sha256=hashlib.sha256(get(url)).hexdigest())
            item['version'] = version


def refresh(lock, components, blob, source, get):
    packages = tomllib.loads(member(source, 'uv.lock').decode())['package']

    def package(name):
        matches = [pkg for pkg in packages if pkg['name'] == name]
        if len(matches) != 1:
            raise ValueError(f'Expected one {name} in mitmproxy uv.lock')
        return matches[0]

    record = f"markupsafe-{package('markupsafe')['version']}.dist-info/RECORD"
    extension, = lock['mitmdump']['local_extensions']
    if not re.fullmatch(r'markupsafe/_speedups\.cpython-\d+-x86_64-linux-gnu\.so', extension):
        raise ValueError('Unexpected locally built extension')
    python, = (c['version'] for c in components if c['parent'] == 'mitmdump' and c['name'] == 'CPython')
    lib = 'libpython'+python.rsplit('.', 1)[0]+'.so.1.0'
    files = frozen.payloads(member(blob, 'mitmdump'), (lib, record))
    refresh_runtime(lock, components, files, get)
    native = {n: hashlib.sha256(b).hexdigest() for n, b in files.items() if frozen.native_member(n)}
    local = local_extensions(files, record, extension)
    expected = dict(local)
    references = {}
    for key, old in lock.items():
        if 'frozen' not in old:
            continue
        pkg = package(old['frozen'])
        row = wheel_pin(pkg, old, native, references, get)
        if expected.keys() & row['members'].keys():
            raise ValueError(f"Duplicate native member in {pkg['name']}")
        expected.update(row['members'])
        lock[key] = row
        if pkg['name'] == 'pylsqpack':
            raw, lock[key+'-src'] = download(pkg['sdist'], get)
            if not member(raw, 'vendor/ls-qpack/LICENSE').strip():
                raise ValueError('Missing ls-qpack notice')
    if native != expected:
        raise ValueError(f'Unaccounted mitmdump extensions: {sorted(native.keys() - expected.keys())}')
    refresh_references(lock, references, get)
    return {'local_extensions': local}
