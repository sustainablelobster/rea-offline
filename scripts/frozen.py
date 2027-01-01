"""Verify native wheel members in mitmdump's PyInstaller archive without executing it."""
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import struct
import tarfile
import tomllib
from zipfile import ZipFile
import zlib

import component_licenses as terms
from fetch import ROOT, digest


def native_member(name):
    return name.endswith('.so') or name == 'mitmproxy-linux-redirector'


def payloads(raw, extra=()):
    # PyInstaller's cookie precedes optional trailing ELF data. Never extract
    # member paths or import objects from the frozen Python archive.
    cookie = struct.Struct('!8sIIII64s')
    pos = raw.rfind(b'MEI\014\013\012\013\016')
    if pos < 0 or pos + cookie.size > len(raw):
        raise ValueError('Missing mitmdump archive cookie')
    _, size, offset, length, version, _ = cookie.unpack_from(raw, pos)
    start = pos+cookie.size-size
    cursor = start+offset
    end = cursor+length
    python, = [c['version'] for c in json.loads((ROOT/'packaging/components.json').read_text())
               if c['parent'] == 'mitmdump' and c['name'] == 'CPython']
    if version != int(''.join(python.split('.')[:2])) or start < 0 or not start < cursor < end <= pos:
        raise ValueError('Review mitmdump archive layout or interpreter')
    output = {}
    while cursor < end:
        if cursor+18 > end:
            raise ValueError('Truncated archive record')
        n, off, packed, unpacked, compressed, _ = struct.unpack_from('!IIIIBc', raw, cursor)
        if n <= 18 or cursor+n > end or off+packed > offset or compressed > 1:
            raise ValueError('Invalid archive member')
        name = raw[cursor+18:cursor+n].rstrip(b'\0').decode()
        cursor += n
        if not native_member(name) and name not in extra:
            continue
        if name in output or unpacked > 128*1024*1024:
            raise ValueError(f'Invalid extension {name}')
        data = raw[start+off:start+off+packed]
        if compressed:
            stream = zlib.decompressobj()
            data = stream.decompress(data, unpacked+1)
            if not stream.eof or stream.unused_data:
                raise ValueError(f'Invalid compressed member {name}')
        if len(data) != unpacked:
            raise ValueError(f'Wrong size for {name}')
        output[name] = data
    return output


def native_members(path):
    return {name: hashlib.sha256(data).hexdigest() for name, data in payloads(path.read_bytes()).items()}


def install(app, lock, cache):
    with tarfile.open(cache/'mitmdump-src') as archive:
        source, = (m for m in archive if m.name.partition('/')[2] == 'uv.lock')
        packages = tomllib.loads(archive.extractfile(source).read().decode())['package']
    for key, row in lock.items():
        if 'frozen' not in row:
            continue
        pkg, = (p for p in packages if (p['name'], p.get('version')) == (row['frozen'], row['version']))
        if not any(w['url'] == row['url'] and w['hash'] == 'sha256:'+row['sha256'] for w in pkg['wheels']):
            raise ValueError(f'Wheel does not match mitmproxy lock for {key}')
        dest = app/'legal/notices'/key
        dest.mkdir()
        with ZipFile(cache/key) as jar:
            for member, expected in row['members'].items():
                original, = (n for n in jar.namelist() if n == member or n.endswith('.data/scripts/'+member))
                if hashlib.sha256(jar.read(original)).hexdigest() != expected:
                    raise ValueError(f'Wrong frozen reference {member}')
            for name in jar.namelist():
                if not name.endswith('/') and '.dist-info/' in name and (
                        Path(name).name.startswith(('LICENSE', 'NOTICE', 'COPYING')) or
                        '/sboms/' in name or name.endswith('/METADATA')):
                    with (dest/Path(name).name).open('xb') as output:
                        output.write(jar.read(name))
        if pkg['name'] == 'pylsqpack':
            src = lock[key+'-src']
            if pkg['sdist']['hash'] != 'sha256:'+src['sha256']:
                raise ValueError('Wrong pylsqpack source')
            with tarfile.open(cache/(key+'-src')) as tar:
                license_file, = (m for m in tar if m.name.endswith('/vendor/ls-qpack/LICENSE'))
                (dest/'LICENSE-ls-qpack').write_bytes(tar.extractfile(license_file).read())


def inventory(app, lock):
    members = native_members(app/'bin/mitmdump')
    expected = dict(lock['mitmdump']['local_extensions'])
    packages = {}
    for key, row in lock.items():
        if 'frozen' not in row:
            continue
        folder = app/'legal/notices'/key
        meta = BytesParser().parsebytes((folder/'METADATA').read_bytes(), headersonly=True)
        if (meta['Name'].lower().replace('_', '-'), meta['Version']) != (row['frozen'], row['version']):
            raise ValueError(f'Conflicting wheel metadata for {key}')
        if not (folder/'LICENSE').is_file() or expected.keys() & row['members'].keys():
            raise ValueError(f'Missing license or repeated extension for {key}')
        expected.update(row['members'])
        packages[key] = {str(p.relative_to(app)): digest(p) for p in sorted(folder.iterdir())}
    if members != expected:
        raise ValueError('Review changed mitmdump native extensions')
    return dict(packages=packages, members=members)


def components(lock, packages):
    for key, files in sorted(packages.items()):
        row = lock[key]
        scope = 'mitmdump native extension matched to locked wheel'
        props = terms.properties(scope, files) + [{'name': 'rea:embedded-in', 'value': 'mitmdump'}]
        yield dict(type='library', name=row['frozen'], version=row['version'],
                   licenses=terms.names([row['license']]), properties=props,
                   purl=f"pkg:pypi/{row['frozen']}@{row['version']}")


def check(lock, data, sbom):
    records = data['frozen']
    packages = records['packages']
    expected = dict(lock['mitmdump']['local_extensions'])
    if not packages or packages.keys() != {k for k, v in lock.items() if 'frozen' in v}:
        raise ValueError('Incomplete frozen package inventory')
    for key, files in packages.items():
        expected.update(lock[key]['members'])
        if ('legal/notices/'+key+'/LICENSE' not in files or
                any(data['notice_files'].get(p) != sha for p, sha in files.items())):
            raise ValueError(f'Missing frozen notices for {key}')
    if records['members'] != expected or any(c not in sbom['components'] for c in components(lock, packages)):
        raise ValueError('Inconsistent mitmdump evidence')
