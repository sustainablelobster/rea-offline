"""Resolve the two Android JARs together so shared Maven dependencies survive an update."""
import base64
import hashlib
from io import BytesIO
import json
import re
from zipfile import ZipFile

import android
import notices

FRAMEWORK = 'iBotPeaches/platform_frameworks_base'
MAVEN = 'https://repo.maven.apache.org/maven2/'


def refresh_maven(lock, required, get):
    current = {row['maven']: key for key, row in lock.items() if 'maven' in row}
    for identity in sorted(required - current.keys()):
        group, name, version = identity.split(':')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]*', version):
            raise ValueError(f'Invalid Maven version for {name}')
        # Carry the attribution strategy only within a known group and artifact.
        previous = {(lock[k]['license'], k+'-headers' in lock)
                    for coord, k in current.items() if coord.rsplit(':', 1)[0] == f'{group}:{name}'}
        if len(previous) != 1:
            raise ValueError(f'Review Maven notices for {identity}')
        license_name, headers = previous.pop()
        key = f'maven-{name}-{version}'
        if key in lock:
            raise ValueError(f'Duplicate Maven reference {key}')
        base = f'{MAVEN}{group.replace(".", "/")}/{name}/{version}/{name}-{version}'
        url = base+'.jar'
        raw = get(url)
        with ZipFile(BytesIO(raw)) as jar:
            if set(android.coordinates(jar)) != {identity}:
                raise ValueError(f'Unexpected Maven reference {identity}')
            if not headers and not any(android.NOTICE.search(n) or n.endswith('/pom.xml') for n in jar.namelist()):
                raise ValueError(f'Missing Maven notices for {identity}')
        lock[key] = dict(maven=identity, license=license_name, url=url, sha256=hashlib.sha256(raw).hexdigest())
        if headers:
            url = base+'-sources.jar'
            raw = get(url)
            android.original_headers(BytesIO(raw))
            lock[key+'-headers'] = dict(url=url, sha256=hashlib.sha256(raw).hexdigest())
    for identity in current.keys() - required:
        key = current[identity]
        del lock[key]
        lock.pop(key+'-headers', None)


def refresh_notices(lock, components, version, clang, libpng, get):
    guide_url = f'https://raw.githubusercontent.com/iBotPeaches/Apktool/v{version}/INTERNAL.md'
    guide = get(guide_url)
    release = notices.android_release(guide.decode())
    branch = 'apktool-' + version.rsplit('.', 1)[0]
    revision = json.loads(get(f'https://api.github.com/repos/{FRAMEWORK}/branches/{branch}'))['commit']['sha']
    if not re.fullmatch('[a-f0-9]{40}', revision):
        raise ValueError('Invalid Android framework revision')
    for key, row in lock.items():
        if not key.startswith('aapt2-'):
            continue
        url = row['url']
        if key == 'aapt2-build-notice':
            url = guide_url
        elif key == 'aapt2-libpng-license':
            url = f'https://raw.githubusercontent.com/pnggroup/libpng/v{libpng}/LICENSE'
        elif row.get('notice_format') == 'gitiles':
            url = re.sub(r'/android-\d+\.0\.0_r1/', f'/android-{release}.0.0_r1/', url)
            url = re.sub(r'/clang-r[0-9a-z]+/', f'/clang-{clang}/', url)
        elif FRAMEWORK in url:
            url = re.sub(r'/[a-f0-9]{40}/', f'/{revision}/', url)
        else:
            raise ValueError(f'Unexpected aapt2 input {key}')
        raw = guide if url == guide_url else get(url)
        if not raw.strip():
            raise ValueError(f'Empty aapt2 notice {key}')
        row.update(url=url, sha256=hashlib.sha256(raw).hexdigest())
        if row.get('notice_format') == 'gitiles':
            row['payload_sha256'] = hashlib.sha256(base64.b64decode(raw, validate=True)).hexdigest()
        if key == 'aapt2-blueprint-notice':
            blueprint = raw.decode()
    notices.validate_aapt2(blueprint, guide.decode(), lock)
    png, = (c for c in components if c['parent'] == 'apktool' and c['name'] == 'libpng')
    png['version'] = libpng


def refresh(lock, components, version, blob, get):
    with ZipFile(BytesIO(blob)) as jar:
        required = set(android.coordinates(jar))
        resources = android.prebuilt(jar)
        if resources.keys() != lock['apktool']['resources'].keys():
            raise ValueError('Review the Apktool platform resource list')
        binaries = [jar.read(n) for n in resources if n.endswith(('/aapt2', '/aapt2.exe'))]
        versions = [re.search(rb'libpng version (\d+\.\d+\.\d+)', b) for b in binaries]
        if not all(versions):
            raise ValueError('Missing libpng version in aapt2')
        png, = {v[1].decode() for v in versions}
        clang, = set(re.findall(rb'based on (r[0-9]+[a-z]*)\)', jar.read('prebuilt/linux/aapt2')))
    with ZipFile(BytesIO(get(lock['jadx-mcp']['url']))) as server:
        required.update(android.coordinates(server))
    refresh_maven(lock, required, get)
    refresh_notices(lock, components, version, clang.decode(), png, get)
    return {'resources': resources}
