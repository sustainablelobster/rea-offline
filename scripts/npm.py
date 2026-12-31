"""Resolve REA's optional Frida import from its published npm lock, without running installers."""
import base64
import hashlib
import json
import re
import tarfile

from fetch import digest

BINDING = 'build/frida_binding.node'
COPYING = 'frida-ref-frida-COPYING-notice'
LICENSES = (COPYING, 'frida-core-notice', 'frida-gum-notice')
DOCUMENTS = (*LICENSES, 'frida-ref-frida-node-package.json-notice')


def data(archive, suffix):
    with tarfile.open(archive) as tar:
        for entry in tar:
            if entry.name.partition('/')[2] == suffix and entry.isfile():
                return tar.extractfile(entry).read()
    raise ValueError(f'Missing {suffix}')


def runtime(upstream):
    packages = json.loads(data(upstream, 'package-lock.json'))['packages']
    version = packages['']['optionalDependencies']['frida']
    if not re.fullmatch(r'\d+\.\d+\.\d+', version) or packages['node_modules/frida']['version'] != version:
        raise ValueError('REA and its lock disagree on Frida')
    # npm has already applied REA's overrides. Resolve by installed path,
    # never by requesting the latest release satisfying a semver range.
    result = {}
    todo = ['frida']
    while todo:
        name = todo.pop()
        if not re.fullmatch(r'(?:@[\w-]+/)?[\w-]+', name):
            raise ValueError(f'Unsupported npm name {name}')
        key = 'frida' if name == 'frida' else 'npm-' + name.lstrip('@').replace('/', '-')
        if key in result:
            if result[key]['npm'] != name:
                raise ValueError(f'Conflicting package key {key}')
            continue
        path = 'node_modules/' + name
        row = packages[path]
        url = row['resolved']
        if not url.startswith(f'https://registry.npmjs.org/{name}/-/') or not row['license']:
            raise ValueError(f'Invalid npm metadata for {path}')
        result[key] = dict(npm=name, version=row['version'], url=url,
                           integrity=row['integrity'], license=row['license'])
        for dep in row.get('dependencies', {}):
            if name == 'frida' and dep == 'prebuild-install':
                continue  # Replaced by the pinned release archive.
            if path+'/node_modules/'+dep in packages:
                raise ValueError(f'Nested npm dependency requires a separate install path for {dep}')
            todo.append(dep)
    return result


def verify(path, row):
    actual = base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode()
    if 'sha512-'+actual != row['integrity']:
        raise ValueError(f'npm integrity mismatch for {path.name}')


def binding_url(version, api):
    if not isinstance(api, int) or api <= 0:
        raise ValueError('Invalid Node-API version')
    return (f'https://github.com/frida/frida/releases/download/{version}/'
            f'frida-v{version}-napi-v{api}-linux-x64.tar.gz')


def refresh(folder, lock, tools, get):
    pins = runtime(folder/'upstream')
    for key, row in pins.items():
        path = folder/key
        path.write_bytes(get(row['url']))
        verify(path, row)
        row['sha256'] = digest(path)
        if key != 'frida':
            with tarfile.open(path) as tar:
                notice, = [m for m in tar if m.isfile() and
                           re.fullmatch(r'package/(LICENSE|COPYING)(\.md|\.txt)?', m.name, re.I)]
                row['notice'] = notice.name.split('/')[1]
                row['notice_sha256'] = hashlib.file_digest(tar.extractfile(notice), 'sha256').hexdigest()

    version = pins['frida']['version']
    api, = json.loads(data(folder/'frida', 'package.json'))['binary']['napi_versions']
    url = binding_url(version, api)
    release = json.loads(get('https://api.github.com/repos/frida/frida/releases/tags/'+version))
    asset, = [a for a in release['assets'] if a['browser_download_url'] == url]
    archive = folder/'frida-binding'
    archive.write_bytes(get(url))
    sha = digest(archive)
    if asset['digest'] != 'sha256:'+sha:
        raise ValueError('Frida release digest mismatch')
    with tarfile.open(archive) as tar:
        member, = tar.getmembers()
        if member.name != BINDING or not member.isfile():
            raise ValueError('Unexpected Frida binding archive')
        payload = hashlib.file_digest(tar.extractfile(member), 'sha256').hexdigest()
    pins['frida-binding'] = dict(url=url, version=version, sha256=sha, payload_sha256=payload, napi=api)
    for key in DOCUMENTS:
        original = lock[key]
        repo, _, filename = original['url'].rsplit('/', 2)
        url = f'{repo}/{version}/{filename}'
        pins[key] = original | dict(url=url, sha256=hashlib.sha256(get(url)).hexdigest())
    for key, pin in pins.items():
        old = lock.get(key)
        if old and old['url'] == pin['url'] and old['sha256'] != pin['sha256']:
            raise ValueError(f'Changed bytes at pinned URL for {key}')
    for key in [k for k, row in lock.items() if 'npm' in row]:
        del lock[key]
    lock.update(pins)
    tools['frida'] = dict(version=version, license=pins['frida']['license'], github='frida/frida')


def runtime_file(name):
    # Exclude Frida's build scripts and cross-platform fixtures.
    return name == 'package/package.json' or name.startswith('package/build/src/')


def install(cache, modules, lock, unpack):
    pins = runtime(cache/'upstream')
    if pins.keys() != {k for k, v in lock.items() if 'npm' in v}:
        raise ValueError('Incomplete npm runtime graph')
    for key, row in pins.items():
        if not row.items() <= lock[key].items():
            raise ValueError(f'Pin differs from REA package-lock.json for {key}')
        verify(cache/key, row)
        target = modules/row['npm']
        target.mkdir(parents=True)
        unpack(cache/key, target, select=runtime_file if key == 'frida' else None)
    unpack(cache/'frida-binding', modules/'frida', strip=False, select=lambda name: name == BINDING)


def check_pins(lock, tools):
    frida = lock['frida']
    binding = lock['frida-binding']
    version = frida['version']
    if (frida['npm'] != 'frida' or tools['frida']['version'] != version or
            tools['frida']['license'] != frida['license'] or binding['version'] != version or
            binding['url'] != binding_url(version, binding['napi']) or
            not re.fullmatch('[0-9a-f]{64}', binding['payload_sha256'])):
        raise ValueError('Inconsistent Frida package, binding or inventory')
    for key in DOCUMENTS:
        if lock[key]['url'].rsplit('/', 2)[-2] != version:
            raise ValueError(f'Stale notice for {key}')


def notices(lock, key):
    if key == 'frida':
        return {'legal/notices/'+k: lock[k]['sha256'] for k in LICENSES}
    row = lock[key]
    return {'rea/node_modules/'+row['npm']+'/'+row['notice']: row['notice_sha256']}


def evidence(app, lock, notice_files):
    packages = {}
    for key, row in lock.items():
        if 'npm' not in row:
            continue
        path = 'node_modules/'+row['npm']+'/package.json'
        pkg = json.loads((app/'rea'/path).read_text())
        if (pkg['name'], pkg['version'], pkg['license']) != (row['npm'], row['version'], row['license']):
            raise ValueError(f'Unexpected npm manifest for {key}')
        for name, sha in notices(lock, key).items():
            if digest(app/name) != sha or not (app/name).stat().st_size:
                raise ValueError(f'Invalid npm notice for {key}')
            notice_files[name] = sha
        packages[path] = key
    manifest = json.loads((app/'rea/package.json').read_text())
    if manifest['optionalDependencies']['frida'] != lock['frida']['version']:
        raise ValueError('Packaged Frida differs from REA')
    sha = digest(app/'rea/node_modules/frida'/BINDING)
    if sha != lock['frida-binding']['payload_sha256']:
        raise ValueError('Unexpected Frida native binding')
    return packages, sha
