"""Identify dependencies in the two Android fat JARs without treating metadata as byte matches."""
from collections import defaultdict
import hashlib
from pathlib import Path
import re
from zipfile import ZipFile

import component_licenses as terms
from fetch import digest

PARENTS = ('apktool', 'jadx-mcp')
NOTICE = re.compile(r'(^|/)(license|notice|copying)(\..*)?$', re.I)
EMPTY = 'com.google.guava:listenablefuture:9999.0-empty-to-avoid-conflict-with-guava'


def coordinates(jar):
    result = {}
    for item in jar.infolist():
        if not item.filename.endswith('/pom.properties'):
            continue
        raw = jar.read(item)
        attrs = dict(line.split('=', 1) for line in raw.decode().splitlines() if '=' in line)
        group, name, version = (attrs[k] for k in ('groupId', 'artifactId', 'version'))
        identity = f'{group}:{name}:{version}'
        if item.filename != f'META-INF/maven/{group}/{name}/pom.properties' or identity in result:
            raise ValueError(f'Invalid or duplicate Maven identity {identity}')
        result[identity] = hashlib.sha256(raw).hexdigest()
    return result


def original_headers(path):
    # Preserve each distinct upstream header verbatim, including different
    # copyright holders within the same artifact.
    headers = defaultdict(list)
    with ZipFile(path) as jar:
        for name in sorted(jar.namelist()):
            if name.endswith('.java'):
                for text in re.findall(rb'/\*.*?\*/', jar.read(name), re.S):
                    if b'Copyright' in text:
                        headers[text].append(name)
    if not headers:
        raise ValueError(f'Missing attribution in {path.name}')
    return b'\n\n'.join('\n'.join(names).encode()+b'\n'+text for text, names in headers.items()) + b'\n'


def install(app, lock, cache):
    # Reference JARs are build inputs. Apktool optimizes its dependencies,
    # while the shipped JADX classes can be compared byte for byte.
    with ZipFile(app/'jadx-mcp.jar') as server:
        embedded = coordinates(server)
        for key, pin in lock.items():
            if 'maven' not in pin:
                continue
            identity = pin['maven']
            dest = app/'legal/notices'/key
            dest.mkdir(parents=True)
            with ZipFile(cache/key) as jar:
                if set(coordinates(jar)) != {identity}:
                    raise ValueError(f'Unexpected Maven reference {key}')
                classes = [n for n in jar.namelist() if n.endswith('.class') and not n.endswith('module-info.class')]
                if bool(classes) == (identity == EMPTY):
                    raise ValueError(f'Review Maven class inventory for {identity}')
                if identity in embedded and any(server.read(n) != jar.read(n) for n in classes):
                    raise ValueError(f'JADX class mismatch for {identity}')
                for member in jar.infolist():
                    if NOTICE.search(member.filename) or member.filename.endswith('/pom.xml'):
                        with (dest/Path(member.filename).name).open('xb') as out:
                            out.write(jar.read(member))
            if key+'-headers' in lock:
                (dest/'source-notices.txt').write_bytes(original_headers(cache/(key+'-headers')))
            if not any(dest.iterdir()):
                raise ValueError(f'Missing Maven evidence for {identity}')


def prebuilt(jar):
    resources = {}
    for m in jar.infolist():
        if m.filename.startswith('prebuilt/') and not m.is_dir():
            if m.filename in resources:
                raise ValueError(f'Duplicate resource {m.filename}')
            resources[m.filename] = dict(size=m.file_size, sha256=hashlib.sha256(jar.read(m)).hexdigest())
    return resources


def inventory(app, lock):
    pins = {pin['maven']: k for k, pin in lock.items() if 'maven' in pin}
    packages, resources = {}, {}
    for parent in PARENTS:
        path = app/(parent+'.jar')
        if digest(path) != lock[parent]['sha256']:
            raise ValueError(f'Changed {parent} archive')
        with ZipFile(path) as jar:
            for identity, sha in coordinates(jar).items():
                if identity not in pins:
                    raise ValueError(f'Unreviewed Maven identity {identity}')
                key = pins[identity]
                if identity not in packages:
                    files = {str(p.relative_to(app)): digest(p) for p in sorted((app/'legal/notices'/key).iterdir())}
                    packages[identity] = dict(input=key, notices=files, parents={})
                packages[identity]['parents'][path.name] = sha
            if parent == 'apktool':
                resources = prebuilt(jar)
    if packages.keys() != pins.keys() or resources != lock['apktool']['resources']:
        raise ValueError('Review Android embedded packages and platform resources')
    return dict(packages=packages, resources=resources)


def components(lock, packages):
    for identity, row in sorted(packages.items()):
        if identity == EMPTY:
            continue
        group, name, version = identity.split(':')
        props = terms.properties('Maven dependency metadata and upstream notices', row['notices'])
        for parent in sorted(row['parents']):
            kind = 'class bytes' if parent == 'jadx-mcp.jar' else 'metadata only'
            props.append({'name': 'rea:embedded-in', 'value': f'{parent} ({kind})'})
        yield dict(type='library', group=group, name=name, version=version,
                   purl=f'pkg:maven/{group}/{name}@{version}', properties=props,
                   licenses=terms.names([lock[row['input']]['license']]))


def check(lock, data, sbom):
    expected = {v['maven']: k for k, v in lock.items() if 'maven' in v}
    records = data['android']['packages']
    if (not expected or expected != {k: v['input'] for k, v in records.items()}
            or data['android']['resources'] != lock['apktool']['resources']):
        raise ValueError('Incomplete Android evidence')
    for row in records.values():
        if not row['parents'] or not row['notices'] or any(
                data['notice_files'].get(p) != sha for p, sha in row['notices'].items()):
            raise ValueError(f"Missing Maven notices for {row['input']}")
    if any(item not in sbom['components'] for item in components(lock, records)):
        raise ValueError('Missing Android SBOM component')
