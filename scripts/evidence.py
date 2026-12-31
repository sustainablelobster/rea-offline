"""Reconstruct component evidence from files shipped in the AppDir."""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib

import component_licenses
import crates
from fetch import digest


def readelf(flag, binary):
    return subprocess.check_output(['readelf', flag, binary], env={'LC_ALL': 'C', 'PATH': os.environ['PATH']}, text=True)


def check_runtime(lock, cache):
    # The version evidence in REVIEW.md applies only to this upstream build.
    expected = {'libfuse': '3.15.0', 'squashfuse': '0.5.2', 'mimalloc': '2.1.7',
                'musl': '1.2.5', 'zlib': '1.3.1', 'zstd': '1.5.6'}
    if {v['library']: v['version'] for v in lock.values() if 'library' in v} != expected:
        raise ValueError('Review AppImage static library versions')
    if {v['recipe'] for v in lock.values() if 'recipe' in v} != expected.keys() - {'libfuse', 'squashfuse'}:
        raise ValueError('Check Alpine source recipes')
    for key in ('runtime', 'runtime-debug'):
        if 'Build ID: a87aaf5da1bf2ef30becedd1aa58e217818fb503' not in readelf('-n', cache/key):
            raise ValueError('Recheck linked AppImage libraries against matching release symbols')
    for key, entry in lock.items():
        if 'recipe' not in entry:
            continue
        name = entry['recipe']
        members = re.findall(r'^([a-f0-9]{128})  (\S+)$', (cache/key).read_text(), re.M)
        version = lock[f'runtime-{name}-src']['version']
        if not members or members[0][1] != f'{name}-{version}.tar.gz':
            raise ValueError(f'Check Alpine version in {key}')
        for i, (expected, filename) in enumerate(members):
            suffix = '-' + filename if i else ''
            path = f'runtime-{name}{suffix}-src'
            if path not in lock or hashlib.sha512((cache/path).read_bytes()).hexdigest() != expected:
                raise ValueError(f'Alpine source mismatch for {path}')


def crate_notices(lock, app):
    if digest(app/crates.APACHE_TEXT) != crates.APACHE_SHA256:
        raise ValueError('Review the Apache license text for crc32c')
    paths = ['legal/notices/' + key for key in crates.PATHFINDER_LICENSES]
    for path in paths:
        if digest(app/path) != lock[Path(path).name]['sha256']:
            raise ValueError(f'Unexpected Pathfinder license {path}')
    extra = {'crate-pathfinder_simd-0.5.4-src': paths}
    for key, expected in crates.supplements(app/'legal/sources').items():
        path = crates.notice_path(key)
        if (app/path).read_bytes() != expected.encode():
            raise ValueError(f'Supplement does not match {key}')
        extra[key] = [path, crates.APACHE_TEXT] if key == crates.CRC else [path, *paths]
    return extra


def binwalk(lock, app):
    binary = app/'firmware/bin/binwalk'
    sources = app/'legal/sources'
    if crates.pins(binary, sources/'binwalk-src') != {k: v for k, v in lock.items() if 'crate' in v}:
        raise ValueError('Review Binwalk Rust dependencies and refresh the crate lock')
    packages = crates.graph(binary)
    supplements = crate_notices(lock, app)
    result = {}
    for node in packages:
        if node.get('root'):
            continue
        name, version = node['name'], node['version']
        key = f'crate-{name}-{version}-src'
        with tarfile.open(sources/key) as tar:
            pkg = tomllib.loads(tar.extractfile(f'{name}-{version}/Cargo.toml').read().decode())['package']
            if (name, version) != (pkg['name'], pkg['version']):
                raise ValueError(f'Unexpected Cargo package {key}')
            notices = sorted(m.name for m in tar if m.isfile() and
                             re.match(r'licen[sc]e|copying|copyright|unlicense|notice', Path(m.name).name, re.I))
            headers = sorted(m.name for m in tar if not notices and m.isfile() and m.name.endswith('.rs')
                             and re.search(rb'copyright|licensed under', tar.extractfile(m).read(), re.I))
        result[key] = dict(name=name, version=version, kind=node.get('kind', 'runtime'),
                           declared=pkg.get('license'), archive_notices=notices, supplements=supplements.get(key, []),
                           source_headers=headers)
    if supplements.keys() - result.keys():
        raise ValueError('Review supplemental notices after the Binwalk dependency change')
    return dict(packages=result, graph=packages,
                missing_notices=[k for k,v in result.items() if not v['archive_notices'] and not v['supplements']])


def wheel_binaries(app, lock):
    root = app/'native/wheels'
    owners = {}
    for key, row in lock.items():
        if 'wheel' not in row:
            continue
        folder = '-'.join(key.split('-')[:2])+'.dist-info'
        with (root/folder/'RECORD').open(newline='') as f:
            for path, _, _ in csv.reader(f):
                if re.search(r'\.so(?:\.|$)', path):
                    if path in owners:
                        raise ValueError(f'Duplicate native wheel member {path}')
                    owners[path] = key
    result = {}
    for path in sorted(root.rglob('*.so*')):
        if path.is_file() and re.search(r'\.so(?:\.|$)', path.name):
            owner = owners.pop(path.relative_to(root).as_posix())
            needed = re.findall(r'\(NEEDED\).*?\[(.*?)\]', readelf('-dW', path))
            result[str(path.relative_to(app))] = dict(wheel=owner, sha256=digest(path), needed=sorted(needed))
    if owners:
        raise ValueError(f'Unshipped native wheel members: {sorted(owners)}')
    return result


def wheel_sources(app, packages, binaries):
    """Source-level leads only. A Cargo lock can also describe tests and other platforms."""
    result = {}
    for key in sorted({row['wheel'] for row in binaries.values()}):
        result[key] = {}
        for name in packages[key]['sources']:
            notices, locks, submodules, headers = {}, {}, {}, {}
            with tarfile.open(app/'legal/sources'/name) as archive:
                for member in archive:
                    if not member.isfile():
                        continue
                    path = member.name
                    base = Path(path).name
                    if base == 'Cargo.lock':
                        raw = archive.extractfile(member).read()
                        packages_in_lock = tomllib.loads(raw.decode())['package']
                        locks[path] = [{k: pkg[k] for k in ('name', 'version', 'source', 'checksum') if k in pkg}
                                       for pkg in packages_in_lock]
                    elif base == '.gitmodules':
                        text = archive.extractfile(member).read().decode()
                        submodules[path] = re.findall(r'^\s*url\s*=\s*(.+)$', text, re.M)
                    elif base in ('lz4.h', 'zstd.h'):
                        text = archive.extractfile(member).read().decode()
                        prefix = base.split('.')[0].upper()
                        fields = dict(re.findall(r'#\s*define\s+' + prefix +
                                                 r'_VERSION_(MAJOR|MINOR|RELEASE)\s+(\d+)', text))
                        headers[path] = '.'.join(fields[f] for f in ('MAJOR', 'MINOR', 'RELEASE'))
                    elif re.match(r'(licen[cs]e|copying|copyright|notice)\b', base, re.I):
                        notices[path] = hashlib.file_digest(archive.extractfile(member), 'sha256').hexdigest()
            result[key][name] = dict(notices=notices, cargo_locks=locks, submodules=submodules,
                                     header_versions=headers)
    return result


def rea(app):
    root = app/'rea'
    files = {}
    for item in json.loads((root/'licenses/upstream-sources.json').read_text()):
        path = root/item['file']
        if not path.resolve().is_relative_to(root.resolve()) or digest(path) != item['sha256']:
            raise ValueError(f'Changed REA attribution {path}')
        files[item['file']] = item['sha256']
    notices = app/component_licenses.NPM_TERMS
    sections = re.split(r'^===== (.+) =====$', notices.read_text(), flags=re.M)
    entries = dict(zip(sections[1::2], sections[2::2]))
    packages, licenses = {}, {}
    for path in sorted((root/'node_modules').rglob('package.json')):
        if path.parent.parent.name != 'node_modules' and not path.parent.parent.name.startswith('@'):
            continue
        pkg = json.loads(path.read_text())
        if pkg.get('name') == 'frida':
            raise ValueError('Unexpected Frida binding')
        if 'version' in pkg and 'name' in pkg:
            identity = pkg['name'] + '@' + pkg['version']
            if identity not in entries:
                raise ValueError(f'No REA notice entry for {identity}')
            packages[str(path.relative_to(root))] = identity
            label, scope = component_licenses.npm(pkg, entries[identity])
            terms = dict(label=label, scope=scope)
            if licenses.setdefault(identity, terms) != terms:
                raise ValueError(f'Conflicting npm declarations for {identity}')
    return dict(attributions=files, packages=packages, licenses=licenses, notice_sha256=digest(notices))


def jdk_modules(app):
    root = app/'jdk/legal'
    modules, = re.findall(r'^MODULES="([^"]+)"$', (app/'jdk/release').read_text(), re.M)
    if set(modules.split()) != {p.name for p in root.iterdir()}:
        raise ValueError('Review JDK module notices')
    result = {}
    for name in modules.split():
        if not (root/name/'LICENSE').is_file():
            raise ValueError(f'Missing JDK license for {name}')
        result[name] = sorted(str(p.relative_to(app)) for p in (root/name).rglob('*') if p.is_file())
    return result


def jar_evidence(app, jars):
    ghidra = app/'ghidra'
    bom = json.loads((ghidra/'bom.json').read_text())
    entries = {next(p['value'] for p in row['properties'] if p['name']=='location'): row
               for row in bom['components']}
    manifests = {}
    for path in ghidra.rglob('Module.manifest'):
        for member, label in re.findall(r'^MODULE FILE LICENSE: (.*?\.jar) (.+)$', path.read_text(), re.M):
            manifests[path.parent/member] = (path, label.strip())
    parents = {'apktool.jar': 'legal/notices/apktool-license',
               'jadx-mcp.jar': 'legal/notices/jadx-mcp-license',
               'jdk/lib/jrt-fs.jar': 'jdk/legal/java.base/LICENSE'}
    for name, record in jars.items():
        file = app/name
        evidence = []
        if name in parents:
            evidence.append(app/parents[name])
        if file.is_relative_to(ghidra):
            row = entries[file.relative_to(ghidra).as_posix()]
            # Integrity is anchored by the SHA-256 of the upstream distribution.
            # Compare the upstream BOM's own file identifiers as a consistency check.
            sha1, = [h['content'] for h in row['hashes'] if h['alg']=='SHA-1']
            with file.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha1').hexdigest() != sha1:
                    raise ValueError(f'Ghidra BOM mismatch for {name}')
            if file in manifests:
                manifest, label = manifests[file]
                text, = (ghidra/'licenses').glob(label.replace(' ', '_')+'.*')
                record['module_license'] = label
                evidence.extend([manifest, text])
            elif file.parent == ghidra/'GPL/DMG/data/lib':
                terms = ghidra/'GPL/DMG/LICENSE.txt'
                if file.name.lower() not in terms.read_text().lower():
                    raise ValueError(f'Unmapped DMG archive {name}')
                evidence.extend([terms, ghidra/'GPL/licenses/LGPL_2.1.txt' if file.name == 'csframework.jar'
                                 else ghidra/'GPL/licenses/GPL_3.html'])
            elif row.get('group') == 'ghidra':
                evidence.append(ghidra/'LICENSE')
                module = file.parent.parent/'LICENSE.txt'
                if module.is_file():
                    evidence.append(module)
        record['parent_evidence'] = {str(p.relative_to(app)): digest(p) for p in evidence}
        if file.is_relative_to(ghidra):
            record['license_label'], record['license_scope'] = component_licenses.ghidra(app, file, record)
    return [k for k, v in jars.items() if not v['notices'] and not v['parent_evidence']]
