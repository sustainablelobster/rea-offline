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
import notices
import npm
from fetch import digest


def readelf(flag, binary):
    return subprocess.check_output(['readelf', flag, binary], env={'LC_ALL': 'C', 'PATH': os.environ['PATH']}, text=True)


def check_runtime(lock, cache):
    expected = set(lock['runtime']['libraries'])
    if {v['library'] for v in lock.values() if v.get('library') and v.get('version')} != expected:
        raise ValueError('Incomplete AppImage runtime sources')
    if {v['recipe'] for v in lock.values() if 'recipe' in v} != expected - {'libfuse', 'squashfuse'}:
        raise ValueError('Check Alpine source recipes')
    ids = [re.findall(r'Build ID: ([a-f0-9]+)', readelf('-n', cache/key)) for key in ('runtime', 'runtime-debug')]
    if not ids[0] or ids[0] != ids[1]:
        raise ValueError('Runtime and release symbols have different build IDs')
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
    if digest(app/crates.APACHE_TEXT) != lock['rea']['apache_sha256']:
        raise ValueError('Review the Apache license text for crc32c')
    paths = ['legal/notices/' + key for key in crates.PATHFINDER_LICENSES]
    for path in paths:
        if digest(app/path) != lock[Path(path).name]['sha256']:
            raise ValueError(f'Unexpected Pathfinder license {path}')
    extra = {crates.crate_key(lock, 'pathfinder_simd'): paths}
    for key, expected in crates.supplements(app/'legal/sources', lock).items():
        path = crates.notice_path(key)
        if (app/path).read_bytes() != expected.encode():
            raise ValueError(f'Supplement does not match {key}')
        extra[key] = [path, crates.APACHE_TEXT] if lock[key]['crate'] == 'crc32c' else [path, *paths]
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


def rea(app, lock, notice_files):
    supplemental, binding_sha256 = npm.evidence(app, lock, notice_files)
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
        if 'version' in pkg and 'name' in pkg:
            identity = pkg['name'] + '@' + pkg['version']
            relative = str(path.relative_to(root))
            if relative not in supplemental and identity not in entries:
                raise ValueError(f'No REA notice entry for {identity}')
            packages[relative] = identity
            label, scope = component_licenses.npm(pkg, entries.get(identity, ''))
            terms = dict(label=label, scope=scope)
            if licenses.setdefault(identity, terms) != terms:
                raise ValueError(f'Conflicting npm declarations for {identity}')
    return dict(attributions=files, packages=packages, licenses=licenses, notice_sha256=digest(notices),
                supplemental=supplemental, binding_sha256=binding_sha256)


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


def check_signatures(app, cache, excluded):
    """Compare the release database to upstream and keep only entries with pattern sources."""
    root = app/'rizin/share/rizin/sigdb'
    with tarfile.open(cache/'rizin-sigdb-reference') as archive:
        expected = {m.name.partition('/')[2]: hashlib.file_digest(archive.extractfile(m), 'sha256').hexdigest()
                    for m in archive if m.isfile() and m.name.endswith('.sig')}
    if {str(p.relative_to(root)): digest(p) for p in root.rglob('*.sig')} != expected:
        raise ValueError('Rizin signature database differs from the reference release')
    patterns = {str(Path(name).with_suffix('')/(Path(name).stem+'.pat')): name for name in expected}
    # The archive includes over 200,000 individual patterns. Only the consolidated
    # input to each signature and the generator are needed for this comparison.
    generator = False
    with tarfile.open(cache/'rizin-sigdb-src', mode='r|gz') as archive:
        for member in archive:
            if member.isfile() and member.size:
                name = member.name.partition('/')[2]
                generator |= name == '.scripts/generate-sig.py'
                patterns.pop(name, None)
    if not generator or set(patterns.values()) != set(excluded):
        raise ValueError('Reconcile changed Rizin signature sources')
    for missing in patterns.values():
        (root/missing).unlink()


def native_files(app, lock):
    files = json.loads((app/'legal/native-files.json').read_text())
    paths = {str(p.relative_to(app)): p for p in (app/'native').rglob('*')
             if p.is_file() and not p.is_symlink() and not p.is_relative_to(app/'native/wheels')}
    if files.keys() != paths.keys():
        raise ValueError('Native package file list changed')
    for name, p in paths.items():
        if digest(p) != files[name]['sha256']:
            raise ValueError(f'Native package content changed for {name}')
    check_native(lock, files)
    return files


def check_native(lock, files):
    packages = {k: v for k, v in lock.items() if 'package' in v}
    notice_only = {'binutils-common.deb', 'gcc-12-base.deb', 'p7zip.deb'}
    if {f['input'] for f in files.values()} != packages.keys() - notice_only:
        raise ValueError('Review native package ownership')
    for name, record in files.items():
        member = record['member']
        if (not name.startswith('native/') or '..' in Path(name).parts or not member
                or not re.fullmatch('[0-9a-f]{64}', record['sha256'])):
            raise ValueError(f'Invalid native file evidence for {name}')
        override = packages[record['input']]['files'].get(Path(name).name)
        if override and name.startswith(('native/bin/', 'native/lib/')) and len(Path(name).parts) == 3:
            valid = member in (override, 'usr/'+override)
        elif name == 'native/share/misc/magic.mgc':
            valid = member == 'usr/lib/file/magic.mgc'
        else:
            valid = member == 'usr/'+name.removeprefix('native/')
        if not valid:
            raise ValueError(f'Unexpected native package member {member}')
    for key, pkg in packages.items():
        for name in pkg['files']:
            folder = 'lib' if '.so.' in name or name.endswith('.so') else 'bin'
            if files.get(f'native/{folder}/{name}', {}).get('input') != key:
                raise ValueError(f'Missing native file for {key}: {name}')


def rust_notices(cache, lock, app):
    """Keep the upstream text for path matches without inferring a dependency graph."""
    target = app/'legal/notices/rust'
    target.mkdir()
    for key, row in lock.items():
        if 'reference' not in row:
            continue
        identity = row['reference']
        with tarfile.open(cache/key) as archive:
            manifest = archive.extractfile(identity+'/Cargo.toml').read()
            pkg = tomllib.loads(manifest.decode())['package']
            if identity != pkg['name']+'-'+pkg['version']:
                raise ValueError(f'Unexpected reference archive {key}')
            parts = [manifest]
            for item in archive:
                # Files such as src/copying.rs implement code, not terms.
                if Path(item.name).suffix.lower() in {'.rs', '.yml'}:
                    continue
                if item.isfile() and item.size and re.match(
                        'licen[cs]e|copying|notice|copyright|unlicense', Path(item.name).name, re.I):
                    parts.extend([item.name.encode(), archive.extractfile(item).read()])
            if 'header' in row:
                header = archive.extractfile(identity+'/'+row['header']).read().splitlines()
                parts.extend(line for line in header if line.startswith(b'//'))
            if 'supplement' in row:
                parts.append(('Supplement: '+row['supplement']).encode())
            elif len(parts) == 1:
                raise ValueError(f'No matching notice for {identity}')
            (target/(identity+'.txt')).write_bytes(b'\n\n'.join(parts)+b'\n')


def rust_references(app, lock, binaries):
    # File paths embedded by Rust can identify some source versions, including
    # toolchain libraries. They cannot establish complete linkage.
    refs = {v['reference']: k for k, v in lock.items() if 'reference' in v}
    crates_by_name = {v['crate']+'-'+v['version']: k for k, v in lock.items() if 'crate' in v}
    paths = [app/'bin/yr', app/'bin/wakaru', app/'kuna/kuna', *(app/p for p in binaries),
             *(app/'rea/node_modules').rglob('*.node')]
    result = {}

    def observe(name, path, expected=None):
        if name in crates_by_name:
            key = crates_by_name[name]
            files = ['legal/sources/'+key]
        elif name in refs:
            key = refs[name]
            files = ['legal/notices/rust/'+name+'.txt']
            if 'supplement' in lock[key]:
                files.append(lock[key]['supplement'])
        elif expected is None:
            # A path in a binary is a clue for review, not a package manifest.
            key, files = None, []
        else:
            raise ValueError(f'Missing locked source for {name} in {path}')
        if name not in result:
            result[name] = dict(input=key, files={p: digest(app/p) for p in files}, observed_in=[], manifests=[])
        if expected is not None:
            if expected != lock[key]['sha256']:
                raise ValueError(f'Upstream SBOM checksum mismatch for {name}')
            result[name]['manifests'].append(str(path.relative_to(app)))
        else:
            result[name]['observed_in'].append(str(path.relative_to(app)))

    for path in sorted(paths):
        for raw in sorted(set(re.findall(rb'/([a-zA-Z0-9_-]+-\d+\.\d+\.\d+(?:[+.-][A-Za-z0-9_.-]+)?)/',
                                         path.read_bytes()))):
            if not raw.startswith(b'cpython-'):
                observe(raw.decode(), path)
    manifests = list((app/'native/wheels').glob('*.dist-info/sboms/*.cyclonedx.json'))
    manifests.extend((app/'legal/notices').glob('frozen-*/*.cyclonedx.json'))
    for path in sorted(manifests):
        for component in json.loads(path.read_text())['components']:
            if component['bom-ref'].startswith('path+file:'):
                continue  # First-party workspace sources, not registry packages.
            sha, = (h['content'] for h in component['hashes'] if h['alg'] == 'SHA-256')
            observe(component['name']+'-'+component['version'], path, sha)
    for path, identity, sha in notices.build_manifests(app, lock):
        observe(identity, path, sha)
    if refs.keys() - result.keys():
        raise ValueError('Stale Rust notice references')
    return result


def firmware_links(app):
    result = {}
    for exe in sorted((app/'firmware/bin').iterdir()):
        links = {}
        for name in re.findall(r'\(NEEDED\).*?\[(.*?)\]', readelf('-dW', exe)):
            for base in ('firmware/lib', 'native/lib'):
                if (app/base/name).is_file():
                    links[name] = base+'/'+name
                    break
            else:
                if name not in ('libgcc_s.so.1', 'libstdc++.so.6'):
                    raise ValueError(f'Unaccounted firmware library {name}')
                links[name] = 'host'
        result[exe.name] = links
    return result


def yr_sources(archive, target):
    """Retain the Cargo workspace and build scripts, excluding binary fixtures and web assets."""
    with tarfile.open(archive) as src, tarfile.open(target, 'w', format=tarfile.GNU_FORMAT) as out:
        for member in src:
            path = member.name.partition('/')[2]
            if (not member.isfile() or path.startswith(('site/', 'playground/', 'ls/editors/'))
                    or '/testdata/' in path or '/fixtures/' in path):
                continue
            out.addfile(member, src.extractfile(member))


def wheel_notices(app, lock, cache):
    for pkg, suffix, filename in [('lz4', '/lz4libs/lz4.h', 'lz4-header'), ('zstandard', '/zstd/LICENSE', 'zstd-license')]:
        key, = (k for k, v in lock.items() if v.get('sdist') == pkg)
        with tarfile.open(cache/key) as tar:
            member, = (m for m in tar if m.name.endswith(suffix))
            raw = tar.extractfile(member).read()
            if pkg == 'lz4':
                raw = raw[:raw.index(b'*/')+2]+b'\n'
            if b'Redistribution and use' not in raw:
                raise ValueError(f'Review {pkg} license')
            (app/'legal/notices'/filename).write_bytes(raw)
