"""Report upstream provider changes, input coverage and review blockers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

import android
import component_licenses as terms
import crates
import evidence
import frozen
import managed
import notices as upstream_notices
from fetch import ROOT, digest

HOST_SETTINGS = {
    'REA_AGENT_ENV_COMMAND', 'REA_BUILD_COMPUTER_REA_ARCHIVE', 'REA_DOCKER_COMMAND',
    'REA_BROWSER_EXECUTABLE', 'REA_ELECTRON_EXECUTABLE', 'REA_DCONF_COMMAND',
    'REA_XPROP_COMMAND',
    'REA_PWNDBG_GDB', 'REA_PWNDBG_VENV_PATH', 'REA_PWNTOOLS_PYTHON',
    'REA_CUTTER_BRIDGE_DIR', 'REA_DARWIN_SWIFTC_PATH', 'REA_ESP_IDF_PATH', 'REA_IDA_MCP_CONFIG',
}
VERIFICATION_SETTINGS = {'REA_DTC_PATH', 'REA_FIRMWARE_MKE2FS_COMMAND'}
EXCLUDED_COMMANDS = {
    'agent-env', 'docker', 'chrome', 'chromium', 'chromedriver', 'firefox', 'cutter', 'frida',
    'jadx', 'jadx-gui', 'npm', 'npx', 'corepack', 'xprop', 'dconf', 'dtc', 'mke2fs',
}
WABT_COMMANDS = {'wasm-validate', 'wasm-objdump', 'wasm2wat'}
JDK_COMMANDS = {'java', 'javac', 'jar'}


def discover(archive):
    names = set()
    result = {}
    evidence = hashlib.sha256()
    with tarfile.open(archive) as data:
        for item in data:
            path = item.name.partition('/')[2]
            if not item.isfile():
                continue
            if path not in ['THIRD_PARTY_NOTICES.md', '.gitmodules', 'package.json', 'LICENSE'] and not (
                path.startswith(('src/', 'docs/', '.agents/skills/reverse-engineer-anything/'))
                and path.endswith(('.ts', '.md')) and '.test.' not in path
            ):
                continue
            raw = data.extractfile(item).read()
            evidence.update(path.encode()+b'\0'+hashlib.sha256(raw).digest())
            if path == 'THIRD_PARTY_NOTICES.md':
                rows = re.findall(r'^\| ([^|]+?) +\|', raw.decode(), re.M)
                result['credits'] = sorted({v for v in rows if not v.startswith('-')
                                            and v not in ('Project', 'Project / product', 'Material')})
            if path == '.gitmodules':
                result['submodules'] = sorted(re.findall(r'path = (.+)', raw.decode()))
            if path in ['THIRD_PARTY_NOTICES.md', 'LICENSE', '.gitmodules', 'package.json']:
                result[path] = hashlib.sha256(raw).hexdigest()
            names.update(s.decode() for s in re.findall(
                rb'\bREA_[A-Z0-9_]+_(?:COMMAND|PATH|JAR|ARCHIVE|EXECUTABLE|BIN_DIRECTORY|BRIDGE_DIR|MCP_CONFIG|PYTHON|GDB)\b', raw))
    result['reviewed_tree'] = evidence.hexdigest()
    launcher = (ROOT/'packaging/AppRun').read_text()
    bundled = set(re.findall(r'^\s*export (REA_\w+)=', launcher, re.M))
    unexpected = bundled & (HOST_SETTINGS | VERIFICATION_SETTINGS)
    if unexpected:
        raise ValueError(f'Unexpected defaults for host or verification settings: {unexpected}')
    result['bundled_settings'] = sorted(names & bundled)
    result['host_settings'] = sorted(names & HOST_SETTINGS)
    result['verification_settings'] = sorted(names & VERIFICATION_SETTINGS)
    # Preserve unknown settings and non-tool configuration for manual review.
    result['settings'] = sorted(names - bundled - HOST_SETTINGS - VERIFICATION_SETTINGS)
    return result


def check_scope(lock, inventory):
    for name in lock.keys() | inventory['tools'].keys():
        if (name in EXCLUDED_COMMANDS
                or name.startswith(('agent-', 'docker-cli', 'chromium', 'cutter', 'jadx-license'))):
            raise ValueError(f'Excluded input {name}')
    for name, entry in lock.items():
        if entry.get('environment') or EXCLUDED_COMMANDS.intersection(entry.get('files', {})):
            raise ValueError(f'Excluded payload in {name}')
    wheels = {(row['wheel'], row['version']) for row in lock.values() if 'wheel' in row}
    packages = {row['source'] for row in lock.values() if 'package' in row}
    for name, row in lock.items():
        if 'sdist' in row and (row['sdist'], row['version']) not in wheels:
            raise ValueError(f'Unused wheel source {name}')
        if 'source' in row and row['source'] not in packages:
            raise ValueError(f'Unused native source {name}')


def check_payload(app):
    from zipfile import ZipFile
    for name in ('agent', 'desktop', 'chromium', 'cutter', 'jadx', 'node/lib', 'node/include',
                 'jdk/include', 'jdk/lib/src.zip', 'jdk/jmods', 'wabt/include', 'wabt/lib',
                 'rea/native/windows', 'rea/node_modules/frida', 'ghidra/docker', 'ghidra/ghidraRun', 'ghidra/Extensions',
                 'ghidra/server', 'ghidra/Ghidra/Features/GhidraServer'):
        if (app/name).exists():
            raise ValueError(f'Unexpected payload {name}')
    for folder, expected in [('node/bin', {'node'}), ('jdk/bin', JDK_COMMANDS), ('wabt/bin', WABT_COMMANDS)]:
        if {p.name for p in (app/folder).iterdir()} != expected:
            raise ValueError(f'Unexpected command set in {folder}')
    for path in app.rglob('*'):
        parts = path.relative_to(app).parts
        if parts[0] == 'legal' or parts[:2] == ('firmware', 'sources'):
            continue
        if (path.suffix.lower() in ('.exe', '.dylib', '.whl', '.bat', '.nupkg')
                or re.search(r'^(lib)?frida.*\.(node|so)(\.|$)', path.name, re.I)):
            raise ValueError(f'Unexpected platform file {path}')
        if path.name.lower() in EXCLUDED_COMMANDS and path.is_file() and path.stat().st_mode & 0o111:
            raise ValueError(f'Unexpected executable {path}')
    for name in ('rea/bridge/cutter/rea_bridge.py', 'ghidra/support/analyzeHeadless',
                 'bin/ps', 'bin/prlimit', 'bin/yara', 'bin/yr'):
        if not (app/name).is_file():
            raise ValueError(f'Missing required file {name}')
    with ZipFile(app/'jadx-mcp.jar') as jar:
        jar.getinfo('jadx/api/JadxDecompiler.class')


def check_credits(inventory, discovery):
    labels = [item for group in inventory['upstream_credits'].values() for item in group]
    diff = set(labels) ^ set(discovery['credits'])
    if diff or len(set(labels)) != len(labels):
        raise ValueError(f'Review unclassified, obsolete or repeated upstream credits: {sorted(diff)}')


CANDIDATES = {'Frida', 'pwntools', 'pwndbg', 'Unicorn'}


def decision_errors(lock, inventory):
    errors = []
    decisions = inventory.get('decisions', {})
    credits = inventory['upstream_credits']
    installed = {name.lower() for name in inventory['tools']}
    installed.update(row['wheel'].lower() for row in lock.values() if 'wheel' in row)
    for name in sorted(CANDIDATES):
        row = decisions.get(name, {})
        if name in inventory['pending']:
            if row:
                errors.append(f'Conflicting review for {name}')
            continue
        if not isinstance(row, dict):
            errors.append(f'Invalid packaging decision for {name}')
            continue
        choice = row.get('decision')
        links = row.get('evidence')
        if (choice not in ('host', 'excluded', 'bundled') or name in inventory['external']
                or not all(isinstance(row.get(k), str) and row[k].strip() for k in ('version', 'reason', 'license'))
                or not isinstance(links, list) or not links or not all(
                    isinstance(link, str) and link.startswith('https://') for link in links)):
            errors.append(f'Missing or invalid packaging decision for {name}')
        elif (name.lower() in installed) != (choice == 'bundled'):
            errors.append(f'Packaging decision disagrees with payload for {name}')
        elif name != 'Frida' and name not in credits.get(choice, []):
            errors.append(f'Packaging decision disagrees with credits for {name}')
    return errors


def embedded_components():
    for parent, name, version, label, notice in (
            ('pyperscan', 'Vectorscan', '5.4.9', 'BSD-3-Clause', 'vectorscan-src/LICENSE'),
            ('cffi', 'libffi', '3.4.6', 'MIT', 'cffi-libffi-src/LICENSE'),
            ('lz4', 'LZ4', '1.9.4', 'BSD-2-Clause', 'lz4-header'),
            ('backports.zstd', 'Zstandard', '1.6.0', 'BSD-3-Clause',
             'native/wheels/backports_zstd-1.9.0.dist-info/licenses/LICENSE_zstd.txt'),
            ('zstandard', 'Zstandard', '1.5.7', 'BSD-3-Clause', 'zstd-license'),
            ('pyyaml', 'libyaml', '0.2.6', 'MIT', 'libyaml-license'),
            ('cryptography', 'OpenSSL', '4.0.3', 'Apache-2.0', 'openssl-license'),
            ('yr', 'glibc', '2.43-2ubuntu2.7', 'LGPL-2.1-or-later', 'native/share/common-licenses/LGPL-2.1'),
            ('mitmdump', 'CPython', '3.15.1', 'Python-2.0', 'mitmdump-python-license'),
            ('mitmdump', 'OpenSSL', '3.5.9', 'Apache-2.0', 'mitmdump-openssl-license'),
            ('apktool', 'libpng', '1.6.44', 'libpng-2.0', 'aapt2-libpng-license')):
        path = notice if notice.startswith('native/') else 'legal/notices/'+notice
        props = terms.properties('embedded library', [path])
        props.append({'name': 'rea:embedded-in', 'value': parent})
        yield dict(type='library', name=name, version=version, licenses=terms.names([label]), properties=props)


def report(lock, inventory, app, evidence_report):
    components = []
    for name, meta in inventory['tools'].items():
        components.append(dict(type='application', name=name, version=meta['version'],
            licenses=[{'license': {'name': meta['license']}}],
            hashes=[{'alg': 'SHA-256', 'content': lock[name]['sha256']}]))
    for name, entry in lock.items():
        if 'wheel' in entry:
            row = evidence_report['packages'][name]
            components.append(dict(type='library', name=entry['wheel'], version=entry['version'],
                licenses=terms.names([row['declared']]), properties=terms.properties(row['scope'], row['notices']),
                hashes=[{'alg': 'SHA-256', 'content': entry['sha256']}]))
        if 'package' in entry:
            row = evidence_report['packages'][name]
            components.append(dict(type='library', name=entry['package'], version=entry['version'],
                licenses=terms.names(row['labels']), properties=terms.properties(row['scope'], [row['notice']]),
                hashes=[{'alg': 'SHA-256', 'content': entry['sha256']}]))
    components.extend(android.components(lock, evidence_report['android']['packages']))
    components.extend(frozen.components(lock, evidence_report['frozen']['packages']))
    components.extend(embedded_components())
    components.append(dict(type='library', name='jadx-core', version=jadx_version(lock),
                           licenses=[{'license': {'id': 'Apache-2.0'}}]))
    for path, identity in evidence_report['rea']['packages'].items():
        name, version = identity.rsplit('@', 1)
        row = evidence_report['rea']['licenses'][identity]
        components.append(dict(type='library', name=name, version=version,
            licenses=terms.names([row['label']]),
            properties=terms.properties(row['scope'], [terms.NPM_TERMS, 'rea/'+path])))
    for name, pkg in evidence_report['binwalk']['packages'].items():
        if pkg['kind'] == 'runtime':
            components.append(dict(type='library', name=pkg['name'], version=pkg['version'],
                purl=f"pkg:cargo/{pkg['name']}@{pkg['version']}",
                licenses=[{'license': {'name': pkg['declared']}}],
                hashes=[{'alg':'SHA-256','content':lock[name]['sha256']}]))
    for row in lock.values():
        if 'library' in row:
            components.append(dict(type='library', name=row['library'], version=row['version'],
                licenses=[{'license': {'name': row['license']}}],
                properties=[{'name':'rea:linked-by', 'value':'AppImage runtime'}]))
    for entry in json.loads((app/'firmware/manifest.json').read_text()):
        components.append(dict(type='library', name=entry['pname'], version=entry['version'],
            licenses=[{'license': {'name': value}} for value in entry['license']]))
    for entry in json.loads((app/'ghidra/bom.json').read_text())['components']:
        path, = [p['value'] for p in entry['properties'] if p['name']=='location']
        file = app/'ghidra'/path
        if file.is_file():
            entry['hashes'] = [{'alg':'SHA-256','content':digest(file)}]
            jar = evidence_report['jars']['ghidra/'+path]
            entry['licenses'] = terms.names([jar['license_label']])
            entry['properties'].extend(terms.properties(jar['license_scope'], jar['parent_evidence']))
            components.append(entry)
    graph = managed.add_components(components, evidence_report['ilspy'])
    return dict(bomFormat="CycloneDX", specVersion="1.5", version=1, components=components, dependencies=graph)


def review_digest():
    # Cover both dependency locks and all code that determines the payload.
    h = hashlib.sha256()
    paths = [ROOT/name for name in ('sources.json', 'discovery.json', 'flake.nix', 'flake.lock')]
    for folder in ('scripts', 'packaging', 'tests'):
        paths.extend(p for p in (ROOT/folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    for path in sorted(paths):
        h.update(f'{path.relative_to(ROOT)} {digest(path)}\n'.encode())
    inv = json.loads((ROOT/'inventory.json').read_text())
    inv.pop('reviewed_lock', None)
    h.update(json.dumps(inv, sort_keys=True).encode())
    return h.hexdigest()


def jadx_version(lock):
    return lock['jadx-core-license']['url'].split('/')[-2].removeprefix('v')


def check_sources(lock, cache):
    """Compare supplemental evidence and native source descriptors with pinned bytes."""
    crates.check_pathfinder(cache)
    evidence.check_runtime(lock, cache)
    with tarfile.open(cache/'lief-src') as archive:
        license_file, = [m for m in archive if m.name.partition('/')[2] == 'LICENSE']
        if archive.extractfile(license_file).read() != (cache/'lief-license').read_bytes():
            raise ValueError('LIEF license and source disagree')
    with tarfile.open(cache/'jadx-mcp-src') as archive:
        script, = (p for p in archive if p.name.partition('/')[2] == 'build.gradle.kts')
        if f'val jadxVersion = "{jadx_version(lock)}"' not in archive.extractfile(script).read().decode():
            raise ValueError('Review the embedded JADX version and matching license')
    for key, row in lock.items():
        if 'package' in row:
            descriptor, = (k for k, v in lock.items() if k.endswith('.dsc') and v['source'] == row['source'])
            fields = (cache/descriptor).read_text().splitlines()
            if 'Source: '+row['source'] not in fields or 'Version: '+row['version'] not in fields:
                raise ValueError(f'Mismatched source version for {key}')
    for name, record in lock.items():
        if name.endswith('.dsc-src') and name.startswith('yr-glibc_'):
            members = re.findall(r'^ ([0-9a-f]{64}) (\d+) (\S+)$', (cache/name).read_text(), re.M)
            if not members or any(lock['yr-'+f+'-src']['sha256'] != sha or
                                  (cache/('yr-'+f+'-src')).stat().st_size != int(size) for sha, size, f in members):
                raise ValueError('Incomplete YARA-X glibc sources')
        if not name.endswith('.dsc'):
            continue
        text = (cache/name).read_text()
        members = re.findall(r'^ ([0-9a-f]{64}) (\d+) (\S+)$', text, re.M)
        if not members:
            raise ValueError(f'Empty source descriptor {name}')
        for sha, size, filename in members:
            item = lock.get(filename, {})
            if (item.get('sha256') != sha or item.get('source') != record['source']
                    or (cache/filename).stat().st_size != int(size)):
                raise ValueError(f'{name} does not match {filename}')


def licensing(lock, app):
    from email.parser import BytesParser
    from zipfile import ZipFile
    from collections import defaultdict
    sources = defaultdict(list)
    for key, row in lock.items():
        if 'source' in row and 'package' not in row:
            sources[row['source']].append(key)
    wheels = {(row['sdist'], row['version']): key for key, row in lock.items() if 'sdist' in row}
    records = {}
    for name, row in lock.items():
        if 'package' in row:
            notice = app/'legal/notices'/row['package']
            labels, scope = terms.native(notice)
            records[name] = dict(sources=sources[row['source']], notice=str(notice.relative_to(app)),
                                 sha256=digest(notice), labels=labels, scope=scope)
        if 'wheel' in row:
            folder = app/'native/wheels'/('-'.join(name.split('-')[:2])+'.dist-info')
            meta = BytesParser().parsebytes((folder/'METADATA').read_bytes(), headersonly=True)
            files = [str(p.relative_to(app)) for p in sorted(folder.rglob('*')) if p.is_file()
                     and re.search('license|copying|notice', str(p.relative_to(folder)), re.I)]
            declared = meta.get('License-Expression') or meta.get('License') or row['license']
            sources_for_wheel = [wheels[row['wheel'], row['version']]]
            if row['wheel'] == 'lief':
                if any(lock[k]['version'] != row['version'] for k in ('lief-src', 'lief-license')):
                    raise ValueError('Refresh full LIEF sources and license with the wheel')
                files.append('legal/notices/lief-license')
                declared = 'Apache-2.0'
                sources_for_wheel.append('lief-src')
            raw = str(declared).splitlines()[0][:160]
            label = terms.wheel(row['wheel'], raw, [app/p for p in files])
            scope = 'wheel metadata' if label == raw else 'wheel license file'
            if row['wheel'] == 'lief':
                scope = 'LIEF source license'
            records[name] = dict(sources=sources_for_wheel, notices=files, declared=label, scope=scope)
    archives = {}
    for jar in sorted(app.rglob('*.jar')):
        if not jar.is_file() or 'sources' in jar.parts:
            continue
        with ZipFile(jar) as data:
            notices = [f for f in data.namelist() if re.search(r'(^|/)(license|notice|copying)', f, re.I)]
        archives[str(jar.relative_to(app))] = dict(sha256=digest(jar), notices=sorted(notices))
    firmware = {str(path.relative_to(app)): digest(path) for path in sorted((app/'firmware').rglob('*'))
                if path.is_file()}
    unmapped = evidence.jar_evidence(app, archives)
    binaries = evidence.wheel_binaries(app, lock)
    notice_files = {str(p.relative_to(app)): digest(p)
                    for root in ('legal/notices', 'jdk/legal', 'ghidra/licenses', 'ghidra/GPL/licenses',
                                 'rea/licenses', 'native/share/common-licenses')
                    for p in sorted((app/root).rglob('*')) if p.is_file()}
    notice_files['node/LICENSE'] = digest(app/'node/LICENSE')
    for manifest in (app/'native/wheels').glob('*.dist-info/sboms/*.json'):
        notice_files[str(manifest.relative_to(app))] = digest(manifest)
    for pkg in records.values():
        for path in pkg.get('notices', []):
            notice_files[path] = digest(app/path)
    upstream_notices.check(lock, notice_files)
    return dict(packages=records, jars=archives, firmware=firmware, review_digest=review_digest(),
                frida_reference_projects=upstream_notices.validate_upstream(app, lock),
                aapt2_libraries={name: 'legal/notices/aapt2-'+suffix
                                 for name, suffix in upstream_notices.AAPT2.items()},
                native_files=evidence.native_files(app, lock), firmware_links=evidence.firmware_links(app),
                frozen=frozen.inventory(app, lock),
                android=android.inventory(app, lock), rust_references=evidence.rust_references(app, lock, binaries),
                signatures={str(p.relative_to(app)): digest(p)
                            for p in sorted((app/'rizin/share/rizin/sigdb').rglob('*.sig'))},
                binwalk=evidence.binwalk(lock, app), unmapped_jars=unmapped, rea=evidence.rea(app),
                ilspy=managed.inventory(app, lock), dotnet=managed.dotnet(app), jdk_modules=evidence.jdk_modules(app),
                wheel_binaries=binaries, wheel_sources=evidence.wheel_sources(app, records, binaries),
                runtime_sources=[k for k in sorted(lock) if k.startswith('runtime-') and k.endswith('-src')],
                notice_files=notice_files,
                missing_wheel_notices=[k for k,v in records.items() if v.get('notices') == []])


def audit(lock, inventory):
    failures = list(inventory['pending'])
    failures.extend(decision_errors(lock, inventory))
    try:
        check_scope(lock, inventory)
        check_credits(inventory, json.loads((ROOT/'discovery.json').read_text()))
    except ValueError as error:
        failures.append(str(error))
    source_names = {entry.get('source') for entry in lock.values() if entry.get('url','').endswith('.dsc')}
    sdists = {(entry['sdist'], entry['version']) for entry in lock.values() if 'sdist' in entry}
    for name, entry in lock.items():
        if not re.fullmatch('[0-9a-f]{64}', entry['sha256']) or not entry['url'].startswith('https://'):
            failures.append(f"invalid lock entry {name}")
        if 'wheel' in entry and (entry['wheel'],entry['version']) not in sdists:
            failures.append(f"missing wheel source for {name}")
        if 'package' in entry and entry['source'] not in source_names:
            failures.append(f"missing source for {name}")
    for name, entry in inventory['tools'].items():
        if name not in lock or not entry['license'] or not entry['version']:
            failures.append(f"incomplete metadata for {name}")
    if inventory.get('reviewed_lock') != review_digest():
        failures.append("Redistribution review does not cover the current lock")
    return failures


def check_component_evidence(lock, data, sbom):
    if 'apktool' in lock or any('package' in row or 'maven' in row for row in lock.values()):
        upstream_notices.check(lock, data['notice_files'])
        if data['aapt2_libraries'] != {name: 'legal/notices/aapt2-'+suffix
                                      for name, suffix in upstream_notices.AAPT2.items()}:
            raise ValueError('Incomplete aapt2 license mapping')
        projects = {v['project'] for v in lock.values() if v.get('project') and v.get('notice_for') == 'Frida'}
        if data['frida_reference_projects'] != sorted(projects - {'frida', 'frida-node'}):
            raise ValueError('Incomplete Frida reference inventory')
        android.check(lock, data, sbom)
        frozen.check(lock, data, sbom)
        evidence.check_native(lock, data['native_files'])
        if len(data['signatures']) != 75 or 'node/LICENSE' not in data['notice_files']:
            raise ValueError('Incomplete Rizin or Node evidence')
        if set(data['firmware_links']) != {'binwalk', 'fsck.erofs', 'sasquatch', 'sasquatch-v4be'}:
            raise ValueError('Missing firmware linkage evidence')
        if any(not links or set(links.values()) - {'host'} - data['firmware'].keys() - data['native_files'].keys()
               for links in data['firmware_links'].values()):
            raise ValueError('Unknown firmware library')
        for item in embedded_components():
            paths = {p['value'] for p in item['properties'] if p['name'] == 'rea:license-evidence'}
            if item not in sbom['components'] or not paths or paths - data['notice_files'].keys():
                raise ValueError(f"Missing embedded component evidence for {item['name']}")
        for key, pin in lock.items():
            if 'reference' in pin:
                ref = data['rust_references'][pin['reference']]
                if (ref['input'] != key or not (ref['observed_in'] or ref['manifests']) or not ref['files'] or
                        set(ref['manifests']) - data['notice_files'].keys() or
                        any(data['notice_files'].get(p) != sha for p, sha in ref['files'].items())):
                    raise ValueError(f'Missing Rust evidence for {key}')
    for component in sbom['components']:
        labels = [entry['license'].get('id') or entry['license'].get('name') for entry in component['licenses']]
        if not labels or any(not label or not label.strip() or label == 'See wheel metadata' for label in labels):
            raise ValueError(f"Missing license for {component['name']}")
    if set(data['rea']['packages'].values()) != data['rea']['licenses'].keys():
        raise ValueError('Incomplete npm license evidence')
    if not data['jdk_modules'] or not data['dotnet']['files'] or not data['dotnet']['notices']:
        raise ValueError('Incomplete runtime evidence')
    for paths in data['jdk_modules'].values():
        if not paths or set(paths) - data['notice_files'].keys():
            raise ValueError('Incomplete JDK notices')
    owners = {row['wheel'] for row in data['wheel_binaries'].values()}
    if owners != data['wheel_sources'].keys() or any(
            not data['wheel_sources'][key] or data['wheel_sources'][key].keys() != set(data['packages'][key]['sources'])
            for key in owners):
        raise ValueError('Incomplete native wheel sources')
    pins = {v['nuget']: k for k, v in lock.items() if 'nuget' in v}
    records = data['ilspy']
    if not pins or pins != {k: v['input'] for k, v in records.items() if v['kind'] == 'package'}:
        raise ValueError('Incomplete NuGet inventory')
    if {v['name'] for v in records.values() if v['kind'] == 'project'} != managed.PROJECTS:
        raise ValueError('Incomplete ILSpy project inventory')
    refs = [c['bom-ref'] for c in sbom['components'] if c.get('bom-ref', '').startswith('ilspy:')]
    graph = {row['ref']: row['dependsOn'] for row in sbom['dependencies']}
    if (sorted(refs) != sorted('ilspy:'+k for k in records) or graph.keys() != set(refs)
            or len(graph) != len(sbom['dependencies'])):
        raise ValueError('Incomplete ILSpy SBOM')
    for identity, row in records.items():
        edges = graph['ilspy:'+identity]
        if edges != ['ilspy:'+k for k in row['dependencies']] or set(edges) - graph.keys():
            raise ValueError(f'Invalid ILSpy dependency for {identity}')
        if not row['files'] or not row['notices'] or any(
                data['notice_files'].get(path) != sha for path, sha in row['notices'].items()):
            raise ValueError(f'Missing ILSpy evidence for {identity}')


def report_errors(lock, folder):
    """Check release evidence even if a reviewer cleared the inventory flags."""
    try:
        data = json.loads((folder/'licensing.json').read_text())
        sbom = json.loads((folder/'sbom.json').read_text())
        if data['review_digest'] != review_digest():
            return ['Licensing report is for different inputs']
        if sbom['bomFormat'] != 'CycloneDX' or data['sbom_sha256'] != digest(folder/'sbom.json'):
            return ['SBOM differs from the reviewed evidence']
        packages = {k for k, v in lock.items() if 'wheel' in v or 'package' in v}
        crates = {k for k, v in lock.items() if 'crate' in v}
        runtime = sorted(k for k in lock if k.startswith('runtime-') and k.endswith('-src'))
        if (not packages or packages != data['packages'].keys()
                or not crates or crates != data['binwalk']['packages'].keys()
                or not runtime or runtime != data['runtime_sources']
                or not all(data[k] for k in ('wheel_binaries', 'jars', 'notice_files'))
                or not data['rea']['packages'] or not data['rea']['attributions']
                or not sbom['components']):
            return ['Incomplete component evidence']
        failures = []
        for key, pkg in data['binwalk']['packages'].items():
            if not pkg['archive_notices'] and (not pkg['supplements'] or
                    any(not data['notice_files'].get(path) for path in pkg['supplements'])):
                failures.append(f'Missing supplemental evidence for {key}')
        for name, missing in [('JARs', data['unmapped_jars']), ('wheels', data['missing_wheel_notices']),
                              ('Rust crates', data['binwalk']['missing_notices'])]:
            if not isinstance(missing, list):
                raise ValueError(f'Invalid missing notice list for {name}')
            if missing:
                failures.append(f"Review missing notices for {name} ({', '.join(missing)})")
        check_component_evidence(lock, data, sbom)
        return failures
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return [f'Cannot validate candidate reports ({error})']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', action='store_true')
    parser.add_argument('--reports', type=Path, help='Check candidate evidence (defaults to dist for --release)')
    parser.add_argument('--scan', type=Path)
    args = parser.parse_args()
    if args.scan and (args.release or args.reports):
        parser.error('--scan cannot be combined with release checks')
    if args.scan:
        print(json.dumps(discover(args.scan), indent=2, sort_keys=True))
    else:
        lock = json.loads((ROOT/'sources.json').read_text())
        inv = json.loads((ROOT/'inventory.json').read_text())
        failures = audit(lock, inv)
        if args.release or args.reports:
            failures.extend(report_errors(lock, args.reports or ROOT/'dist'))
        print(json.dumps({'review_digest': review_digest(), 'inputs': len(lock), 'sha256': digest(ROOT/'sources.json'),
                          'release_blockers': failures, 'inventory': inv}, indent=2))
        if args.release and failures:
            raise SystemExit(1)
