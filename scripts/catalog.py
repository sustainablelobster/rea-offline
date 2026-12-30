"""Report upstream provider changes, input coverage and review blockers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

from fetch import ROOT, digest

HOST_SETTINGS = {
    'REA_AGENT_ENV_COMMAND', 'REA_BUILD_COMPUTER_REA_ARCHIVE', 'REA_DOCKER_COMMAND',
    'REA_BROWSER_EXECUTABLE', 'REA_ELECTRON_EXECUTABLE', 'REA_DCONF_COMMAND',
    'REA_XPROP_COMMAND', 'REA_DTC_PATH', 'REA_FIRMWARE_MKE2FS_COMMAND',
    'REA_CUTTER_BRIDGE_DIR', 'REA_DARWIN_SWIFTC_PATH', 'REA_ESP_IDF_PATH', 'REA_IDA_MCP_CONFIG',
}
EXCLUDED_COMMANDS = {
    'agent-env', 'docker', 'chrome', 'chromium', 'chromedriver', 'firefox', 'cutter',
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
    if bundled & HOST_SETTINGS:
        raise ValueError(f'Unexpected defaults for host settings: {bundled & HOST_SETTINGS}')
    result['bundled_settings'] = sorted(names & bundled)
    result['host_settings'] = sorted(names & HOST_SETTINGS)
    # Preserve unknown settings and non-tool configuration for manual review.
    result['settings'] = sorted(names - bundled - HOST_SETTINGS)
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
                 'rea/native/windows', 'ghidra/docker', 'ghidra/ghidraRun', 'ghidra/Extensions',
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
        if path.suffix.lower() in ('.exe', '.dylib', '.whl', '.bat'):
            raise ValueError(f'Unexpected platform file {path}')
        if path.name.lower() in EXCLUDED_COMMANDS and path.is_file() and path.stat().st_mode & 0o111:
            raise ValueError(f'Unexpected executable {path}')
    for name in ('rea/bridge/cutter/rea_bridge.py', 'ghidra/support/analyzeHeadless',
                 'bin/ps', 'bin/prlimit', 'bin/yara', 'bin/yr'):
        if not (app/name).is_file():
            raise ValueError(f'Missing required file {name}')
    with ZipFile(app/'jadx-mcp.jar') as jar:
        jar.getinfo('jadx/api/JadxDecompiler.class')


def report(lock, inventory, app):
    components = []
    for name, meta in inventory['tools'].items():
        components.append(dict(type='application', name=name, version=meta['version'],
            licenses=[{'license': {'name': meta['license']}}],
            hashes=[{'alg': 'SHA-256', 'content': lock[name]['sha256']}]))
    for name, entry in lock.items():
        if 'wheel' in entry:
            components.append(dict(type='library', name=entry['wheel'], version=entry['version'],
                licenses=[{'license': {'name': entry['license']}}],
                hashes=[{'alg': 'SHA-256', 'content': entry['sha256']}]))
        if 'package' in entry:
            components.append(dict(type='library', name=entry['package'], version=entry['version'],
                hashes=[{'alg': 'SHA-256', 'content': entry['sha256']}]))
    components.append(dict(type='library', name='jadx-core', version=jadx_version(lock),
                           licenses=[{'license': {'id': 'Apache-2.0'}}]))
    for path in sorted((app/'rea/node_modules').rglob('package.json')):
        if path.parent.parent.name != 'node_modules' and not path.parent.parent.name.startswith('@'):
            continue
        pkg = json.loads(path.read_text())
        if 'version' in pkg and 'name' in pkg:
            components.append(dict(type='library', name=pkg['name'], version=pkg['version']))
    for entry in json.loads((app/'firmware/manifest.json').read_text()):
        components.append(dict(type='library', name=entry['pname'], version=entry['version'],
            licenses=[{'license': {'name': value}} for value in entry['license']]))
    for entry in json.loads((app/'ghidra/bom.json').read_text())['components']:
        path, = [p['value'] for p in entry['properties'] if p['name']=='location']
        file = app/'ghidra'/path
        if file.is_file():
            entry['hashes'] = [{'alg':'SHA-256','content':digest(file)}]
            components.append(entry)
    return dict(bomFormat="CycloneDX", specVersion="1.5", version=1, components=components)


def review_digest():
    # Cover both dependency locks and all code that determines the payload.
    h = hashlib.sha256()
    paths = [ROOT/name for name in ('sources.json', 'discovery.json', 'flake.nix', 'flake.lock')]
    for folder in ('scripts', 'packaging'):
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
    """Check every signed Debian source descriptor's list against pinned bytes."""
    with tarfile.open(cache/'jadx-mcp-src') as archive:
        script, = (p for p in archive if p.name.partition('/')[2] == 'build.gradle.kts')
        if f'val jadxVersion = "{jadx_version(lock)}"' not in archive.extractfile(script).read().decode():
            raise ValueError('Review the embedded JADX version and matching license')
    for name, record in lock.items():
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
            records[name] = dict(sources=sources[row['source']], notice=str(notice.relative_to(app)),
                                 sha256=digest(notice))
        if 'wheel' in row:
            folder = app/'native/wheels'/('-'.join(name.split('-')[:2])+'.dist-info')
            meta = BytesParser().parsebytes((folder/'METADATA').read_bytes(), headersonly=True)
            files = [str(p.relative_to(app)) for p in sorted(folder.rglob('*')) if p.is_file()
                     and re.search('license|copying|notice', str(p.relative_to(folder)), re.I)]
            declared = meta.get('License-Expression') or meta.get('License') or row['license']
            records[name] = dict(sources=[wheels[row['wheel'],row['version']]], notices=files,
                                 declared=str(declared).splitlines()[0][:160])
    archives = {}
    for jar in sorted(app.rglob('*.jar')):
        if not jar.is_file() or 'sources' in jar.parts:
            continue
        with ZipFile(jar) as data:
            notices = [f for f in data.namelist() if re.search(r'(^|/)(license|notice|copying)', f, re.I)]
        archives[str(jar.relative_to(app))] = dict(sha256=digest(jar), notices=sorted(notices))
    firmware = {str(path.relative_to(app)): digest(path) for path in sorted((app/'firmware').rglob('*'))
                if path.is_file()}
    return dict(packages=records, jars=archives, firmware=firmware, review_digest=review_digest(),
                missing_wheel_notices=[k for k,v in records.items() if v.get('notices') == []])


def audit(lock, inventory):
    failures = list(inventory['pending'])
    try:
        check_scope(lock, inventory)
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


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', action='store_true')
    parser.add_argument('--scan', type=Path)
    args = parser.parse_args()
    if args.scan:
        print(json.dumps(discover(args.scan), indent=2, sort_keys=True))
    else:
        lock = json.loads((ROOT/'sources.json').read_text())
        inv = json.loads((ROOT/'inventory.json').read_text())
        failures = audit(lock, inv)
        print(json.dumps({'review_digest': review_digest(), 'inputs': len(lock), 'sha256': digest(ROOT/'sources.json'),
                          'release_blockers': failures, 'inventory': inv}, indent=2))
        if args.release and failures:
            raise SystemExit(1)
