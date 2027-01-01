"""Read the admission rules of the selected REA release without executing its code."""
import json
import re
import tarfile


# Source module names also identify the unbundled JS shipped in the npm package.
MODULES = (
    'android/JadxRelease', 'apktool/ApktoolConfiguration', 'browser/history/CaptureProviderIdentities',
    'domain/wasm/wasmArtifact', 'ghidra/GhidraReleasePolicy', 'javascript/recovery/WakaruRelease',
    'kuna/KunaRelease', 'signals/SigrokRecordingProvider',
)
BRIDGE = 'bridge/mitmproxy/capture.py'
SOURCE = {f'src/{name}.ts': name for name in MODULES} | {p: p for p in ('package.json', BRIDGE)}
PACKAGE = {f'dist/{name}.js': name for name in MODULES} | {p: p for p in ('package.json', BRIDGE)}
STABLE = r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}'


def numbers(version):
    if not re.fullmatch(STABLE, version):
        raise ValueError(f'Expected a stable version, got {version!r}')
    return tuple(map(int, version.split('.')))


def accepts(version, requirement):
    """Stable npm comparators used by REA. Reject unfamiliar syntax even in an unused branch."""
    actual = numbers(version)
    matched = False
    for branch in requirement.split('||'):
        allowed = bool(branch.strip())
        if not allowed:
            raise ValueError(f'Empty range in {requirement!r}')
        for term in branch.split():
            match = re.fullmatch(r'(\^|>=?|<=?|=)?(' + STABLE + ')', term)
            if not match:
                raise ValueError(f'Unrecognized version requirement {term!r}')
            op, limit = match.groups()
            bound = numbers(limit)
            if op == '^':
                # A caret permits changes after the first nonzero component.
                width = 1 if bound[0] else 2 if bound[1] else 3
                allowed &= actual >= bound and actual[:width] == bound[:width]
            else:
                allowed &= {'>': actual > bound, '>=': actual >= bound, '<': actual < bound,
                            '<=': actual <= bound, '=': actual == bound}[op or '=']
        matched |= allowed
    return matched


def extract(files):
    """Keep verified baselines distinct from conditions that actually reject a tool."""
    def one(module, pattern):
        matches = re.findall(pattern, files[module], re.M)
        if len(matches) != 1:
            raise ValueError(f'Review changed REA compatibility rule in {module}')
        return matches[0]

    def constant(module, name):
        return one(module, rf'^export const {name} = "([^"]+)";')

    package = json.loads(files['package.json'])
    profile = one(BRIDGE, r'^PROFILE = "([^"]+)"$')
    numbers(profile)
    one(BRIDGE, r'^\s+if version\.VERSION != PROFILE:')
    identity = one('browser/history/CaptureProviderIdentities',
                   r'MITMPROXY_CAPTURE_PROVIDER_IDENTITY = \{[^}]*?version: "([^"]+)"')
    if profile != identity:
        raise ValueError('Conflicting mitmproxy bridge and decoder versions')
    ghidra = 'ghidra/GhidraReleasePolicy'
    verified = constant(ghidra, 'SUPPORTED_GHIDRA_VERSION')
    major = int(verified.split('.')[0])
    floor = one(ghidra, r'^export const ADMITTED_GHIDRA_MINOR_FLOOR = (\d+);')
    java = one(ghidra, r'^export const SUPPORTED_GHIDRA_JAVA_MAJOR = (\d+);')
    wabt = 'domain/wasm/wasmArtifact'
    baseline = constant(wabt, 'WABT_VERSION')
    accepted = one(wabt, r'^export const WABT_ACCEPTED_RANGE = `([^`]+)`;')
    accepted = accepted.replace('${WABT_VERSION}', baseline)
    sigrok = one('signals/SigrokRecordingProvider', r'!/\^sigrok-cli (\d+\\\.\d+\\\.\d+)\(\?:')
    minimum = one('apktool/ApktoolConfiguration', r'supportsDocumentedVersion: atLeast\("([^"]+)"\)')
    jadx = 'android/JadxRelease'
    version = one(jadx, r'JADX_RELEASE = Object\.freeze\(\{\s*version: "([^"]+)"')
    numbers(version)
    rules = {
        'node': dict(requires=package['engines']['node']),
        'mitmdump': dict(requires=profile),
        'apktool': dict(requires='>=' + minimum),
        'jadx-mcp': dict(requires=version, sha256=one(jadx, r'^\s+sha256: "([a-f0-9]{64})"')),
        'ghidra': dict(requires=f'>={major}.{floor}.0 <{major+1}.0.0', verified=verified),
        'jdk': dict(verified_major=int(java)),
        'kuna': dict(verified=constant('kuna/KunaRelease', 'KUNA_VERIFIED_VERSION')),
        'sigrok-cli': dict(requires=sigrok.replace('\\', '')),
        'wabt': dict(requires=accepted, verified=baseline),
        'wakaru': dict(requires=constant('javascript/recovery/WakaruRelease', 'WAKARU_ACCEPTED_RANGE')),
        'frida': dict(requires=package['optionalDependencies']['frida']),
        'lzma': dict(requires=package['dependencies']['@napi-rs/lzma']),
    }
    for name, rule in rules.items():
        if 'requires' in rule:
            try:
                accepts('0.0.0', rule['requires'])
            except (TypeError, ValueError, AttributeError) as error:
                raise ValueError(f'Unrecognized REA requirement for {name}: {rule}') from error
    return rules


def check_package(archive, rules):
    files = {}
    with tarfile.open(archive) as tar:
        for item in tar:
            key = PACKAGE.get(item.name.partition('/')[2])
            if key:
                if key in files or not item.isfile():
                    raise ValueError(f'Ambiguous REA module {key}')
                files[key] = tar.extractfile(item).read().decode()
    if extract(files) != rules:
        raise ValueError('Published REA package and upstream compatibility rules disagree')


def validate(rules, tools, lock):
    for name, rule in rules.items():
        if 'requires' not in rule:
            continue
        if name == 'sigrok-cli':
            version = lock['sigrok-cli.deb']['version'].split(':')[-1].split('-')[0]
        else:
            version = tools[name]['version']
        if name == 'ghidra' and version.count('.') == 1:
            version += '.0'
        if not accepts(version, rule['requires']):
            raise ValueError(f"{name} {version} does not satisfy REA requirement {rule['requires']}")
        if 'sha256' in rule and lock[name]['sha256'] != rule['sha256']:
            raise ValueError(f'{name} differs from the JAR REA requires')


def check_java(properties, version):
    # Bounds are defined by the selected Ghidra distribution. The REA JDK major is advisory.
    values = dict(line.split('=', 1) for line in properties.splitlines() if line.startswith('application.java.'))
    minimum = int(values['application.java.min'])
    maximum = values.get('application.java.max')
    major = int(version.split('.')[0])
    if major < minimum or (maximum and major > int(maximum)):
        raise ValueError(f'JDK {version} outside Ghidra Java bounds {minimum}..{maximum or "latest"}')
