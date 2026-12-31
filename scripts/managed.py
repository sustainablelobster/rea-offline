"""Check ILSpy runtime ownership and preserve NuGet declarations and notices."""
import json
from pathlib import Path
import re
from xml.etree import ElementTree
from zipfile import ZipFile

from component_licenses import names, properties
from fetch import digest

# These projects come from the ilspycmd distribution, not separate NuGet packages.
PROJECTS = {'ilspycmd', 'ICSharpCode.BamlDecompiler', 'ICSharpCode.Decompiler', 'ICSharpCode.ILSpyX'}


def read_manifest(app):
    manifest = json.loads((app/'ilspy/ilspycmd.deps.json').read_text())
    target = manifest['targets'][manifest['runtimeTarget']['name']]
    if target.keys() != manifest['libraries'].keys():
        raise ValueError('Review the ILSpy runtime target')
    return manifest['libraries'], target


def dotnet(app):
    root = app/'dotnet'
    manifest, = (root/'shared/Microsoft.NETCore.App').glob('*/Microsoft.NETCore.App.deps.json')
    deps = json.loads(manifest.read_text())
    identity = 'Microsoft.NETCore.App.Runtime.linux-x64/'+manifest.parent.name
    target = deps['targets'][deps['runtimeTarget']['name']]
    if target.keys() != {identity} or deps['libraries'].keys() != {identity}:
        raise ValueError('Review .NET runtime packages')
    files = {manifest.parent/name for name, _ in runtime_files(target[identity])}
    files.update([root/'dotnet', root/'host/fxr'/manifest.parent.name/'libhostfxr.so'])
    notices = [root/'LICENSE.txt', root/'ThirdPartyNotices.txt']
    metadata = [manifest, manifest.parent/'Microsoft.NETCore.App.runtimeconfig.json', manifest.parent/'.version']
    if files | set(notices + metadata) != {p for p in root.rglob('*') if p.is_file()}:
        raise ValueError('Unmapped .NET runtime files')
    return dict(identity=identity, files={str(p.relative_to(app)): digest(p) for p in files},
                notices={str(p.relative_to(app)): digest(p) for p in notices})


def runtime_files(record):
    for section in ('runtime', 'runtimeTargets', 'native', 'resources'):
        for member, meta in record.get(section, {}).items():
            local = Path(meta.get('localPath', Path(member).name))
            if local.is_absolute() or '..' in local.parts:
                raise ValueError(f'Unsafe ILSpy asset {local}')
            yield member, local


def metadata_files(archive):
    spec, = [n for n in archive.namelist() if n.lower().endswith('.nuspec')]
    yield 'package.nuspec', archive.read(spec)
    for name in sorted(archive.namelist()):
        if re.search(r'(^|/)[^/]*(?:licen[cs]e|notice|copyright)[^/]*$', name, re.I):
            yield Path(name).name, archive.read(name)


def install_notices(app, lock, cache):
    """Only notices and manifests leave the pinned build-time archives."""
    libs, target = read_manifest(app)
    for key, row in lock.items():
        if 'nuget' not in row:
            continue
        package = row['nuget']
        if libs[package]['sha512'] != row['content_hash']:
            raise ValueError(f'NuGet content hash changed for {package}')
        folder = app/'legal/notices/nuget'/key
        folder.mkdir(parents=True)
        with ZipFile(cache/key) as z:
            for member, local in runtime_files(target[package]):
                if z.read(member) != (app/'ilspy'/local).read_bytes():
                    raise ValueError(f'ILSpy asset differs from {key}: {member}')
            for name, data in metadata_files(z):
                with (folder/name).open('xb') as f:
                    f.write(data)


def declaration(app, key, identity, lock):
    folder = app/'legal/notices/nuget'/key
    xml = ElementTree.parse(folder/'package.nuspec').find('{*}metadata')
    if xml.findtext('{*}id')+'/'+xml.findtext('{*}version') != identity:
        raise ValueError(f'NuGet identity mismatch for {identity}')
    element = xml.find('{*}license')
    notices = sorted(folder.iterdir())
    # Some archives only link to a floating license URL. Use the tagged text in the lock.
    pin = lock[key]
    if 'supplement' in pin:
        extra = [pin['supplement']]
        declared = pin.get('license') if element is None else element.text
        if not declared or (element is not None and element.get('type') != 'expression'):
            raise ValueError(f'Missing NuGet license for {identity}')
    else:
        if element is None or element.get('type') != 'expression' or not element.text:
            raise ValueError(f'Review NuGet license for {identity}')
        declared = element.text
        name = identity.split('/')[0]
        if name.startswith(('Microsoft.', 'System.')):
            extra = ['ilspy-dotnet-license'] if not (folder/'LICENSE.TXT').exists() else []
        elif name.startswith('NuGet.'):
            extra = ['ilspy-nuget-license']
            notices.append(app/'rea/licenses/Apache-2.0.txt')
        elif name.startswith('McMaster.'):
            extra = ['ilspy-mcmaster-license']
        elif name == 'Newtonsoft.Json' and (folder/'LICENSE.md').is_file():
            extra = []
        else:
            raise ValueError(f'Review supplemental notices for {identity}')
    repo = xml.find('{*}repository')
    if extra and 'supplement' not in pin:
        if repo is None or repo.get('commit') not in lock[extra[0]]['url'].split('/'):
            raise ValueError(f'Review supplemental license revision for {identity}')
    notices.extend(app/'legal/notices'/name for name in extra)
    return declared, notices


def inventory(app, lock):
    libs, target = read_manifest(app)
    pins = {v['nuget']: k for k, v in lock.items() if 'nuget' in v}
    if (len(pins) != sum('nuget' in row for row in lock.values())
            or pins.keys() != {k for k,v in libs.items() if v['type'] == 'package'}
            or {k.split('/')[0] for k,v in libs.items() if v['type'] == 'project'} != PROJECTS):
        raise ValueError('Review changed ILSpy packages')
    owners = {}
    records = {}
    for identity, meta in libs.items():
        name, version = identity.split('/')
        files = {}
        for _, local in runtime_files(target[identity]):
            if local in owners:
                raise ValueError(f'Duplicate ILSpy asset {local}')
            owners[local] = identity
            files[str(local)] = digest(app/'ilspy'/local)
        if not files:
            raise ValueError(f'No ILSpy files for {identity}')
        if identity in pins:
            key = pins[identity]
            if lock[key]['content_hash'] != meta['sha512']:
                raise ValueError(f'NuGet lock mismatch for {identity}')
            label, paths = declaration(app, key, identity, lock)
        elif name in PROJECTS and meta['type'] == 'project':
            key = 'ilspycmd'
            label, paths = 'MIT', [app/'legal/notices/ilspycmd-license']
            if name != 'ilspycmd':
                version = target[identity]['runtime'][name+'.dll']['fileVersion']
        else:
            raise ValueError(f'Unknown ILSpy project {identity}')
        deps = sorted(k+'/'+v for k,v in target[identity].get('dependencies', {}).items())
        if set(deps) - libs.keys():
            raise ValueError(f'Unresolved ILSpy dependency in {identity}')
        records[identity] = dict(name=name, version=version, kind=meta['type'], declared=label,
                                 input=key, files=files, dependencies=deps,
                                 notices={str(p.relative_to(app)): digest(p) for p in paths})
    if owners.keys() != {p.relative_to(app/'ilspy') for p in (app/'ilspy').rglob('*.dll')}:
        raise ValueError('Unmapped ILSpy runtime files')
    return records


def add_components(components, records):
    root, = [c for c in components if c['name'] == 'ilspycmd']
    graph = []
    for identity, row in records.items():
        ref = 'ilspy:'+identity
        if row['name'] == 'ilspycmd':
            component = root
        else:
            component = dict(type='library', name=row['name'], version=row['version'],
                             licenses=names([row['declared']]))
            if row['kind'] == 'package':
                component['purl'] = f"pkg:nuget/{row['name']}@{row['version']}"
            if len(row['files']) == 1:
                component['hashes'] = [{'alg': 'SHA-256', 'content': next(iter(row['files'].values()))}]
            components.append(component)
        component['bom-ref'] = ref
        scope = 'NuGet package' if row['kind'] == 'package' else 'ILSpy project'
        component['properties'] = properties(scope, row['notices'])
        component['properties'].extend({'name': 'location', 'value': 'ilspy/'+file} for file in row['files'])
        graph.append({'ref': ref, 'dependsOn': ['ilspy:'+k for k in row['dependencies']]})
    return graph
