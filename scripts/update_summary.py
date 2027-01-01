"""Summarize the staged update separately from releases we only discovered."""
import json
import subprocess


def read(ref, path):
    return json.loads(subprocess.check_output(['git', 'show', f'{ref}:{path}']))


def records(ref):
    tools = read(ref, 'inventory.json')['tools']
    sources = read(ref, 'sources.json')
    components = read(ref, 'packaging/components.json')
    versions = {name: item['version'] for name, item in tools.items() if 'version' in item}
    deps = {}
    for key, item in sources.items():
        if 'maven' in item:
            name, version = item['maven'].rsplit(':', 1)
            deps.setdefault(name, []).append(version)
        elif item.get('mitmdump_only'):
            name, version = item['reference'].rsplit('-', 1)
            deps.setdefault('mitmdump / '+name, []).append(version)
        elif 'frozen' in item or 'package' in item:
            deps[key] = [item['version']]
    for item in components:
        deps[item['parent']+' / '+item['name']] = [item['version']]
    licenses = {name: item['license'] for rows in (tools, sources) for name, item in rows.items()
                if 'license' in item}
    return versions, {k: ', '.join(sorted(v)) for k, v in deps.items()}, licenses


def changes(title, before, after, empty):
    lines = [f'- {name} — {before.get(name, "absent")} → {after.get(name, "absent")}'
             for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)]
    if lines or empty:
        print('### '+title)
        print('\n'.join(lines) or empty)
        print()


if __name__ == '__main__':
    old = records('HEAD')
    staged = records('')
    changes('Bundled tools', old[0], staged[0], 'No bundled tool version changes.')
    changes('Dependencies', old[1], staged[1], '')
    changes('Declared license changes', old[2], staged[2], 'No changes to declared licenses.')
    print('Available releases in `providers.json` are tracked separately from the versions in the AppImage.')
