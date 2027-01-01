"""Summarize the staged update separately from releases we only discovered."""
import json
from itertools import chain
import re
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
        elif 'reference' in item:
            # Include shared versions that are still required by another tool.
            name, version = re.fullmatch(r'(.+)-(\d+\.\d+\.\d+.*)', item['reference']).groups()
            deps.setdefault('Rust / '+name, []).append(version)
        elif 'frozen' in item:
            deps['mitmdump / '+item['frozen']] = [item['version']]
        elif 'package' in item:
            deps[key] = [item['version']]
    for item in components:
        deps[item['parent']+' / '+item['name']] = [item['version']]
    licenses = {}
    for key, item in chain(tools.items(), sources.items()):
        if 'license' in item:
            name = item['maven'].rsplit(':', 1)[0] if 'maven' in item else key
            licenses.setdefault(name, set()).add(item['license'])
    licenses = {k: ', '.join(sorted(v)) for k, v in licenses.items()}
    return versions, deps, licenses


def changes(title, before, after, empty, *, multiple=False):
    lines = []
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        if multiple:
            previous, current = set(old or []), set(new or [])
            old = ', '.join(sorted(previous - current))
            new = ', '.join(sorted(current - previous))
        if old != new:
            delta = f'{old} → {new}' if old and new else (f'added {new}' if new else f'removed {old}')
            lines.append(f'- {name} — {delta}')
    if lines or empty:
        print('### '+title)
        print('\n'.join(lines) or empty)
        print()


if __name__ == '__main__':
    old = records('HEAD')
    staged = records('')
    changes('Bundled tools', old[0], staged[0], 'No bundled tool version changes.')
    changes('Dependencies', old[1], staged[1], '', multiple=True)
    changes('Declared license changes', old[2], staged[2], 'No changes to declared licenses.')
    print('Available releases in `providers.json` are tracked separately from the versions in the AppImage.')
