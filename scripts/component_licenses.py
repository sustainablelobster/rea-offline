"""Keep attribution sources and their scope separate from redistribution approval."""
import json
import re

from fetch import ROOT, digest

# Pin hand-read summaries to the exact notice, including packages that share it.
NATIVE = json.loads((ROOT/'packaging/native-licenses.json').read_text())
NPM_TERMS = 'rea/licenses/npm-runtime-notices.txt'


def native(notice):
    record = NATIVE.get(digest(notice))
    if record and notice.name in record['packages']:
        return record['labels'], 'package notice summary'
    if any(notice.name in row['packages'] for row in NATIVE.values()):
        raise ValueError(f'Review changed native notice {notice.name}')
    fields = re.findall(r'^License:[ \t]*([^\n]*)', notice.read_text(errors='replace'), re.M)
    # Debian copyright files can cover many files under different terms. Some
    # paragraphs start with license prose, which is not a short license name.
    labels = {s.strip() for s in fields if s.strip() and not s.startswith(
        ('The main library ', 'Permission ', 'Redistribution ', 'By obtaining', 'This software', ' * '))}
    if not labels or any(len(s) > 120 for s in labels):
        raise ValueError(f'Review unrecognized native notice {notice.name}')
    return sorted(labels), 'Debian copyright fields'


def npm(pkg, notice):
    value = pkg.get('license')
    if value:
        label = value.get('type') if isinstance(value, dict) else value
        if not isinstance(label, str) or not label.strip():
            raise ValueError('Invalid npm license declaration')
        return label, 'npm manifest'
    if (pkg['name'], pkg['version']) == ('commander', '2.0.0') and all(
            token in notice for token in ('package/Readme.md', '(The MIT License)', 'Copyright (c) 2011 TJ Holowaychuk')):
        return 'MIT', 'upstream README in npm notices'
    raise ValueError(f"Review undeclared npm license for {pkg['name']}")


def wheel(name, declared, paths):
    if declared != 'See wheel metadata':
        return declared
    text = '\n'.join(p.read_text(errors='replace') for p in paths if p.name.upper() == 'LICENSE')
    if name in ('markdown-it-py', 'mdurl') and 'Permission is hereby granted, free of charge' in text:
        return 'MIT'
    if name == 'lz4' and '3. Neither the name' in text and 'Redistribution and use' in text:
        return 'BSD-3-Clause'
    raise ValueError(f'Review missing wheel declaration for {name}')


def ghidra(app, path, record):
    if record.get('module_license'):
        return record['module_license'], 'Ghidra module manifest'
    parents = record['parent_evidence']
    dmg = 'ghidra/GPL/DMG/LICENSE.txt'
    if dmg in parents:
        sections = (app/dmg).read_text().split('\n\n')
        matches = [group.strip().rstrip(':') for group, files in zip(sections, sections[1:])
                   if 'data/lib/'+path.name.lower() in files.lower()]
        if matches not in (['GPL 3'], ['LGPL 2.1']):
            raise ValueError(f'Review DMG license for {path.name}')
        return matches[0], 'Ghidra DMG file listing'
    if 'ghidra/LICENSE' in parents:
        for file in parents:
            if file.endswith('/LICENSE.txt') and 'Apache 2.0 license' not in (app/file).read_text():
                raise ValueError(f'Review parent license for {path.name}')
        if 'Apache License' in (app/'ghidra/LICENSE').read_text():
            return 'Apache-2.0', 'Ghidra parent distribution'
    raise ValueError(f'No Ghidra license evidence for {path.name}')


def properties(scope, files):
    return [{'name': 'rea:license-scope', 'value': scope}] + [
        {'name': 'rea:license-evidence', 'value': name} for name in sorted(files)]


def names(values):
    return [{'license': {'name': value}} for value in values]
