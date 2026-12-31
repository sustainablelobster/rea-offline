"""Build the separate source download and verify both release files."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import tarfile

from fetch import ROOT, digest

IMAGE = 'REA-x86_64.AppImage'
SOURCES = 'REA-sources.tar'
LIMIT = 2**31
PROJECT_FILES = ('LICENSE', 'NOTICE', 'inventory.json', 'discovery.json', 'sources.json',
                 'flake.lock', 'flake.nix')
PROJECT_DIRS = ('scripts', 'packaging', 'tests')


def project_files():
    for name in PROJECT_FILES:
        yield ROOT/name
    for folder in PROJECT_DIRS:
        for path in sorted((ROOT/folder).rglob('*')):
            if path.is_file() and '__pycache__' not in path.parts:
                yield path


def tree_digest(root):
    """Include all files, executable flags and link destinations, independent of mount path."""
    result = hashlib.sha256()
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            target = os.readlink(path)
            if os.path.isabs(target) or not path.resolve(strict=True).is_relative_to(root.resolve()):
                raise ValueError(f'Non-relocatable link {path}')
            entry = ['link', target]
        elif path.is_file():
            entry = ['file', bool(path.stat().st_mode & 0o111), digest(path)]
        elif path.is_dir():
            entry = ['dir']
        else:
            raise ValueError(f'Unsupported file {path}')
        result.update(json.dumps([str(path.relative_to(root)), *entry]).encode() + b'\n')
    return result.hexdigest()


def pack_sources(folder, output, epoch):
    # Most inputs are already compressed. Keep their original bytes and names.
    def normalize(member):
        if not (member.isfile() or member.isdir()):
            raise ValueError(f'Unexpected source member {member.name}')
        member.uid = member.gid = 0
        member.uname = member.gname = ''
        member.mtime = epoch
        member.mode = 0o755 if member.isdir() or member.mode & 0o111 else 0o644
        return member

    with tarfile.open(output, 'w', format=tarfile.GNU_FORMAT, dereference=True) as archive:
        archive.add(folder, arcname='REA-sources', filter=normalize)


def check_archive(archive, lock):
    """Check the actual download against the pins and the packaging checkout."""
    expected = {str(p.relative_to(ROOT)): digest(p) for p in project_files()}
    for name, pin in lock.items():
        if (name in ('nativeaot', 'upstream') or 'sdist' in pin or name.endswith('-src')
                or ('source' in pin and 'package' not in pin)):
            expected['sources/'+name] = pin['payload_sha256'] if name == 'yr-src' else pin['sha256']
    with tarfile.open(archive) as tar:
        for member in tar:
            if member.isdir():
                continue
            path = str(Path(member.name).relative_to('REA-sources'))
            if path.startswith(('firmware/sources/', 'ghidra/')):
                continue  # Upstream trees from the Nix firmware build and verified Ghidra ZIP.
            if not member.isfile() or expected.pop(path, None) != hashlib.file_digest(
                    tar.extractfile(member), 'sha256').hexdigest():
                raise ValueError(f'Unexpected source file {path}')
    if expected:
        raise ValueError(f'Missing sources: {sorted(expected)}')


def verify(directory):
    for name in (IMAGE, SOURCES):
        size = (directory/name).stat().st_size
        if not 0 < size < LIMIT:
            raise ValueError(f'Invalid GitHub release asset size for {name}: {size}')
        print(f'{name} {size} bytes')
    if (directory/'SHA256SUMS').read_text() != f'{digest(directory/IMAGE)}  {IMAGE}\n':
        raise ValueError('Image does not match SHA256SUMS')
    report = json.loads((directory/'licensing.json').read_text())
    if digest(directory/SOURCES) != report['sources_sha256']:
        raise ValueError('Source archive does not match the licensing report')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    verify(parser.parse_args().directory)
