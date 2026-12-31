"""Build the separate source download and verify both release files."""
from pathlib import Path
import argparse
import hashlib
import io
import json
import os
import tarfile
from zipfile import ZipFile

from fetch import ROOT, digest

IMAGE = 'REA-x86_64.AppImage'
SOURCE_ROOT = 'REA-GPLv2-only-sources'
SOURCES = SOURCE_ROOT + '.tar.xz'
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


# Select sources by the licenses of the shipped programs.
# OpenJDK and JavaHelp use GPLv2 with the Classpath exception. debugfs is GPLv2.
JAVA_SOURCES = ('jdk-src', 'javahelp-src')
# The JavaHelp distribution includes separately licensed demos and documentation.
JAVAHELP_BUILD = ('README.ant', 'javahelp_nbproject/', 'JSearchClient_nbproject/',
                  'JSearchIndexer_nbproject/', 'jhMaster/GNUmakefile', 'jhMaster/JavaHelp/build/',
                  'jhMaster/JavaHelp/javahelp/bin/', 'jhMaster/JavaHelp/src/')
NATIVE_SOURCES = ('e2fsprogs',)


def source_files(cache, lock):
    """Expand gzip before XZ compression. Keep .dsc inputs byte-for-byte intact."""
    for name in JAVA_SOURCES:
        with tarfile.open(cache/name, 'r:gz') as src:
            for member in src:
                path = Path(member.name)
                if path.is_absolute() or '..' in path.parts or not (member.isdir() or member.isfile()):
                    raise ValueError(f'Unexpected source member {member.name}')
                if name == 'javahelp-src' and not member.name.partition('/')[2].startswith(JAVAHELP_BUILD):
                    continue
                if member.isfile():
                    yield member.name, member.mode, src.extractfile(member).read()
    with ZipFile(cache/'ghidra') as ghidra:
        license_file, = (n for n in ghidra.namelist() if n.partition('/')[2] ==
                         'licenses/GPL_2_With_Classpath_Exception.txt')
        yield 'JavaHelp-LICENSE.txt', 0o644, ghidra.read(license_file)
    for source in NATIVE_SOURCES:
        files = sorted(k for k, pin in lock.items() if pin.get('source') == source and 'package' not in pin)
        if not any(k.endswith('.dsc') for k in files):
            raise ValueError(f'Missing source descriptor for {source}')
        for name in files:
            yield f'{source}/{name}', 0o644, (cache/name).read_bytes()


def pack_sources(cache, lock, output, epoch):
    """Write only the reviewed inputs from the verified cache."""
    expected = {}
    with tarfile.open(output, 'w:xz', format=tarfile.GNU_FORMAT) as archive:
        for name, mode, data in source_files(cache, lock):
            member = tarfile.TarInfo(f'{SOURCE_ROOT}/{name}')
            member.mtime = epoch
            member.mode = 0o755 if mode & 0o111 else 0o644
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
            expected[member.name] = hashlib.sha256(data).digest()
    with tarfile.open(output, 'r:xz') as archive:
        for member in archive:
            if not member.isfile() or expected.pop(member.name, None) != hashlib.file_digest(
                    archive.extractfile(member), 'sha256').digest():
                raise ValueError(f'Unexpected source file {member.name}')
    if expected:
        raise ValueError(f'Missing source file {next(iter(expected))}')


def verify(directory):
    for name in (IMAGE, SOURCES):
        size = (directory/name).stat().st_size
        if not 0 < size < LIMIT:
            raise ValueError(f'Invalid GitHub release asset size for {name}: {size}')
        print(f'{name} {size} bytes')
    if (directory/'SHA256SUMS').read_text() != f'{digest(directory/IMAGE)}  {IMAGE}\n':
        raise ValueError('Image does not match SHA256SUMS')
    report = json.loads((directory/'licensing.json').read_text())
    if report['sources_file'] != SOURCES or digest(directory/SOURCES) != report['sources_sha256']:
        raise ValueError('Source archive does not match the licensing report')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    verify(parser.parse_args().directory)
