"""Generate locked native inputs inside a disposable Ubuntu 22.04 builder.

Read dpkg ownership and authenticated APT indices. Never run maintainer
scripts while assembling the AppDir.
"""
import glob
import json
import os
import re
import subprocess as sp
from pathlib import Path


def run(*args):
    return sp.check_output(args, text=True).strip()


def owner_map():
    owners = {}
    for filename in glob.glob('/var/lib/dpkg/info/*.list'):
        package = Path(filename).stem.split(':')[0]
        for path in Path(filename).read_text().splitlines():
            owners[path.removeprefix('/usr/').lstrip('/')] = package
    return owners


def collect():
    commands = 'ps objdump adb yara sigrok-cli prlimit python3.10 gdb capinfos tshark debugfs lz4 lziprecover lzop simg2img unar zstd partclone.restore cabextract unzip bzip2 xz'.split()
    wanted = {cmd: run('which', cmd) for cmd in commands}
    pending = list(wanted.values())
    pending += glob.glob('/usr/lib/python3.10/lib-dynload/*.so')
    libraries = {}
    # The Nix-built firmware commands also use these Jammy libraries.
    # Their private loader, libc, liblzma and libdeflate come from firmware.nix.
    for soname in (
        'libfontconfig.so.1 libfreetype.so.6 liblzo2.so.2 liblz4.so.1 libuuid.so.1 '
        'libzstd.so.1 libxxhash.so.0 libz.so.1 libbz2.so.1.0'
    ).split():
        path = next(Path("/usr/lib/x86_64-linux-gnu").rglob(soname)).as_posix()
        libraries[soname] = path
        pending.append(path)
    wanted['bzip2'] = '/bin/bunzip2'
    wanted['7z'] = '/usr/lib/p7zip/7z'
    wanted['7z.so'] = '/usr/lib/p7zip/7z.so'
    pending.extend([wanted['7z'], wanted['7z.so']])
    for exe in pending:
        for name, path in re.findall(r'\s+(\S+) => (/\S+)', run('ldd', exe)):
            if re.match(r'lib(c|m|pthread|dl|rt|util|resolv|anl|nss_\w+|gcc_s|stdc\+\+)\.so\.', name):
                continue
            libraries[name] = path
    owners = owner_map()
    packages = {}
    for dest, path in list(wanted.items()) + list(libraries.items()):
        src = os.path.realpath(path).removeprefix('/usr/').lstrip('/')
        key = owners[src]
        packages.setdefault(key, {})[dest] = src
    for name in ['libpython3.10-minimal', 'libpython3.10-stdlib', 'libmagic-mgc', 'libsigrokdecode4', 'libwireshark-data', 'binutils-common', 'base-files', 'gcc-12-base', 'p7zip']:
        packages.setdefault(name, {})
    return packages


def records(pattern):
    for filename in sorted(glob.glob('/var/lib/apt/lists/*' + pattern + '.lz4')):
        if not re.search('_(main|universe)_', filename):
            continue
        data = run('/usr/lib/apt/apt-helper', 'cat-file', filename)
        for block in data.split('\n\n'):
            host = ('https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu/'
                    if 'wireshark-dev' in filename else 'https://archive.ubuntu.com/ubuntu/')
            yield block, host


def resolve(packages):
    versions = run('dpkg-query', '-W', '-f', '${Package} ${Version} ${source:Package} ${source:Version}\n', *packages)
    binary, source = {}, set()
    for line in versions.splitlines():
        pkg, ver, src, srcver = line.split()
        binary[pkg, ver] = src
        source.add((src, srcver))
    results = {}
    for kind, index in [('binary-amd64_Packages', binary), ('source_Sources', source)]:
        names = {key[0] for key in index}
        for block, base in records(kind):
            pkg = block.split('\n', 1)[0][9:]
            if pkg not in names:
                continue
            def get(field):
                return re.search('^' + field + r': (.*)$', block, re.M)[1]
            version = get('Version')
            key = pkg, version
            if key not in index:
                continue
            if index is binary:
                results[pkg + '.deb'] = dict(url=base + get('Filename'), version=version,
                    sha256=get('SHA256'), package=pkg, source=binary.pop(key), files=packages[pkg])
            else:
                for digest, name in re.findall(r'^ ([0-9a-f]{64}) \d+ (\S+)$', block, re.M):
                    results[name] = dict(url=base + get('Directory') + '/' + name,
                        version=version, sha256=digest, source=pkg)
                index.remove(key)
    if source or binary:
        raise ValueError((source, binary))
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == '__main__':
    resolve(collect())
