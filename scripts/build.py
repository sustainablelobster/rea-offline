"""Build a relocatable AppDir and Type 2 image from an already verified cache."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tarfile
import tempfile

import android
import crates
import evidence
import frozen
import managed
import notices
import npm
import release
from fetch import ROOT, digest, verify
from catalog import (JDK_COMMANDS, WABT_COMMANDS, check_credits, check_payload, check_scope,
                     check_sources, discover, licensing, report)

IMAGE = release.IMAGE
EPOCH = 1735689600
COMPRESS = {
    "zstd": ["-comp", "zstd", "-Xcompression-level", "9"],
    "xz": ["-comp", "xz", "-Xbcj", "x86"],
    "store": ["-noI", "-noD", "-noF", "-noX"],
    "fast": ["-comp", "zstd", "-Xcompression-level", "3"],
}


def run(*cmd):
    sp.run(cmd, check=True)


def copy(src, target, executable=False):
    target.parent.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(src, target)
    target.chmod(0o755 if executable else 0o644)


def unpack(archive, target, strip=True, select=None):
    target.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        for member in tar:
            if select and not select(member.name):
                continue
            if strip:
                head, _, name = member.name.partition('/')
                if not name:
                    continue
                if member.islnk():
                    member.linkname = member.linkname.removeprefix(head + '/')
                member.name = name
            tar.extract(member, target, filter="data")


def unzip(archive, target):
    run('unzip', '-qq', '-o', archive, '-d', target)


def patch_rea(rea):
    # The CLI ships both an ES module tree and compiled command chunks.
    # Check the anchors in both and refuse to silently lose offline behavior.
    def patch(path, anchor, addition):
        text = path.read_text()
        if text.count(anchor) != 1:
            raise ValueError(f"Review upstream change in {path}: {anchor}")
        path.write_text(text.replace(anchor, anchor + '\n' + addition))

    dist = rea / "dist"
    (chunk,) = (dist / "cli-runtime").glob("commandSuggestion-*.js")
    for path in [chunk, dist / "application/ClientRegistrationIdentity.js"]:
        patch(path, 'currentClientRegistrationCommand = (selection = {}) => {',
              'if (process.env.REA_OFFLINE_LAUNCHER) return [process.env.REA_OFFLINE_LAUNCHER, "mcp"];')
        patch(path, 'inspectDirectRegistrationCommand = (command, currentCommandPath, lookup) => {',
              '''if (process.env.REA_OFFLINE_LAUNCHER && command.length === 2 &&
                 command[0] === process.env.REA_OFFLINE_LAUNCHER && command[1] === "mcp")
                 return {launch:"offline",identity:"owned",installation:"current",entrypoint:command[0]};''')
    (chunk,) = (dist / "cli-runtime").glob("SetupRegistrationEnvironment-*.js")
    for path in [chunk, dist / "application/SetupRegistrationEnvironment.js"]:
        patch(path, 'Object.entries(registrationEnvironment).filter(([key]) =>',
              '!String(registrationEnvironment[key]).startsWith(process.env.REA_OFFLINE_ROOT + "/") &&')
        patch(path, 'const value = environment[key];',
              'if (String(value).startsWith(process.env.REA_OFFLINE_ROOT + "/")) return [];')
    for path in [chunk, dist / 'application/ClientRegistrationStatus.js']:
        marker = 'if (commandFacts.launch === "managed_shim")'
        text = path.read_text()
        if text.count(marker) != 1:
            raise ValueError(f"Review registration alignment in {path}")
        path.write_text(text.replace(marker, 'if (commandFacts.launch === "offline" && identity === "owned") return "aligned";\n' + marker))
    (chunk,) = (dist / "cli-runtime").glob("SetupHost-*.js")
    for path in [chunk, dist / "application/SetupPlan.js"]:
        text, count = re.subn(r'const installHopper = input\.forceHopperInstall[^;]+;',
                              'const installHopper = false;', path.read_text())
        if count != 1:
            raise ValueError(f"Review upstream Hopper setup logic in {path}")
        path.write_text(text)
    skill = rea / 'skills/reverse-engineer-anything/SKILL.md'
    skill.write_text(re.sub(r'npx (?:-y )?rea-agents(?:@[\d.]+)?', 'REA-x86_64.AppImage', skill.read_text()))


def native(cache, lock, app, work):
    tree = work / 'debs'
    owners = {}
    selected = {}
    for name, entry in lock.items():
        if name.endswith('.deb'):
            with sp.Popen(['dpkg-deb', '--fsys-tarfile', cache / name], stdout=sp.PIPE) as proc:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                    for member in archive:
                        if member.isfile():
                            archive.extract(member, tree, filter="data")
                            owners[tree/member.name] = name
                proc.stdout.read()
                if proc.wait():
                    raise ValueError(f"Invalid package {name}")
    for name, entry in lock.items():
        if 'files' not in entry:
            continue
        pkg = entry['package']
        for dest, rel in entry['files'].items():
            path = tree / rel
            if not path.is_file():
                path = tree / 'usr' / rel
            if '.so.' in dest or dest.endswith('.so'):
                target = app / 'native/lib' / dest
                copy(path, target)
            else:
                target = app / 'native/bin' / dest
                copy(path, target, True)
                copy(ROOT / 'packaging/native', app / 'bin' / dest, True)
            if owners[path] != name or target in selected:
                raise ValueError(f'Unexpected native file owner for {dest}')
            selected[target] = path
        doc = tree / 'usr/share/doc' / pkg / 'copyright'
        if not doc.is_file():
            # These split packages use symlinks to a sibling's notice.
            # Only regular files are imported from the distribution archives.
            parent = {'gcc-12': 'gcc-12-base', 'binutils': 'binutils-common', 'ncurses': 'libtinfo6',
                      'python3.10': 'libpython3.10-minimal'}.get(entry['source'], entry['source'])
            doc = tree / 'usr/share/doc' / parent / 'copyright'
        if not doc.is_file() or not doc.resolve().is_relative_to(tree):
            raise ValueError(f"Missing native package notice: {pkg}")
        copy(doc, app / 'legal/notices' / pkg)
    for item in ['share/common-licenses', 'lib/python3.10', 'share/libsigrokdecode', 'share/gdb', 'share/wireshark', 'lib/x86_64-linux-gnu/wireshark']:
        shutil.copytree(tree / 'usr' / item, app / 'native' / item, symlinks=True)
    for link in (app / 'native').rglob('*'):
        if link.is_symlink() and (not link.exists() or not link.resolve().is_relative_to(app)):
            link.unlink()
    magic = app / 'native/share/misc/magic.mgc'
    selected[magic] = tree / 'usr/lib/file/magic.mgc'
    copy(selected[magic], magic)
    files = {}
    for path in (app/'native').rglob('*'):
        if path.is_file():
            source = selected.get(path, tree/'usr'/path.relative_to(app/'native'))
            files[str(path.relative_to(app))] = dict(input=owners[source], member=str(source.relative_to(tree)),
                                                     sha256=digest(source))
    for cmd in ['python3', 'apktool', 'ilspycmd']:
        copy(ROOT / 'packaging/native', app / 'bin' / cmd, True)
    shutil.rmtree(tree)
    return files


def nativeaot(cache, app, work):
    source, bridge, classes = [work / n for n in ('nativeaot', 'bridge', 'classes')]
    unpack(cache / 'nativeaot', source)
    unpack(cache / 'upstream', bridge, select=lambda n: '/bridge/nativeaot/' in n)
    classes.mkdir()
    files = sorted((source / 'src/main/java').rglob('*.java')) + sorted(bridge.rglob('*.java'))
    cp = ':'.join(map(str, sorted((app / 'ghidra/Ghidra').rglob('*.jar'))))
    java = Path(os.environ.get("JAVA_HOME", app / "jdk")) / "bin"
    run(java / "javac", '-J-Xmx512m', '-J-XX:ActiveProcessorCount=2', '--release', '25',
        '-proc:none', '-cp', cp, '-d', classes, *files)
    copy(source / 'LICENSE.md', classes / 'LICENSE-ghidra-nativeaot.md')
    run(java / "jar", '--create', '--file', app / 'nativeaot.jar',
        '--date=2025-01-01T00:00:00Z', '-C', classes, '.')


def extras(cache, app, source_root):
    bundle = Path(os.environ['REA_FIRMWARE_BUNDLE'])
    shutil.copytree(bundle, app/'firmware', copy_function=shutil.copyfile,
                    ignore=shutil.ignore_patterns('sources'))
    shutil.copytree(bundle/'sources', source_root/'firmware/sources', copy_function=shutil.copyfile)
    notices.firmware_licenses(bundle/'sources', app/'legal/notices/firmware')
    manifest = json.loads((bundle/'manifest.json').read_text())
    version, = [p['version'] for p in crates.graph(bundle/'bin/binwalk') if p.get('root')]
    if not any(e['pname'] == 'binwalk' and e['version'] == version for e in manifest):
        raise ValueError("Binwalk and the firmware manifest disagree")
    for name in ('binwalk', 'sasquatch', 'sasquatch-v4be', 'fsck.erofs'):
        (app/'firmware/bin'/name).chmod(0o755)
        copy(ROOT/'packaging/firmware', app/'bin'/name, True)
    (app/'firmware/lib/ld-linux-x86-64.so.2').chmod(0o755)
    for name in ('unblob', 'jefferson', 'ubireader_extract_files', 'ubireader_extract_images'):
        copy(ROOT/'packaging/unblob', app/'bin'/name, True)
    (app/'native/bin/7z.so').symlink_to('../lib/7z.so')
    for key in ('upstream', 'nativeaot'):
        copy(cache/key, source_root/'sources'/key)
    for key, files in [('ghidra-src', ['NOTICE']), ('binwalk-src', ['LICENSE']),
                       ('runtime-src', ['LICENSE']), ('runtime-musl-src', ['COPYRIGHT']),
                       ('runtime-zlib-src', ['LICENSE', 'zlib.h']), ('runtime-zstd-src', ['LICENSE', 'COPYING']),
                       ('runtime-mimalloc-src', ['LICENSE']), ('runtime-libfuse-src', ['LICENSE', 'LGPL2.txt']),
                       ('runtime-squashfuse-src', ['LICENSE']), ('vectorscan-src', ['LICENSE', 'COPYING']),
                       ('rizin-src', ['COPYING', 'COPYING.LESSER']),
                       ('cffi-libffi-src', ['LICENSE']),
                       ('rizin-sigdb-reference', ['README.md'])]:
        unpack(cache/key, app/'legal/notices'/key,
               select=lambda n: n.partition('/')[2] in files)
        for filename in files:
            if not (app/'legal/notices'/key/filename).stat().st_size:
                raise ValueError(f'Missing notice {key}/{filename}')


def jdk_member(path):
    # Keep the runtime modules, compiler and legal tree together. The full
    # matching JDK source archive is supplied in the source download.
    name = path.partition('/')[2]
    return (name in ('NOTICE', 'LICENSE', 'release')
            or name in {f'bin/{cmd}' for cmd in JDK_COMMANDS}
            or name.startswith(('conf/', 'legal/'))
            or (name.startswith('lib/') and name != 'lib/src.zip'
                and not name.startswith('lib/server/classes_')))


def headless_ghidra(cache, app, source_root):
    # Keep cross-target processor definitions, the native Linux decompiler
    # and move source bundles and the BSim server build kit to the source download.
    run('unzip', '-qq', cache / 'ghidra', '-x', '*/os/win_*', '*/os/mac_*',
        '*.bat', '*/docs/GhidraClass/*', '*/docs/ghidra_stubs/*', '*/pypkg/dist/*', '-d', app)
    (distribution,) = app.glob('ghidra_*')
    ghidra = distribution.rename(app / 'ghidra')
    for folder in ('docker', 'server', 'Ghidra/Features/GhidraServer', 'Extensions',
                   'support/gradle', 'support/eclipse', 'support/GhidraGo'):
        shutil.rmtree(ghidra / folder)
    for filename in ('ghidraRun', 'docs/GhidraAPI_javadoc.zip', 'support/buildExtension.gradle',
                     'support/ghidraDebug', 'support/jshellRun', 'support/pyghidraRun',
                     'support/updateServerAllowList'):
        (ghidra / filename).unlink()

    notices.ghidra_licenses(ghidra, app/'legal/notices/ghidra')
    # Keep Python modules under pypkg/src, which are used directly at runtime.
    for pattern in ('**/*-src.zip', 'Ghidra/Features/BSim/support', 'Ghidra/Features/*/src',
                    'GPL/*/src', '**/*.gradle'):
        for path in sorted(ghidra.glob(pattern)):
            dest = source_root/path.relative_to(app)
            dest.parent.mkdir(parents=True, exist_ok=True)
            path.rename(dest)


def assemble(cache, lock, app, work, source_root):
    sources = source_root/'sources'
    inventory = json.loads((ROOT / 'inventory.json').read_text())
    check_scope(lock, inventory)
    app.mkdir()
    for name in ('LICENSE', 'NOTICE'):
        copy(ROOT/name, app/'legal'/name)
    copy(ROOT / "packaging/AppRun", app / "AppRun", True)
    copy(ROOT / "packaging/rea.desktop", app / "rea.desktop")
    unpack(cache / "rea", app / "rea", select=lambda n: not n.startswith((
        'package/native/windows/', 'package/node_modules/playwright-core/bin/',
        'package/node_modules/@napi-rs/lzma/node_modules/@napi-rs/lzma-linux-x64-gnu/')))
    copy(app / 'rea/assets/rea-plugin.png', app / 'rea.png')
    (app / ".DirIcon").symlink_to("rea.png")
    patch_rea(app / 'rea')
    modules = app / 'rea/node_modules'
    for name in ['@napi-rs/lzma', '@lydell/node-pty']:
        for path in modules.glob(name + '-*'):
            if path.name != 'node-pty-linux-x64':
                shutil.rmtree(path)
    npm.install(cache, modules, lock, unpack)
    unpack(cache / 'lzma', modules / '@napi-rs/lzma-linux-x64-gnu')
    unpack(cache / 'node', app / 'node', select=lambda n: n.partition('/')[2] in ('bin/node', 'LICENSE'))
    unpack(cache / 'jdk', app / 'jdk', select=jdk_member)
    unpack(cache / 'kuna', app / 'kuna')
    wabt = {f'bin/{cmd}' for cmd in WABT_COMMANDS}
    unpack(cache / 'wabt', app / 'wabt', select=lambda n: n.partition('/')[2] in wabt)
    for name in ['apktool', 'jadx-mcp']:
        copy(cache / name, app / (name + '.jar'))
    headless_ghidra(cache, app, source_root)
    nativeaot(cache, app, work)
    unzip(cache / 'ilspycmd', work / 'ilspy')
    shutil.copytree(work / 'ilspy/tools/net10.0/any', app / 'ilspy')
    unpack(cache / 'dotnet', app / 'dotnet', strip=False)
    for name in ['wakaru', 'yr', 'mitmdump']:
        unpack(cache / name, app / 'bin', strip=False, select=lambda path: path == name)
    unpack(cache / 'rizin', app / 'rizin', strip=False,
           select=lambda n: n == 'bin/rizin' or n.startswith('share/rizin/'))
    evidence.check_signatures(app, cache, lock['rizin-sigdb-reference']['excluded'])
    native_files = native(cache, lock, app, work)
    extras(cache, app, source_root)
    for name, entry in lock.items():
        if 'wheel' in entry:
            unzip(cache / name, app / 'native/wheels')
        elif name.endswith(('-license', '-notice')):
            notices.install_text(cache/name, app/'legal/notices'/name, entry)
        elif name == 'yr-src':
            output = sources/name
            evidence.yr_sources(cache/name, output)
            if digest(output) != entry['payload_sha256']:
                raise ValueError('Review changed YARA-X source subset')
        elif 'sdist' in entry or name.endswith('-src') or ('source' in entry and 'package' not in entry):
            copy(cache / name, sources / name)

    android.install(app, lock, cache)
    frozen.install(app, lock, cache)
    notices.install_inputs(app, lock, cache)
    evidence.rust_notices(cache, lock, app)
    evidence.wheel_notices(app, lock, cache)
    managed.install_notices(app, lock, cache)
    notices.crate_licenses(sources, lock, app)

    for launcher in (app/'native/wheels/setuptools').glob('*.exe'):
        launcher.unlink()
    check_payload(app)
    package = json.loads((app/'rea/package.json').read_text())
    if any(inventory['tools']['rea'][k] != package[k] for k in ('version', 'license')):
        raise ValueError('REA manifest differs from inventory')
    npm.check_pins(lock, inventory['tools'])
    discovery = discover(cache / 'upstream')
    check_credits(inventory, discovery)
    if discovery != json.loads((ROOT / 'discovery.json').read_text()):
        raise ValueError('Review updated upstream dependencies and refresh discovery.json')
    reviewed = licensing(lock, app, sources, native_files)
    sbom = app/'legal/sbom.json'
    sbom.write_text(json.dumps(report(lock, inventory, app, reviewed), sort_keys=True, indent=2)+'\n')
    reviewed['sbom_sha256'] = digest(sbom)
    for path in release.project_files():
        copy(path, source_root/path.relative_to(ROOT), bool(path.stat().st_mode & 0o111))
    for f in app.rglob('*'):
        if not f.is_symlink():
            f.chmod(0o755 if f.is_dir() or f.stat().st_mode & 0o111 else 0o644)
    reviewed['payload_sha256'] = release.tree_digest(app)
    return reviewed


def image(app, runtime, path, mode):
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        payload = Path(folder) / 'image'
        # -mkfs-time and -all-time work across squashfs-tools 4.5 and later.
        env = os.environ.copy()
        env.pop("SOURCE_DATE_EPOCH", None)
        sp.run(['mksquashfs', app, payload, '-noappend', '-all-root', '-no-xattrs',
                '-offset', str(runtime.stat().st_size), '-no-progress', '-quiet', '-processors', '3', '-mem', '512M', '-b', '1M',
                '-mkfs-time', str(EPOCH), '-all-time', str(EPOCH), *COMPRESS[mode]],
               env=env, check=True)
        with payload.open('r+b') as out, runtime.open('rb') as src:
            shutil.copyfileobj(src, out)
        payload.chmod(0o755)
        payload.replace(path)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache', type=Path, default=ROOT / 'tmp/cache')
    p.add_argument('--work', type=Path, default=ROOT / 'tmp/build')
    p.add_argument('--out', type=Path, default=ROOT / 'dist')
    p.add_argument('--compression', choices=['zstd', 'fast', 'store'], default='zstd')
    opts = p.parse_args()
    lock = verify(opts.cache)
    check_sources(lock, opts.cache)
    opts.work.mkdir(parents=True, exist_ok=True)
    opts.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=opts.work) as folder:
        app = Path(folder).resolve() / 'AppDir'
        source_root = app.parent/'REA-sources'
        reviewed = assemble(opts.cache, lock, app, app.parent, source_root)
        archive = opts.out/release.SOURCES
        release.pack_sources(source_root, archive, EPOCH)
        release.check_archive(archive, lock)
        reviewed['sources_sha256'] = digest(archive)
        (opts.out/'licensing.json').write_text(json.dumps(reviewed, sort_keys=True, indent=2)+'\n')
        last = opts.work / 'AppDir'
        if last.is_dir():
            shutil.rmtree(last)
        app.rename(last)
    path = opts.out / IMAGE
    copy(last / 'legal/sbom.json', opts.out / 'sbom.json')
    image(last, opts.cache / 'runtime', path, opts.compression)
    (opts.out / 'SHA256SUMS').write_text(f'{digest(path)}  {IMAGE}\n')
    print(f'{path}: {path.stat().st_size:,} bytes')


if __name__ == '__main__':
    main()
