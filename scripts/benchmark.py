"""Measure transport compression with byte-for-byte verification."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from build import COMPRESS, IMAGE, image
from fetch import ROOT, digest


def measure(command, output=None, cwd=None):
    start = time.perf_counter()
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen(command, stdout=output or subprocess.DEVNULL, stderr=errors, cwd=cwd) as proc:
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
            if proc.returncode:
                errors.seek(0)
                raise RuntimeError(errors.read().decode(errors='replace'))
    return {'seconds': round(time.perf_counter()-start, 3), 'rss_kib': usage.ru_maxrss}


def benchmark(path, method, directory, fast=False):
    archive, recovered = directory/('bundle.'+method), directory/'recovered'
    if method == '7z':
        exe = shutil.which('7zz') or '7z'
        encode = [exe, 'a', '-mx=1' if fast else '-mx=7', '-mmt=2', archive, path]
        decode = [exe, 'x', '-so', archive]
        compression = measure(encode)
    else:
        exe, flags = {'xz': ('xz', ['-0' if fast else '-6','-T2']), 'zst': ('zstd', ['-9','-T2'])}[method]
        with archive.open('wb') as target:
            compression = measure([exe, *flags, '-c', path], target)
        decode = [exe, '-dc', archive]
    with recovered.open('wb') as out:
        extraction = measure(decode, out)
    if digest(recovered) != digest(path):
        raise ValueError('round trip mismatch')
    size = archive.stat().st_size
    recovered.unlink()
    archive.unlink()
    return dict(transport=method, preset='fast' if fast and method != 'zst' else 'standard', bytes=size, compression=compression, extraction=extraction)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, default=ROOT/'dist'/IMAGE)
    parser.add_argument('--fast', action='store_true', help='quick LZMA presets for low-memory runners')
    parser.add_argument('--matrix', action='store_true', help='also repack the payload with different SquashFS settings')
    parser.add_argument('--methods', choices=['xz', 'zst', '7z'], nargs='+', default=['zst','xz','7z'])
    args = parser.parse_args()
    original = args.image.resolve()
    output = original.parent / 'compression.json'
    rows = []
    with tempfile.TemporaryDirectory(dir=original.parent) as temp:
        work = Path(temp)
        if args.matrix:
            measure([original, '--appimage-extract'], cwd=work)
            offset = int(subprocess.check_output([original, '--appimage-offset']))
            with original.open('rb') as f:
                (work/'runtime').write_bytes(f.read(offset))
        for mode in COMPRESS if args.matrix else ['zstd']:
            path = original
            if mode != 'zstd':
                path = work / IMAGE
                image(work/'squashfs-root', work/'runtime', path, mode)
            try:
                startup = measure([path, '--version'])
            except RuntimeError as exc:
                if mode == 'zstd' or 'compression, this version supports only' not in str(exc):
                    raise
                rows.append(dict(squashfs=mode, transport='none', unsupported=str(exc).splitlines()[0]))
                print(rows[-1], flush=True)
                continue
            rows.append(dict(squashfs=mode, transport='none', bytes=path.stat().st_size, startup=startup))
            for method in args.methods:
                row = dict(squashfs=mode, **benchmark(path, method, work, args.fast))
                rows.append(row)
                output.write_text(json.dumps(rows, indent=2)+'\n')
                print(row, flush=True)


if __name__ == '__main__':
    main()
