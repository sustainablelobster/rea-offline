"""Prepare release assets from a verified AppImage, retaining the original."""
from pathlib import Path
import argparse
import shutil
import subprocess

from fetch import ROOT, digest

IMAGE = 'REA-x86_64.AppImage'
LIMIT = 2**31
PART = 1900 * 2**20


def prepare(directory, limit=LIMIT, part_size=PART):
    image = directory / IMAGE
    if (directory/'SHA256SUMS').read_text() != f'{digest(image)}  {IMAGE}\n':
        raise ValueError("Image does not match SHA256SUMS")
    if list(directory.glob(IMAGE + '.part*')) or any(
        (directory / f).exists() for f in ('restore.sh', 'PARTSUMS')
    ):
        raise ValueError("Transport files already exist")
    if image.stat().st_size < limit:
        return False
    if not 0 < part_size < limit:
        raise ValueError("Invalid part size")
    prefix = IMAGE + '.part'
    subprocess.run(['split', '-d', '-a', '4', '-b', str(part_size), IMAGE, prefix],
                   cwd=directory, check=True)
    with (directory/'PARTSUMS').open('x') as manifest:
        for part in sorted(directory.glob(prefix + '*')):
            manifest.write(f'{digest(part)}  {part.name}\n')
    shutil.copyfile(ROOT/'scripts/restore.sh', directory/'restore.sh')
    subprocess.run(['sh', 'restore.sh', '--verify-only'], cwd=directory, check=True)
    return True


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    opts = parser.parse_args()
    prepare(opts.directory)
