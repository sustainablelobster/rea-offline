"""Fetch exactly the HTTPS resources named in the lock, or verify offline."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
UBUNTU = 'https://archive.ubuntu.com/ubuntu/'


def mirrors(url):
    yield url
    if url.startswith(UBUNTU):
        stamp = (ROOT/'packaging/ubuntu-snapshot').read_text().strip()
        yield f"https://snapshot.ubuntu.com/ubuntu/{stamp}/{url.removeprefix(UBUNTU)}"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check(name, entry, cache, offline):
    if Path(name).name != name or not entry['url'].startswith('https://'):
        raise ValueError(name)
    path = cache / name
    if path.is_file() and digest(path) == entry['sha256']:
        return
    if offline:
        raise ValueError(f"missing or corrupt input {name}")
    with tempfile.TemporaryDirectory(dir=cache) as folder:
        part = Path(folder) / name
        for url in mirrors(entry['url']):
            result = subprocess.run(['curl', '--proto', '=https', '-fsSL', '--retry', '3',
                                     '--max-time', '600', '-o', part, url])
            if result.returncode == 0:
                break
        else:
            result.check_returncode()
        if digest(part) != entry['sha256']:
            raise ValueError(f"wrong hash for {name}")
        os.replace(part, path)


def verify(cache, offline=True, only=None):
    lock = json.loads((ROOT / 'sources.json').read_text())
    if only is not None:
        lock = {k: v for k, v in lock.items() if fnmatchcase(k, only)}
        if not lock:
            raise ValueError(f'No locked inputs match {only!r}')
    if not offline:
        cache.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=4 if offline else 8) as pool:
        jobs = [pool.submit(check, name, entry, cache, offline) for name, entry in lock.items()]
        for job in jobs:
            job.result()
    return lock


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=ROOT / 'tmp/cache')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--only', help='Fetch only input names matching this glob')
    opts = parser.parse_args()
    print(f"Verified {len(verify(opts.cache, opts.offline, opts.only))} pinned inputs")
