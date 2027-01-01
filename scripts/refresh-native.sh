#!/usr/bin/env bash
# Regenerate only the Debian package and matching source section of the lock.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
key=A2E402B85A4B70CD78D8A3D9D875551314ECA0F0
curl -fsSL --retry 3 "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$key" -o "$work/ws.asc"
# Do not allow an extra certificate in APT's trusted key file.
fingerprints=$(gpg --batch --with-colons --show-keys "$work/ws.asc" | awk -F: '$1=="pub"{pub=1} $1=="fpr" && pub {print $10; pub=0}')
[[ "$fingerprints" == "$key" ]]
chmod 644 "$work/ws.asc"
snapshot=$(date -u +%Y%m%dT000000Z)
docker run --rm -i -e "SNAPSHOT=$snapshot" \
    -v "$PWD/scripts/native.py:/resolver.py:ro" -v "$work/ws.asc:/ws.asc:ro" \
    -v /etc/ssl/certs/ca-certificates.crt:/mounted.crt:ro \
    ubuntu:22.04 bash -se >"$work/packages.json" <<'BUILDER'
export DEBIAN_FRONTEND=noninteractive
echo force-unsafe-io >/etc/dpkg/dpkg.cfg.d/fast-temporary-builder
mkdir -p /etc/ssl/certs
cp /mounted.crt /etc/ssl/certs/ca-certificates.crt
# Resolve against the same archive that will back up the normal mirror.
sed -Ei "s#https?://(archive|security)\.ubuntu\.com/ubuntu/? #https://snapshot.ubuntu.com/ubuntu/$SNAPSHOT/ #g" /etc/apt/sources.list
sed -n 's/^deb /deb-src /p' /etc/apt/sources.list >/etc/apt/sources.list.d/src.list
cat >/etc/apt/sources.list.d/ws.list <<'SOURCES'
deb [signed-by=/ws.asc] https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu jammy main
deb-src [signed-by=/ws.asc] https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu jammy main
SOURCES
apt-get -o Acquire::Retries=3 update --error-on=any >&2
apt-get -o Acquire::Retries=3 -y --no-install-recommends upgrade >&2
apt-get -o Acquire::Retries=3 -y --no-install-recommends install \
    procps util-linux binutils adb yara sigrok-cli python3.10 gdb tshark \
    libfontconfig1 libfreetype6 liblzo2-2 liblz4-1 libuuid1 libzstd1 libxxhash0 zlib1g libbz2-1.0 \
    p7zip-full e2fsprogs lz4 lziprecover lzop \
    android-sdk-libsparse-utils unar zstd partclone cabextract unzip bzip2 xz-utils >&2
python3.10 /resolver.py
BUILDER
python3 - "$work/packages.json" "$snapshot" <<'PY'
import json, sys
from pathlib import Path
lock = Path("sources.json")
current = json.loads(lock.read_text())
pinned = {key: entry for key, entry in current.items() if 'source' not in entry}
native = json.loads(Path(sys.argv[1]).read_text())
if native.keys() & pinned.keys() or not all(f'{k}.deb' in native for k in ['procps','adb','tshark','yara']):
    raise ValueError("Review the generated native package set")
if current != pinned | native:
    lock.write_text(json.dumps(pinned | native, indent=2, sort_keys=True)+'\n')
    Path('packaging/ubuntu-snapshot').write_text(sys.argv[2]+'\n')
PY
