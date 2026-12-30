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
docker run --rm -i \
    -v "$PWD/scripts/native.py:/resolver.py:ro" -v "$work/ws.asc:/ws.asc:ro" \
    -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
    ubuntu:22.04 bash -se >"$work/packages.json" <<'BUILDER'
export DEBIAN_FRONTEND=noninteractive
sed -i 's|http://|https://|g' /etc/apt/sources.list
sed -n 's/^deb /deb-src /p' /etc/apt/sources.list >/etc/apt/sources.list.d/src.list
cat >/etc/apt/sources.list.d/ws.list <<'SOURCES'
deb [signed-by=/ws.asc] https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu jammy main
deb-src [signed-by=/ws.asc] https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu jammy main
SOURCES
apt-get -o Acquire::Retries=3 update --error-on=any >&2
apt-get -o Acquire::Retries=3 -y --no-install-recommends upgrade >&2
apt-get -o Acquire::Retries=3 -y --no-install-recommends install \
    procps util-linux binutils adb yara sigrok-cli dconf-cli x11-utils python3.10 gdb tshark >&2
python3.10 /resolver.py
BUILDER
python3 - "$work/packages.json" <<'PY'
import json, sys
from pathlib import Path
lock = Path("sources.json")
pinned = {key: entry for key, entry in json.loads(lock.read_text()).items() if 'source' not in entry}
native = json.loads(Path(sys.argv[1]).read_text())
if native.keys() & pinned.keys() or not all(f'{k}.deb' in native for k in ['procps','adb','tshark','yara']):
    raise ValueError("Review the generated native package set")
lock.write_text(json.dumps(pinned | native, indent=2, sort_keys=True)+'\n')
PY
