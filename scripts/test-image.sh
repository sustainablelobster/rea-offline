#!/usr/bin/env bash
set -euo pipefail
input=${1:-dist/REA-x86_64.AppImage}
image=$(realpath "$input")
base=${2:-ubuntu:22.04}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Avoid FUSE and /dev/fuse privileges on hosted runners.
(cd "$work" && "$image" --appimage-extract >/dev/null)
if grep -F '/nix/store/' "$work/squashfs-root/AppRun"; then exit 1; fi
python3 scripts/verify-image.py "$work/squashfs-root" "$(dirname "$input")/sbom.json"
docker run --rm --network none --read-only --cap-drop ALL --user 1000:1000 \
    --security-opt=no-new-privileges --tmpfs /tmp:exec,size=1024m \
    -v "$work/squashfs-root:/opt/REA Offline:ro" \
    -v "$PWD/tests/offline.sh:/offline.sh:ro" "$base" sh /offline.sh
