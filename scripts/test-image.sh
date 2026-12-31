#!/usr/bin/env bash
set -euo pipefail
input=${1:-dist/REA-x86_64.AppImage}
if (( $# )); then shift; fi
if (( ! $# )); then
    set -- ubuntu:22.04 debian:12-slim ubuntu:24.04 ubuntu:26.04 debian:13-slim \
        fedora:latest archlinux:base opensuse/tumbleweed:latest
fi
image=$(realpath "$input")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Use the AppImage runtime to extract once. No FUSE privileges on CI.
(cd "$work" && "$image" --appimage-extract >/dev/null)
if grep -F '/nix/store/' "$work/squashfs-root/AppRun"; then exit 1; fi
python3 scripts/verify-image.py "$work/squashfs-root" "$(dirname "$input")/sbom.json"
for base do
    echo "Testing $base"
    docker run --rm --network none --read-only --cap-drop ALL --user 1000:1000 \
        --security-opt=no-new-privileges --tmpfs /tmp:exec,size=1024m \
        -v "$work/squashfs-root:/opt/REA Offline:ro" \
        -v "$PWD/tests/offline.sh:/offline.sh:ro" "$base" sh /offline.sh
    echo "Passed $base"
done
