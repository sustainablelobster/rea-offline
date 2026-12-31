#!/usr/bin/env bash
# Optional clean Linux builder for hosts with Docker but no local Nix installation.
set -euo pipefail
work=$(mktemp -d)
container=
cleanup() {
    if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null; fi
    rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work/src" dist
cp -r LICENSE NOTICE scripts packaging tests flake.nix flake.lock inventory.json discovery.json sources.json "$work/src"
find "$work/src" -name __pycache__ -type d -prune -exec rm -rf {} +
curl -fsSL --retry 3 -o "$work/installer" \
    https://install.determinate.systems/nix/tag/v3.26.0/nix-installer-x86_64-linux
echo "de33a74ee98f13806e0367dc782860728193028960796167eb546ccc2eceaf9c  $work/installer" | sha256sum -c -
chmod 755 "$work/installer"
container=$(docker run -d \
    -v "$work/installer:/installer:ro" -v "$work/src:/project:ro" \
    -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
    -w /project ubuntu@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f sleep infinity)
docker exec "$container" /installer install linux --determinate --no-confirm --init none --diagnostic-endpoint ''
run_project_nix() {
    # The enclosing disposable container provides isolation. No privileged Docker, daemon or host store.
    docker exec "$container" bash -ec '
        source /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh
        export NIX_CONFIG="sandbox = false"
        nix "$@"
    ' _ "$@"
}
run_project_nix build --no-link --max-jobs 4 path:/project#fetch path:/project#builder
docker network disconnect bridge "$container"
run_project_nix flake check --offline path:/project
run_project_nix build --offline --out-link /result path:/project#appimage
docker cp -L "$container:/result/." dist/
chmod +x dist/REA-x86_64.AppImage
python3 scripts/release.py dist
