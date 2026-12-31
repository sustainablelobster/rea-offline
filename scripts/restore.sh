#!/bin/sh
# Run from the release download directory. Never replace an existing image.
set -eu
export LC_ALL=C
image=REA-x86_64.AppImage
mode=${1:-restore}
case "$mode" in restore|--verify-only) ;; *) exit 2 ;; esac
set -- "$image".part*
# Check names against a canonical consecutive list before passing them to cat.
i=0
for part do
    test "$part" = "$(printf '%s.part%04d' "$image" "$i")"
    test -s "$part" && test -f "$part" || exit 1
    i=$((i+1))
done
test "$(wc -l < PARTSUMS)" -eq "$i"
awk 'length($1)!=64 || $1 !~ /^[0-9a-f]+$/ ||
    $0 != sprintf("%s  REA-x86_64.AppImage.part%04d", $1, NR-1) {exit 1}' PARTSUMS
sha256sum --strict -c PARTSUMS
expected=$(cut -c 1-64 SHA256SUMS)
test "$(cat SHA256SUMS)" = "$expected  $image"
if [ "$mode" = --verify-only ]; then
    test "$(cat "$@" | sha256sum)" = "$expected  -"
    exit 0
fi
tmp=$(mktemp "./.$image.XXXXXX")
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' INT HUP TERM
cat "$@" > "$tmp"
test "$(sha256sum < "$tmp")" = "$expected  -"
chmod 755 "$tmp"
ln -T "$tmp" "$image"
echo "Restored and verified $image"
