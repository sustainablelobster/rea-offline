#!/usr/bin/env bash
# Run in a writable directory with the Alpine dependencies listed in
# scripts/docker/Dockerfile in the runtime source archive. No install or network.
set -euo pipefail
sources=$(realpath "${1:-$(dirname "$0")/../sources}")
output=$PWD/runtime-x86_64
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
for package in libfuse squashfuse zlib zstd; do
    mkdir "$package"
    archive="$sources/runtime-$package-src"
    if [[ $package == libfuse ]]; then archive="${FUSE_SOURCE:-$archive}"; fi
    tar xf "$archive" -C "$package" --strip-components=1
done
tar xf "$sources/runtime-src" --strip-components=1
patch -d libfuse -p1 < patches/libfuse/mount.c.diff
prefix=$work/local
meson setup fuse-build libfuse --prefix="$prefix" --libdir=lib --default-library static \
    -Dutils=false -Dexamples=false -Dtests=false -Duseroot=false -Dinitscriptdir=
ninja -j3 -C fuse-build install
export CFLAGS="-ffunction-sections -fdata-sections -Os"
(cd zlib && ./configure --static --prefix="$prefix" && make -j3 && make install)
make -C zstd/lib -j3 libzstd.a
cp zstd/lib/libzstd.a "$prefix/lib/"
cp zstd/lib/*.h "$prefix/include/"
export PKG_CONFIG_PATH=$prefix/lib/pkgconfig
export CPPFLAGS="-I$prefix/include"
export LDFLAGS="-L$prefix/lib -static"
(cd squashfuse && ./autogen.sh && ./configure --prefix="$prefix" && make -j3 && make install)
mkdir -p "$prefix/include/squashfuse"
cp squashfuse/*.h "$prefix/include/squashfuse/"
export C_INCLUDE_PATH=$prefix/include/squashfuse:$prefix/include/fuse3:$prefix/include
export LIBRARY_PATH=$prefix/lib
printf '%s\n' 'https://github.com/AppImage/type2-runtime/commit/dd6cebe' >src/runtime/version
TMPDIR="$work" bash scripts/build-runtime.sh
cp out/runtime-x86_64 "$output"
