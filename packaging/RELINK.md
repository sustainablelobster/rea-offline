# Rebuilding the shipped runtime and libraries

Download `REA-sources.tar` from the same release as the AppImage. In an
empty directory run `tar xf REA-sources.tar` and `cd REA-sources`.
Paths below refer to this directory unless they identify installed files.
The `sources` directory holds upstream archives and distribution patches.
Firmware sources and Nix recipes are under `firmware/sources`. The
`ghidra` directory holds the source ZIPs and BSim PostgreSQL build kit.

The runtime links libfuse 3.15.0 statically. Its license and the LGPL 2.1
text are in the AppImage under `legal/notices/runtime-libfuse-src`. Recipients may modify the
library, relink it, and reverse engineer the combined work to debug those
modifications. No signing key or publisher service is needed.

## AppImage runtime

On x86-64 Alpine 3.21 prepare the toolchain listed in
`runtime-src/scripts/docker/Dockerfile` inside the source archive.
Use bash, alpine-sdk, util-linux, file, autoconf, automake, libtool, xz,
eudev-dev, gettext-dev, linux-headers, meson, clang, musl-dev and
mimalloc-dev. The tested environment used musl 1.2.5 and mimalloc 2.1.7.
Use a clean directory with no conflicting /usr/local libraries. After
installing the tools the following steps work offline.

Set `image` to the absolute path of the original AppImage.
From the writable `REA-sources` directory, run

```sh
bash packaging/relink-runtime.sh
offset=$("$image" --appimage-offset)
cp runtime-x86_64 rebuilt.AppImage
tail -c "+$((offset + 1))" "$image" >> rebuilt.AppImage
chmod +x rebuilt.AppImage
./rebuilt.AppImage --version
```

The script extracts source archives from `sources` and applies
the runtime project's mount patch. To substitute a modified libfuse
tree, pack the directory with a single top-level folder, set FUSE_SOURCE
to the absolute archive path and run the script again. The mount patch
expects the original mount.c context. Adjust that patch if necessary.
The script uses the installed Alpine compiler, libc and allocator. The
supplied APKBUILD files and sources document their build inputs. A
replacement runtime can differ in length and digest from the signed
upstream release. The original filesystem starts at the original offset.

## Rizin and signatures

Extract `sources/rizin-src` as tar.xz. The release archive includes
the Meson subprojects, GPL and LGPL texts and subproject sources. The
static build uses the release configuration in `.github/workflows/ci.yml`.
For a private installation use Meson, Ninja, a C/C++ toolchain, Python
and PyYAML. Edit the unpacked sources before configuring.

```sh
meson setup build --prefix="$PWD/installed" --buildtype release \
  --wrap-mode=nodownload --default-library static -Dstatic_runtime=true \
  -Dportable=true -Dinstall_sigdb=false
ninja -C build install
```

Extract the AppImage with `--appimage-extract` and replace `rizin/bin/rizin`
in a writable copy of the extracted tree.
Keep the existing signature data or regenerate it separately with
`.scripts/generate-sig.py` from `rizin-sigdb-src`, using the rebuilt
rz-sign tool. The ARM 32-bit Visual Studio 2010 signature has no
corresponding consolidated pattern in the pinned archive and is omitted.

## YARA-X and glibc

The Linux yr build statically links Ubuntu glibc 2.43-2ubuntu2.7. The
distribution source descriptor, tarballs and signature are in
`sources/yr-glibc_*-src`. Remove the outer `yr-` and `-src`
from those filenames in a temporary directory and extract the .dsc
with dpkg-source. The Debian rules and patches are part of the source.
Use an isolated Ubuntu 26.04 build environment to build and install the
modified libc development libraries. Do not replace the host libc.

Extract `sources/yr-src` as tar. It contains the release Cargo
workspace, Cargo.lock and the release workflow. Only test fixtures,
editor files, the playground and website are excluded. With the Rust
toolchain and the Cargo.lock dependencies provisioned, use the upstream
release settings in the workspace.

```sh
RUSTFLAGS="-C target-feature=+crt-static" cargo build --locked \
  --bin yr --profile release-lto --target x86_64-unknown-linux-gnu
```

Copy the resulting yr to `bin/yr` in the writable extracted tree. The
source download includes the files listed above. Rebuilding the development
toolchains and populating a Cargo cache can require separate downloads.
