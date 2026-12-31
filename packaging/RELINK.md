# Component sources and relinking

Use the repository tag matching your AppImage. The release asset
`REA-GPLv2-only-sources.tar.xz` contains OpenJDK, JavaHelp and the
distribution source package for e2fsprogs (debugfs).

For other components, [sources.json](../sources.json) lists download URLs
and SHA-256 hashes. Match native packages to the files with the same
`source` field. For Python wheels, match `wheel` to `sdist` and check
the version. For firmware, see
[the Nix recipes](firmware.nix) and the nixpkgs revision in [flake.lock](../flake.lock).

From the checkout, download just the inputs you need. For example, to
relink the AppImage runtime, run the following with Python 3.11+ and curl.
Use `rizin` or `yr` in place of `runtime` for the other sections.

```sh
python3 scripts/fetch.py --cache sources --only 'runtime*-src'
```

The runtime links libfuse statically. Its license and the LGPL 2.1
text are in the AppImage under `legal/notices/runtime-libfuse-src`. Recipients may modify the
library, relink it, and reverse engineer the combined work to debug those
modifications. No signing key or publisher service is needed.

## AppImage runtime

Use the x86-64 Alpine release and build dependencies listed in
`scripts/docker/Dockerfile` inside `sources/runtime-src`. Start with a clean
build environment. After installing the tools the following steps work offline.

Set `image` to the absolute path of the original AppImage.
From the checkout, run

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
pinned APKBUILD files and sources document their build inputs. A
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

The Linux yr build statically links Ubuntu glibc. The
distribution source descriptor, tarballs and signature are in
`sources/yr-glibc_*-src`. Remove the outer `yr-` and `-src`
from those filenames in a temporary directory and extract the .dsc
with dpkg-source. The Debian rules and patches are part of the source.
Use an isolated Ubuntu build environment matching the release named in
`debian/changelog` to build and install the modified libc development
libraries. Do not replace the host libc.

Extract `sources/yr-src` as tar.gz. It contains the release Cargo
workspace, Cargo.lock and the release workflow. With the Rust
toolchain and the Cargo.lock dependencies provisioned, use the upstream
release settings in the workspace.

```sh
RUSTFLAGS="-C target-feature=+crt-static" cargo build --locked \
  --bin yr --profile release-lto --target x86_64-unknown-linux-gnu
```

Copy the resulting yr to `bin/yr` in the writable extracted tree.

## Ghidra libraries

Use `jgrapht-src` for JGraphT. Ghidra's HFSExplorer source ZIP ships
`csframework.jar` as a binary. To build the matching library, fetch
`csframework*-src` as above. The JAR falls between two upstream revisions.
Use the earlier stream classes with the file position checks in
[csframework.patch](csframework.patch).

```sh
mkdir -p csframework base
tar xf sources/csframework-src -C csframework --strip-components=1
tar xf sources/csframework-base-src -C base --strip-components=1
pkg=src/base/java/org/catacombae
cp base/$pkg/io/ConcatenatedStream.java base/$pkg/io/ReadableConcatenatedStream.java csframework/$pkg/io/
cp base/$pkg/util/Util.java csframework/$pkg/util/
rm csframework/$pkg/io/BasicConcatenatedStream.java
patch -d csframework -p1 < packaging/csframework.patch
javac --release 8 -d classes $(find csframework/src/base/java -name '*.java')
jar cf csframework.jar -C classes .
```
