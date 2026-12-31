# Release review

This repository separates a successful local build from approval to share the
result. Check each proposed release against its exact input hashes. The
package-level license labels in the inventory are a starting point. They do
not establish the terms for every file in a distribution.

## Evidence to inspect

| Component | Evidence | Review needed |
|---|---|---|
| REA | [Upstream notices](https://github.com/morluto/rea/blob/rea-agents-7.2.0/THIRD_PARTY_NOTICES.md), `rea/licenses/` | Upstream reports missing original notices for clean-git-ref, minimisted and the LZMA packages. Check the supplements and review local modifications to setup, registration and skill instructions. |
| Native packages | `sources.json`, `legal/notices/`, `native/share/common-licenses/`, `legal/sources/` | Match each binary to its exact source package, including distribution patches, build instructions and third-party files. |
| Ghidra and JDK | [Ghidra component notice](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/NOTICE), `ghidra/bom.json`, `jdk/legal/` | Inspect the 209 entries in Ghidra's own 12.2 SBOM. Check the embedded source archives, native decompilers and third-party JARs. |
| ILSpy and .NET | `ilspy/ilspycmd.deps.json`, `legal/notices/nuget/`, `dotnet/ThirdPartyNotices.txt` | Review transitive notices, embedded dependencies, source requirements and the runtime distribution. |
| AppImage, Rizin and standalone providers | Runtime and Rizin source archives, vendor release metadata | Confirm all linked components, bundled runtimes, notices and any required source or relinking materials. |
| Wheels | `native/wheels/*.dist-info/` | Inspect licenses and vendored native libraries. Some package metadata has no license expression. |
| External integrations | [Supported targets](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/reference/supported-targets.md) and [desktop prerequisites](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/desktop-build-computer.md) | Compare the current source and documentation, including recommendations that have no environment variable or dedicated provider. |

## Optional integration review for REA 7.2.0

### Decisions for this candidate

Each record in `inventory.json` names the version, decision, terms, reason
and evidence. The release gate rejects missing or contradictory decisions.
The host integration tests check configuration preservation only.

**Frida 17.31.1 is excluded from this candidate.** Clause 2 of the
[wxWindows exception](https://github.com/frida/frida/blob/17.31.1/COPYING#L24-L44)
allows distribution of covered binaries under the distributor's terms.
The [Node binding](https://github.com/frida/frida-node/blob/17.31.1/package.json)
declares this exception. Clause 3 limits its reach for added GPL or LGPL
code. The image preserves the original REA references and additionally
includes [Core](https://github.com/frida/frida-core/blob/17.31.1/COPYING)
and [Gum](https://github.com/frida/frida-gum/blob/17.31.1/COPYING) notices.
The [release](https://github.com/frida/frida/releases/tag/17.31.1) identifies
a separate Linux Node prebuild. Its name and digest are in the decision.
The release metadata does not map all linked code to the notices that
apply to that archive. The pinned
[Frida dependency list](https://github.com/frida/releng/blob/c710aeeba3a6d4e00864acb354760f9ea2f7d991/deps.toml)
names 35 SDK projects and three toolchain projects. The builder checks
each reference against the exact fork and commit. The reference set in
`legal/notices/frida-*` includes the SQLite public domain dedication,
GLib terms, Capstone notices, V8 third-party notices, the Node manifest
and the Frida license. The SDK list spans several platforms. Its entries
are excluded from the installed software inventory.

**pwntools stays in the caller's environment.** The
[project license](https://github.com/Gallopsled/pwntools/blob/4.15.0/LICENSE-pwntools.txt)
is primarily MIT, with [GPL and BSD exceptions](https://github.com/Gallopsled/pwntools/blob/4.15.0/pwnlib/data/includes/LICENSE.txt).
The user-agent data records unspecified reuse terms for one source in
[both 4.15.0](https://github.com/Gallopsled/pwntools/blob/4.15.0/pwnlib/data/useragents/LICENSE.txt)
[and 4.14.1](https://github.com/Gallopsled/pwntools/blob/4.14.1/pwnlib/data/useragents/LICENSE.txt).
[REA's ELF adapter](https://github.com/morluto/rea/blob/rea-agents-7.2.0/third_party/pwntools/README.md)
expects unchanged packages.

**Unicorn stays with each caller profile.** Apply GPLv2 to the engine and
binding in accordance with the Python READMEs for
[2.1.2](https://github.com/unicorn-engine/unicorn/blob/2.1.2/bindings/python/README.md)
and [2.1.4](https://github.com/unicorn-engine/unicorn/blob/2.1.4/bindings/python/README.md).
The [BSD metadata](https://github.com/unicorn-engine/unicorn/blob/2.1.2/bindings/python/pyproject.toml)
does not clear the native engine. Any future binary needs the corresponding
source and build scripts under [GPLv2 section 3](https://github.com/unicorn-engine/unicorn/blob/2.1.2/COPYING#L119-L162).

**pwndbg 2026.09.15 stays with the host debugger.** Its
[MIT grant](https://github.com/pwndbg/pwndbg/blob/55596aa676a2756efb8d67034f31675170eabe48/LICENSE.md)
permits redistribution. [REA's adapter](https://github.com/morluto/rea/blob/rea-agents-7.2.0/third_party/pwndbg/README.md)
expects a separate checkout and virtual environment. Its
[lock](https://github.com/pwndbg/pwndbg/blob/55596aa676a2756efb8d67034f31675170eabe48/uv.lock)
selects pwntools 4.14.1 and Unicorn 2.1.4.
[pwntools 4.15.0](https://github.com/Gallopsled/pwntools/blob/4.15.0/pyproject.toml)
rejects Unicorn 2.1.4, while
[pwndbg](https://github.com/pwndbg/pwndbg/blob/55596aa676a2756efb8d67034f31675170eabe48/pyproject.toml)
requires at least 2.1.4. This incompatibility concerns the two selected
profiles, independently of the terms.

### Host integrations and upstream checks

[REA's IDA guide](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/providers/ida-provider.md)
explicitly drops the legacy 1.4 proxy. It supports the
[ida-pro-mcp 2.x database supervisor](https://github.com/mrexodia/ida-pro-mcp/blob/c133c3853faa111a9b00ee615c013b720d0c4acd/LICENSE),
[Hex-Rays IDA MCP](https://github.com/HexRaysSA/ida-mcp/blob/v20261008.0.1/LICENSE)
and the [native ida-free-mcp plugin](https://github.com/0xshlomil/ida-free-mcp/blob/c9d15d98e8a143fc74f6e14037c48f63889b6d6c/LICENSE).
The three bridge projects use MIT terms. Their use depends on a separately
licensed IDA host, so the image leaves them with that installation. No IDA
installation was tested.

The standard terms for [IDA](https://hex-rays.com/eula),
[Hopper](https://www.hopperapp.com/license_agreement.html),
[JEB](https://www.pnfsoftware.com/jeb/LICENSE.TXT) and
[Binary Ninja](https://docs.binary.ninja/about/license/commercial.html)
restrict sharing their applications. The image excludes these products.
The other host choices reflect the headless Linux scope and existing user
environments.

Upstream uses `REA_DTC_PATH` for [device-tree verification](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/devicetree.md)
and `REA_FIRMWARE_MKE2FS_COMMAND` for [fixture generation](https://github.com/morluto/rea/blob/rea-agents-7.2.0/scripts/fixtures/firmware/generate.mjs).
Discovery reports both under `verification_settings`. Neither utility is an
offline runtime prerequisite.

## Before approving a candidate

1. Inspect the upstream and source-lock diff. Review changed download hosts,
   licensing, advisories, build inputs, registration behavior and compatibility.
2. Reconcile every item under `pending` in the inventory, including any newly
   discovered tools. Retain a reason and evidence for exclusions. Verify the
   full set of corresponding sources and build materials for the intended
   public noncommercial distribution.
3. Record the approved `review_digest` from `make inventory` only after that
   review. It covers the source and flake locks, inventory excluding the
   approval itself, discovery evidence, packaging, scripts and tests.
   Rebuild the reviewed candidate and run `make audit` against its
   `dist/licensing.json` and `dist/sbom.json`. A new lock requires a new review.
4. Inspect the main Candidate run's offline tests and build resource usage.
   Check the exact download size against the [GitHub release asset limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
   Check that the candidate contains one runnable image, checksum, provenance,
   inventory, source lock and SBOM.
5. Verify the digest independently on the candidate and enter it with the run
   ID in the publication workflow. Stop if the commit or bytes changed.
   For large images check the numbered release assets and run `sh restore.sh`
   in a fresh directory. Compare the result to the approved image digest.

## Evidence from the headless development image

- The CycloneDX 1.5 SBOM lists 681 components. Each has a license label.
  The report preserves mixed terms as names, including package-specific
  shorthand. It makes no assertion that every listed term applies to every
  file. The dependency edges describe ILSpy only. The wider component list
  still needs review for code embedded in archives and executables.
- The source check validates the SHA-256 and size of every member named in
  each locked Debian source descriptor. The lock covers 141 native
  binary packages from 98 source packages. Their notices can include
  several licenses per package. The image retains the e2fsprogs source
  and notice because Unblob still uses debugfs. For 90 packages, the report
  records the distinct short labels in [Debian copyright fields](https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/).
  For the other 51 packages, [37 notice summaries](packaging/native-licenses.json)
  are tied to the package names and document SHA-256. The original notices
  and their file-level conditions remain authoritative.
- The Nix firmware bundle records its six package versions and declared
  licenses under `firmware/manifest.json`. Its separate loader keeps the
  new libc ABI local to the four firmware commands. Binwalk 3.1.0 counts
  outstanding scan results using the patch in `legal/packaging/binwalk-workers.patch`.
  The build compares the executable’s Cargo dependency graph with
  `legal/sources/binwalk-src` and the locked SHA-256 of every crate. Of 102
  dependencies, 87 are runtime entries in the SBOM and 15 are build inputs.
  All 102 source archives are present. The report records license declarations,
  archive notices and source headers for crates missing a notice file.
- Binwalk embeds paths to vendored Rust sources. The compiler maps its
  temporary build root to `/usr/src/rea-binwalk` and the build rejects
  leftover temporary paths. Two local compilations under different build
  roots produced identical outputs. All 203 paths have the same relative
  names as before. Nix also reproduced the firmware bundle, AppImage and
  reports byte for byte on the same local builder. The
  [GitHub candidate for `8a89a9f`](https://github.com/sustainablelobster/rea-offline/actions/runs/52864466304)
  and the local build of `e8765b1` used the same Nix derivation and produced
  the same AppImage SHA-256,
  `a4c9c0d71d8d2e780dc7f7d28ed085d84090bc055acabc08337f51068c1b1408`.
  Only the candidate workflow changed between those commits. Both builders
  passed all five offline tests. Verify each new artifact by its own digest.
- Of 102 crate archives, 99 have a matching notice filename. The
  [pathfinder_simd 0.5.4 revision](https://github.com/servo/pathfinder/tree/6ef6ccb519d7771dbea02e7ef50cc0ee34b3020b)
  supplies separate MIT and Apache texts. The remaining two crates have
  generated supplements under `legal/notices/binwalk-src/`. The build
  preserves the original declarations and records the paths to the evidence
  in `legal/licensing.json`. The verifier regenerates the supplements from
  the shipped source archives and compares their bytes.
- For `pathfinder_geometry` 0.5.1, the commit recorded in the crate
  (`a5e98fac00f433fe2ff4b2135383d82491b8bfc5`) was unavailable. The
  [matching upstream tree](https://github.com/servo/pathfinder/tree/1cd5966d3d7c3d395b6886d1ed63eb7b306f9be3/geometry)
  contains byte-identical copies of all nine Rust files and the original
  Cargo manifest. Its two root licenses also match the texts retained for
  pathfinder_simd. This comparison runs against the pinned build-only
  archive. The supplement preserves each source file’s own copyright and
  license header, including both 2019 and 2020 attributions.
- For `crc32c` 0.6.8, the [release README](https://github.com/zowens/crc32c/blob/254a861f7cc71bfe455e86f0e1d86e3c83c33390/README.md#license)
  offers an Apache 2.0 option. The supplement links to the existing
  `rea/licenses/Apache-2.0.txt`, checked against the SHA-256 of the
  [Apache text](https://www.apache.org/licenses/LICENSE-2.0.txt). The
  [translated code’s header](https://github.com/zowens/crc32c/blob/254a861f7cc71bfe455e86f0e1d86e3c83c33390/src/combine.rs)
  matches the notice in [zlib 1.2.11](https://github.com/madler/zlib/tree/cacf7f1d4e3d44d871b605da3b647f07d718623f)
  after removing comment markers. The supplement includes the translation
  statement, the original attribution and the referenced `zlib.h` notice.
  This match establishes the notice text only. The exact zlib revision used
  by the translator is unknown.
- The [runtime dependency script](https://github.com/AppImage/type2-runtime/blob/dd6cebedcbddde9c82f89b011e8e1d40b6e43868/scripts/common/install-dependencies.sh)
  pins libfuse 3.15.0 and Squashfuse 0.5.2. The
  [20251108 release](https://github.com/AppImage/type2-runtime/releases/tag/20251108)
  runtime and its separately pinned debug symbols share GNU build ID
  `a87aaf5da1bf2ef30becedd1aa58e217818fb503`. Build paths and version
  functions identify musl 1.2.5, zlib 1.3.1, Zstandard 1.5.6 and mimalloc
  2.1.7. The matching Alpine recipes, archives, patches and auxiliary files
  are pinned in `sources.json`. Each recipe member is checked against its
  SHA-512. Debug symbols are used only during the build. The [offline relink procedure](packaging/RELINK.md) builds the
  patched libfuse, Squashfuse, zlib and Zstandard from supplied source
  under Alpine 3.21. A replacement runtime launched the original filesystem.
  That establishes relinkability under [LGPL 2.1 section 6(a)](https://github.com/libfuse/libfuse/blob/fuse-3.15.0/LGPL2.txt).
  It does not prove identical historical Alpine package revisions.
- All 31 upstream credit labels are classified once in `inventory.json`.
  The build checks 19 referenced REA notice hashes and matches 135 installed
  npm package manifests to runtime notice entries. Of these, 134 declare
  a license in their manifests. For commander 2.0.0, the verifier checks
  the original README license in that version's notice section. REA’s
  [attribution notes](https://github.com/morluto/rea/blob/rea-agents-7.2.0/licenses/README.md)
  identify missing originals for clean-git-ref, minimisted and the LZMA
  family. The included snapshots and templates preserve the available
  evidence. The search for original notices covered the tagged sources
  and reachable repository histories. The [clean-git-ref source](https://github.com/TheSavior/clean-git-ref/tree/bf3c8afc8032bcdc6a53634c18b601dc6df478fb)
  declares Apache-2.0. The distributed JavaScript is transpiled.
  [minimisted](https://github.com/kt3k/minimisted/tree/95fdfb8d6efb9546c1117854fe3a58105f6332ce)
  and [LZMA](https://github.com/Brooooooklyn/lzma/tree/d0a45a40f08dec10ac75d84c364d9cfcfa887d06)
  declare MIT. The installed minimisted entry point and ten LZMA JavaScript
  files match the tagged sources byte for byte. LZMA's Cargo manifest
  gives version ranges. The tag lacks a Cargo lock to identify the exact
  crates in the Linux native addon. No original attribution was recovered.
- Ghidra's upstream BOM lists 209 locations. The merged SBOM hashes the 164
  shipped files. The excluded Ghidra server and Gradle wrapper account for
  44 entries. Upstream lists DMG.jar twice, and only the copy at
  `GPL/DMG/data/lib/DMG.jar` exists. The retained modules include embedded
  third-party source packages alongside the full Ghidra source archive.
- All 168 shipped JARs are indexed. The 139 without an internal notice
  filename have parent evidence. The verifier matches Ghidra file identifiers
  against the upstream BOM and records SHA-256 hashes of shipped files,
  module manifests and parent license texts. Of the 164 Ghidra records,
  69 use module manifest entries, five use the DMG file listing and 90
  identify the Apache-2.0 parent distribution. The verifier also checks
  that the JDK's 69 modules have matching legal directories and indexes 254
  legal files. The Android index covers the additional Maven
  identities inside Apktool and the JADX 1.5.6 server.
- ILSpy's runtime manifest accounts for 52 DLLs. It names 42 NuGet packages
  and four ILSpy projects, including the existing ilspycmd entry. The SBOM
  uses the release and assembly versions for the projects and retains the
  manifest identities in dependency references. The build checks NuGet
  archive SHA-256 pins, compares recorded content hashes with the manifest,
  checks package IDs and versions, and matches the shipped package DLLs byte
  for byte. During this review, NuGet.Packaging 7.9.0's
  `PackageArchiveReader.GetContentHash` independently reproduced all 42
  manifest hashes. This separate check is needed when refreshing the pins.
- The extracted [NuGet manifests](https://learn.microsoft.com/en-us/nuget/reference/nuspec#license)
  accompany all 31 third-party notice files and two in-package license files.
  Supplemental texts come from the matching
  [.NET](https://github.com/dotnet/dotnet/blob/95017c711e6afc1085133d440e42b4bd78155701/LICENSE.TXT),
  [McMaster](https://github.com/natemcmaster/CommandLineUtils/blob/00c331e7359cf5e6e5ace82ede6984cb14d760bd/LICENSE.txt)
  and [NuGet](https://github.com/NuGet/NuGet.Client/blob/977537e19c6be57fead1411e6cf05f936bf1baf4/LICENSE.txt)
  revisions and the [Mono.Cecil](https://github.com/jbevain/cecil/blob/5de7d8cbc91f6fd98dcc24b26b8c398db497809c/LICENSE.txt)
  and [K4os](https://github.com/MiloszKrajewski/K4os.Compression.LZ4/blob/f5a25b7d72e2e41550fe20662597169ff11c3b60/LICENSE)
  release tags. K4os 1.3.8 references a license URL. Its MIT label comes
  from that release's license. The separate .NET 10.0.16 runtime manifest
  covers 172 managed and 14 native assets. The report also hashes the
  dotnet launcher, host resolver, license and third-party notices.
- Each of the 42 wheels has a matching Python source distribution and
  notice evidence. The LIEF 1.0.0 PyPI source archive contains packaging
  metadata. The lock now includes a [full source snapshot and Apache license](https://github.com/lief-project/LIEF/tree/d05b3499b6934137e917c009a4df0a9dc8cb11c5).
  The build compares the license text byte for byte with the snapshot.
  The report maps 14 shared objects to their wheel RECORD files and lists
  dynamic dependencies from ELF headers. The labels for lz4 (BSD-3-Clause),
  markdown-it-py and mdurl (MIT) come from the packaged LICENSE files.
- The cryptography, lzallright, pydantic-core, pyperscan, unblob and
  zstandard source distributions contain Cargo locks with 497 package
  entries in total. The separate LIEF source tree contains another four
  locks. The `wheel_sources` section records possible build inputs,
  including platform-specific dependencies and examples. These entries
  stay out of the installed SBOM. Source headers identify LZ4 1.9.4,
  Zstandard 1.6.0 in backports.zstd and 1.5.7 in zstandard. The [pyperscan Linux build](https://github.com/vlaci/pyperscan/blob/v0.3.0/Containerfile.x86_64-unknown-linux-gnu)
  selects [Vectorscan 5.4.9](https://github.com/VectorCamp/vectorscan/tree/b4bba94b1a250603b0b198e0394946e32f6c3f30).
  Its sources and both notices accompany the wheel. The
  [CFFI Linux workflow](https://github.com/python-cffi/cffi/blob/v2.1.1/.github/workflows/ci.yaml#L171-L180)
  selects static libffi 3.4.6. The SBOM distinguishes the separate
  libffi8 package. The runtime observations also identify libyaml 0.2.6
  and OpenSSL 4.0.3. These versions apply to the pinned wheels only.
- Host integrations retain their REA bridge code. Review any upstream changes
  to executable discovery and installer behavior before approving a refresh.
  The image excludes browsers, Docker, AgentEnv, the Cutter application and
  their dedicated runtimes. The source archives for shared components remain
  complete, including upstream build scripts.
- [REA's engine inventory](https://github.com/morluto/rea/blob/rea-agents-7.2.0/THIRD_PARTY_NOTICES.md)
  distinguishes the IDA bridge from its licensed host. The pyelftools
  distribution includes the separately licensed Construct code. Its inclusion
  does not provide the optional pwntools, Unicorn or pwndbg workflows.

## File-level checks and remaining evidence

- The native build compares each binary package version with its source
  descriptor. Of the 141 packages, 138 own the 1,358 regular files listed
  in `legal/native-files.json`. The three notice-only packages are
  binutils-common, gcc-12-base and p7zip. The verifier recomputes file
  hashes. Firmware includes Nixpkgs recipes and patches. The ELF index
  resolves Binwalk's dynamic bzip2, FreeType and fontconfig libraries to
  native packages and liblzma to the firmware build. The remaining host
  runtime dependencies are libgcc_s and libstdc++.
- The [Rizin release source](https://github.com/rizinorg/rizin/releases/tag/v0.9.1)
  includes Meson subprojects. All 76 signature files match the
  [reference database](https://github.com/rizinorg/sigdb/tree/4addbed50cd3b50eeef5a41d72533d079ebbfbf8).
  The [source database](https://github.com/rizinorg/sigdb-source/tree/5f068bbe82a2b283f8eaa6b49d3ed4820e1deee0)
  provides 75 corresponding consolidated patterns and the generator.
  The outlier is excluded. The [rebuild notes](packaging/RELINK.md)
  cover both Rizin and [YARA-X](https://github.com/VirusTotal/yara-x/blob/v1.25.0/.github/workflows/release.yaml).
  The latter embeds Ubuntu glibc 2.43-2ubuntu2.7, whose exact source
  descriptor, tarball and packaging patches are pinned separately.
- The 19 Maven identities include one empty compatibility artifact,
  listenablefuture, which is omitted from the SBOM. The other 18 are
  reported with parent-specific evidence. All classes except module
  descriptors in the 12 code-bearing JADX references match byte for byte.
  Apktool optimizes its classes. Its coordinates establish metadata only.
  Reference JARs stay on the builder. The image keeps the POMs, notices,
  ANTLR BSD headers and Creative Commons attribution for four jsr305 classes.
- **Apktool** contains a framework resource archive and three aapt2 platform
  binaries. All four match the [tagged resources](https://github.com/iBotPeaches/Apktool/tree/v3.0.3/brut.apktool/apktool-lib/src/main/resources/prebuilt).
  The [binary update](https://github.com/iBotPeaches/Apktool/pull/4119)
  identifies the Android framework fork. Its NOTICE and the libpng 1.6.44
  text are pinned. The [build file](https://github.com/iBotPeaches/platform_frameworks_base/blob/7d48cfa62609bcc242a1534adb1d355ebe5138a6/tools/aapt2/Android.bp)
  declares 12 static libraries and static libc++. The builder checks that
  list and records the corresponding files under `aapt2_libraries`.
  [Apktool's build notes](https://github.com/iBotPeaches/Apktool/blob/v3.0.3/INTERNAL.md)
  identify Android 16. The reference texts come from the
  [Android 16 release manifest](https://android.googlesource.com/platform/manifest/+/refs/tags/android-16.0.0_r1/default.xml)
  and include the core libraries, logging, Expat, zlib, Protobuf, fmt,
  Abseil, libc++, compiler runtime, the Linux and Darwin Clang notices
  and the MinGW distribution notice. The Android framework NOTICE covers
  Android-specific Apache code. Gitiles downloads and decoded notices
  have separate hashes. These files document the declared dependencies.
  No exact build environment or linker map was supplied for the three
  nested host binaries.
- **mitmdump** contains a frozen Python 3.15.1 interpreter with OpenSSL
  3.5.9. Their license texts are preserved. The archive reader hashes nine
  members against eight original wheels in the [mitmproxy lock](https://github.com/mitmproxy/mitmproxy/blob/v12.3.1/uv.lock).
  This includes the Linux redirector and both aioquic extensions. Original
  metadata, licenses and nested SBOMs accompany those records. The
  [pylsqpack source](https://github.com/aiortc/pylsqpack/tree/0.3.23)
  also supplies the separate ls-qpack MIT notice. MarkupSafe has its own
  metadata and license in the frozen archive. Its locally built extension
  has a separate digest and no claimed wheel match.
- **Rust binaries** contain paths identifying 227 package versions. Six
  wheel SBOMs identify 489 registry versions. The build also checks the
  [Wakaru](https://github.com/pionxzh/wakaru/blob/v1.14.0/Cargo.lock),
  [Kuna](https://github.com/Noelo-Lab/kuna/blob/v1.1000/decompiler/Cargo.lock)
  and [YARA-X](https://github.com/VirusTotal/yara-x/blob/v1.25.0/Cargo.lock)
  locks and six native wheel source locks. Wakaru's 16 Oxc workspace
  dependencies use the [pinned Git license](https://github.com/oxc-project/oxc/blob/c1a7d478bda2203b08bc62eaf472b30f4aa7db53/LICENSE).
  The union covers 1,239 distinct registry versions. Of those, 24 reuse
  Binwalk archives and 1,215 have extracted texts or references to
  supplements in `legal/notices/rust`. These lists include build and
  other-platform dependencies and stay separate from the installed SBOM.
- **LZMA 1.5.3** ships without a Cargo lock. The
  [npm provenance](https://registry.npmjs.org/-/npm/v1/attestations/@napi-rs%2flzma-linux-x64-gnu@1.5.3)
  identifies the [release run](https://github.com/Brooooooklyn/lzma/actions/runs/41617292933).
  Its Linux job reused a cache. The [Linux job that populated it](https://github.com/Brooooooklyn/lzma/actions/runs/41418934637/job/125189840331)
  and the release lint and FreeBSD jobs report identical package lists.
  [The record](packaging/lzma-build.json) stores the job IDs and checksums
  for 48 registry inputs. The normalized list hashes sorted, unique
  `name version` lines, including the workspace crate, each with a final LF.
  This is a record of build observations, separate from a Cargo lock.
- **Supplemental attribution** includes [Debian's copyright file](https://dfsg-new-queue.debian.org/reviews/rust-ascii-tree/0.1.1-1)
  for ascii_tree 0.1.1 and [Crunchy's MIT license](https://github.com/Vurich/crunchy/blob/313e516a63d460ae504131ecbbd36aa971df6c83/LICENSE).
  The [tinyzip 0.4.0 manifest](https://github.com/lovasoa/tinyzip/blob/26cdbc441d5db08ac26bfbd7ba23557707d8524a/Cargo.toml)
  declares MIT. Neither that archive nor the pinned source tree supplies
  a standalone copyright notice. `tinyzip-MIT.txt` labels the terms
  taken from REA's MIT template and credits the author shown in the
  [release history](https://github.com/lovasoa/tinyzip/commits/26cdbc441d5db08ac26bfbd7ba23557707d8524a/).
  No original copyright line or year is asserted.

The inventory records the evidence collected for this candidate. A reviewer
must still approve the exact lock before sharing it. A fresh input or
notice change invalidates any earlier approval.
