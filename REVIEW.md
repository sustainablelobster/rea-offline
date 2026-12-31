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

### Four pending packaging decisions

The Linux x86-64 image omits all four candidates below. Each has its own
entry in `inventory.json` under `pending` and independently blocks publication.
The other eight reviews cover the current distribution. The host integration
tests check configuration preservation only.

For each candidate, record either an inclusion decision with verified sources,
notices and offline compatibility results, or a reasoned exclusion with its
evidence. Update the inventory, credit classification and regression tests
together. REA lists Frida under its npm dependencies. The other three have
individual upstream credit labels.

| Candidate | License evidence | Open decision |
|---|---|---|
| Frida 17.31.1 | The [Node binding](https://github.com/frida/frida-node/blob/17.31.1/package.json) declares LGPL-2.0 with the [wxWindows 3.1 exception](https://github.com/frida/frida/blob/17.31.1/COPYING#L24-L44). Clause 2 permits distributing covered binary works under the distributor's own terms. | Identify the native binary's origin and which files the exception covers. Check the JavaScript sources and separately licensed code, including [Gum's third-party notices](https://github.com/frida/frida-gum/blob/17.31.1/COPYING#L46-L106). Preserve [REA's reference texts](https://github.com/morluto/rea/blob/rea-agents-7.2.0/licenses/README.md). The missing standalone notice alone does not establish a redistribution ban. |
| pwntools 4.15.0 | The [license](https://github.com/Gallopsled/pwntools/blob/3ad86ec5adab1abf9781ca7552a6f5d7cff7a33c/LICENSE-pwntools.txt) covers most files under MIT and identifies exceptions under GPL and BSD terms. | Match the actual files and dependencies to their licenses, copyright notices and any corresponding source requirements. [REA's ELF profile](https://github.com/morluto/rea/blob/rea-agents-7.2.0/third_party/pwntools/README.md) expects unchanged caller packages, including pyelftools 0.33 and Unicorn 2.1.2. |
| Unicorn 2.1.2 and 2.1.4 | The [2.1.2](https://github.com/unicorn-engine/unicorn/blob/2.1.2/README.md) and [2.1.4](https://github.com/unicorn-engine/unicorn/blob/2.1.4/README.md) engines use GPLv2. The 2.1.2 [Python metadata](https://github.com/unicorn-engine/unicorn/blob/2.1.2/bindings/python/pyproject.toml) says BSD, while the [Python README](https://github.com/unicorn-engine/unicorn/blob/2.1.2/bindings/python/README.md) states GPLv2. | Establish the terms for the binding and native library separately. For each distributed GPL binary, verify matching source, build scripts and notices against [GPLv2 section 3](https://github.com/unicorn-engine/unicorn/blob/2.1.2/COPYING#L119-L162). |
| pwndbg 2026.09.15 | The [project license](https://github.com/pwndbg/pwndbg/blob/55596aa676a2756efb8d67034f31675170eabe48/LICENSE.md) is MIT. Its [lock](https://github.com/pwndbg/pwndbg/blob/55596aa676a2756efb8d67034f31675170eabe48/uv.lock) includes development dependencies and selects pwntools 4.14.1 and Unicorn 2.1.4. | Separate runtime dependencies from development inputs and check their terms, including [pwntools 4.14.1](https://github.com/Gallopsled/pwntools/blob/4.14.1/LICENSE-pwntools.txt). [REA's adapter](https://github.com/morluto/rea/blob/rea-agents-7.2.0/third_party/pwndbg/README.md) expects a caller-supplied checkout and virtual environment. Its versions differ from the ELF profile. |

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

- The CycloneDX 1.5 SBOM lists 644 components. Each has a license label.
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
  SHA-512. Debug symbols are used only during the build. Exact Alpine package
  revisions, static linkage coverage and relinking obligations remain open.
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
  legal files. Review nested libraries separately, including JADX 1.5.6 in
  the headless MCP server.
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
  Zstandard 1.6.0 in backports.zstd and 1.5.7 in zstandard. The pyperscan
  source refers to Vectorscan and Hyperscan submodules. Verify which
  native libraries each wheel actually contains and match those versions
  to source, patches and license texts. ELF dependencies alone cannot
  identify statically linked code.
- Host integrations retain their REA bridge code. Review any upstream changes
  to executable discovery and installer behavior before approving a refresh.
  The image excludes browsers, Docker, AgentEnv, the Cutter application and
  their dedicated runtimes. The source archives for shared components remain
  complete, including upstream build scripts.
- [REA's engine inventory](https://github.com/morluto/rea/blob/rea-agents-7.2.0/THIRD_PARTY_NOTICES.md)
  distinguishes the IDA bridge from its licensed host. The pyelftools
  distribution includes the separately licensed Construct code. Its inclusion
  does not provide the optional pwntools, Unicorn or pwndbg workflows.

These findings are tied to the development inputs. Recompute the reports on
each candidate and keep publication blocked until the outstanding evidence is
reviewed.
