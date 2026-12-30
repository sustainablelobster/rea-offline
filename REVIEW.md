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
| AppImage, Rizin and standalone providers | Runtime and Rizin source archives, vendor release metadata | Confirm all linked components, bundled runtimes, notices and any required source or relinking materials. |
| Wheels | `native/wheels/*.dist-info/` | Inspect licenses and vendored native libraries. Some package metadata has no license expression. |
| External integrations | [Supported targets](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/reference/supported-targets.md) and [desktop prerequisites](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/desktop-build-computer.md) | Compare the current source and documentation, including recommendations that have no environment variable or dedicated provider. |

## Before approving a candidate

1. Inspect the upstream and source-lock diff. Review changed download hosts,
   licensing, advisories, build inputs, registration behavior and compatibility.
2. Reconcile every item under `pending` in the inventory, including any newly
   discovered tools. Retain a reason and evidence for exclusions. Verify the
   full set of corresponding sources and build materials for the intended
   public noncommercial distribution.
3. Record the approved `review_digest` from `make inventory` only after that
   review. It covers the source and flake locks, inventory excluding the
   approval itself, discovery evidence, packaging and scripts. Confirm
   `make audit` succeeds. A new lock requires a new review.
4. Inspect the main Candidate run's offline tests and build resource usage.
   Check the exact download size against the [GitHub release asset limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
   Check that the candidate contains one runnable image, checksum, provenance,
   inventory, source lock and SBOM.
5. Verify the digest independently on the candidate and enter it with the run
   ID in the publication workflow. Stop if the commit or bytes changed.
   For large images check the numbered release assets and run `sh restore.sh`
   in a fresh directory. Compare the result to the approved image digest.

## Evidence from the headless development image

- The source check validates the SHA-256 and size of every member named in
  each locked Debian source descriptor. The lock covers 141 native
  binary packages from 98 source packages. Their notices can include
  several licenses per package. The image retains the e2fsprogs source
  and notice because Unblob still uses debugfs.
- The Nix firmware bundle records its six package versions and declared
  licenses under `firmware/manifest.json`. Its separate loader keeps the
  new libc ABI local to the four firmware commands. Binwalk 3.1.0 counts
  outstanding scan results using the patch in `legal/packaging/binwalk-workers.patch`.
  Check that patch against `legal/sources/binwalk-src` and review the Nix
  patches, Cargo dependencies, relinking materials and upstream attribution.
- The [runtime dependency script](https://github.com/AppImage/type2-runtime/blob/dd6cebedcbddde9c82f89b011e8e1d40b6e43868/scripts/common/install-dependencies.sh)
  pins FUSE 3.15.0 and Squashfuse 0.5.2. Their matching archives and the
  runtime patch set are included. The exact static Alpine library versions
  and their obligations still need verification.
- The image includes the source snapshots cited by REA for clean-git-ref,
  minimisted and the LZMA binding. These snapshots do not supply the original
  notices missing from the published releases. Preserve the existing upstream
  supplements. The optional Frida binding has its own unresolved notices.
- Ghidra's upstream BOM lists 209 locations. The merged SBOM hashes the 164
  shipped files. The excluded Ghidra server and Gradle wrapper account for
  44 entries. Upstream lists DMG.jar twice, and only the copy at
  `GPL/DMG/data/lib/DMG.jar` exists. The retained modules include embedded
  third-party source packages alongside the full Ghidra source archive.
- The licensing report indexes 168 JARs. Review the 139 without an internal
  notice filename against the parent distribution's notices. For the headless
  JADX MCP server, verify the nested dependencies including JADX 1.5.6.
  The build checks that the corresponding license pin matches the server's
  build script. The standalone JADX release is outside the package.
- All 42 wheels have version-matched Python source distributions. LIEF lacks
  a separate notice matching the scanner's naming rules. Check its licensing
  and the vendored native libraries in all wheels. Python source archives
  may omit some of those dependencies.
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
