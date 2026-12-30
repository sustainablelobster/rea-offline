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
3. Record the approved source-lock digest only after that review. Confirm
   `make audit` succeeds. A new lock requires a new review.
4. Inspect the main Candidate run's offline tests and build resource usage.
   Check the exact download size against the [GitHub release asset limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
   Check that the candidate contains one runnable image, checksum, provenance,
   inventory, source lock and SBOM.
5. Verify the digest independently on the candidate and enter it with the run
   ID in the publication workflow. Stop if the commit or bytes changed.
