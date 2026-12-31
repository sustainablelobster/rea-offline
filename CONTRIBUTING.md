# Building and maintaining REA Offline

To install a prebuilt AppImage, follow the [user guide](README.md).
If you are changing the package, start with the [build](#build-from-source),
check the [license and source notes](REVIEW.md) for the tools you changed,
then run `make audit` against the new build.

## Build from source

Use Determinate Nix or Nix with flakes enabled on x86-64 Linux. The default
output is a conventional AppImage. No Nix installation is required on the
offline target. Run these from the Git checkout with the build files tracked.

```sh
make fetch
make build
make test
make smoke
```

`make fetch` downloads the locked inputs and build tools and compiles
the patched Binwalk from the Nixpkgs source and pinned Rust dependencies.
`make build` runs
`nix build --offline .#appimage`, checks the locked inputs and assembles the
image. It copies the image, source archive and reports to `dist/` and
verifies both downloads. The smoke tests use Docker with network access
disabled and a read-only root. Pull the test images before disconnecting.
`make smoke` and CI use [the same list](scripts/test-image.sh) of container
images for Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Fedora, Arch Linux
and openSUSE Tumbleweed. To test one base, run
`scripts/test-image.sh dist/REA-x86_64.AppImage archlinux:base`.
The script extracts once, verifies the file hashes, links, executable bits,
SBOM and notices, then runs the installed tools on each base. It runs REA's
Frida import check, analyzes a generated Java class with headless Ghidra, starts both MCP servers and verifies that
repeating setup and uninstalling preserve unrelated client configuration.
The launcher uses the host kernel, glibc, standard C++/GCC runtime and base
system shell utilities. It isolates additional native libraries in child wrappers.

After `make fetch`, use `make repro` to check local reproducibility.
Nix first builds the image, then recompiles Binwalk and rebuilds the firmware
bundle and the image in separate offline steps. Each step compares the
complete output with the original. A mismatch fails the check. Binwalk
uses [Rust source path remapping](https://doc.rust-lang.org/rustc/remap-source-paths.html)
to keep temporary build directory names out of the executable.

On an x86-64 Ubuntu host with Docker and no local Nix installation,
`scripts/container-build.sh` uses a temporary container with a hashed
Determinate installer. It disconnects the builder after fetching, writes
the same outputs to `dist/` and removes the container on exit.

For debugging on a connected build host, `nix develop` supplies the tools.
Run `python3 scripts/fetch.py`, then
`REA_FIRMWARE_BUNDLE=$(nix build --no-link --print-out-paths .#firmware) python3 scripts/build.py` to use a
local cache under `tmp/cache` and retain `tmp/build/AppDir`. This development
path uses the bundled JDK when JAVA_HOME is unset. Release builds use Nix's
pinned compiler. The build rejects changed input hashes, escaping symlinks,
unrecognized upstream registration code and changed discovery metadata.

## Maintaining the bundle

- [sources.json](sources.json) locks downloads, including the npm distribution,
  upstream source, native packages, corresponding source files and license texts.
- [inventory.json](inventory.json) records pinned providers, declared licenses,
  external requirements and verification tools. [Embedded libraries](packaging/components.json)
  have a separate manifest with versions and notice paths.
  [discovery.json](discovery.json) records upstream manifest fingerprints,
  launcher defaults (`bundled_settings`), optional host integrations
  (`host_settings`) and upstream test settings (`verification_settings`).
  Other detected keys remain in `settings`. Check the upstream docs when
  classifying new tools. For example, REA uses `dtc` and `mke2fs` to verify
  parsers and generate fixtures. Unblob uses `debugfs` at runtime.
- [providers.json](providers.json) records observed release feeds. Newer
  versions can violate REA's version checks or the oldest distribution ABI.
  Review compatibility, replace the relevant URLs and hashes together, update
  inventory and repeat the offline checks.
- The AppImage keeps the [packaging license](LICENSE) and [notice](NOTICE)
  in `legal/`, component notices in `legal/notices`, common license texts
  in `native/share/common-licenses` and the inventory in `legal/sbom.json`.
  Original packaging code uses Apache 2.0. Preserve upstream terms and review
  changes to third-party code and dependencies in the pull request.
- The offline build creates `REA-sources.tar` alongside the image. Extract
  it with `tar xf REA-sources.tar` and enter the `REA-sources` directory.
  The build checks the archive against the source lock and packaging files.
  Look under `sources/` for upstream archives and distribution patches,
  `firmware/sources/` for the Nix firmware inputs, and `ghidra/` for the
  source ZIPs and build files shipped by Ghidra. The accompanying release
  report `licensing.json` maps packages to sources and notices. It indexes the
  Binwalk Cargo graph, installed npm packages, JARs, JDK modules, .NET files,
  ILSpy dependencies, native wheel binaries, embedded Android dependencies
  and firmware library paths. See [relinking instructions](packaging/RELINK.md)
  for the AppImage runtime, Rizin and YARA-X. The source database covers
  75 Rizin signatures. We omit the ARM 32-bit Visual Studio 2010 signature
  because the source release lacks its consolidated pattern. The CycloneDX 1.5 SBOM
  includes license labels for every listed component. Check
  `rea:license-scope` and `rea:license-evidence` for the basis of a label.
  A parent license or a list of terms from a package notice can cover files
  outside the installed subset. See [release review](REVIEW.md).
- `legal/notices/aapt2-*` contains the Android build declarations and
  matching notices. `legal/notices/rust` holds extracted Rust manifests and
  license texts. The licensing report links each registry version to the
  source locks, SBOMs or binary paths where it was observed. A dependency
  change can require new reference archives or replacement notices.
- When updating ILSpy, compare `ilspycmd.deps.json` to the locked NuGet
  package identities and content hashes. Verify new archives with NuGet,
  update their SHA-256 pins and review the supplemental license revisions.
  The build compares the shipped DLLs to the pinned packages and extracts
  manifests and notices into `legal/notices/nuget`. The archives stay on the
  builder. For native package notices that need manual interpretation,
  update [the summaries keyed by notice SHA-256](packaging/native-licenses.json).
- The [Binwalk patch](packaging/binwalk-workers.patch) makes the scanner
  wait for all results before it exits. When updating Binwalk, build the
  new firmware bundle first. Run
  `python3 scripts/crates.py result/bin/binwalk tmp/cache/binwalk-src` with
  `result` pointing at the new `nix build .#firmware` output and the matching
  locked upstream source archive in the cache. Inspect the generated diff
  and repeat the fetch and offline build. The build rejects an unmatched
  dependency graph or mismatched runtime and debug build IDs. If crc32c, Pathfinder
  or the zlib source package changes, review the [supplemental notices](REVIEW.md#evidence-from-the-headless-development-image)
  and update the corresponding source pins.
- Review packaging choices and license changes in the pull request.
  `make inventory` checks the source lock and inventory. After building,
  `make audit` also verifies the generated licensing report, SBOM and notices.
  The report's `input_digest` identifies the build inputs so stale reports fail.

Run `scripts/refresh-native.sh` to refresh native pins. It uses a temporary
container, verifies the Wireshark repository key and reads the signed package
indices. Run `python3 scripts/wheels.py` with uv and the Python packaging
library available to resolve [the Python requirements](packaging/requirements.in)
and their matching sources for the embedded Python 3.10 environment. Both commands change the lock. Inspect their diffs before committing.

The [native resolver](scripts/native.py) reads installed package ownership,
dynamic library dependencies and signed APT indices in a disposable Ubuntu
22.04 environment. It needs binary and source indices for main and universe,
plus the Wireshark stable PPA. Run it only in the prepared builder with the
commands in `collect()` and their dependencies installed. Its JSON output
replaces entries with a `source` field in the lock. Verify package origins,
new notices, matching sources, dynamically loaded plugins and ABI compatibility.
Ubuntu mirrors may retire old builds. Keep an offline copy of verified inputs.

## GitHub maintenance and releases

The daily discovery job compares the published npm release to the matching Git
tag. It resolves Frida from REA's package lock, checks npm integrity and
the upstream Linux asset digest, and refreshes the matching project notices.
The draft PR highlights changes to declared licenses. Discovery also checks
provider feeds, including the Python dependency graph. It proposes same-major
Node, Apktool, YARA-X and mitmdump upgrades by pull request. Other provider versions are
reported separately for compatibility review. The Monday run also refreshes
the Linux package lock. The repository must allow Actions to create pull requests.
The [scheduled workflow](.github/workflows/update.yml) runs on `main` and
opens draft PRs using the job token. The job needs Contents,
Pull requests, Actions and Issues write permissions for proposals, explicit
candidate dispatch and failure reporting. It uses the base commit and
proposed tree to recognize an interrupted run. A retry can finish creating
the draft or trigger missing checks without overwriting an edited branch.
Closed proposals are skipped. See [GitHub’s event rules](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).

[Renovate](renovate.json)
can maintain action and Nix pins when enabled on the repository. No branch
merges automatically.

The Candidate workflow runs on standard Linux runners and records size, disk
usage, build time and peak memory. It tests the same image on all eight bases.
Pull requests build and test without publishing. A successful `main` build retains a downloadable
candidate for seven days. To publish, push a new version tag on a commit
reachable from `main`. For REA 7.2.0, use `v7.2.0` for the first package
or `v7.2.0-1`, `v7.2.0-2` and so on for packaging revisions. The version
must match `tools.rea.version` in `inventory.json`.

Each tag starts a fresh build and test run. The publish job downloads that
run's exact candidate, verifies its digest, provenance, locks and reports,
and checks the tag again before creating a GitHub Release.
The installation files are `REA-x86_64.AppImage` and `SHA256SUMS`. Only
the image is listed in that checksum file, so verification works offline
without downloading the sources. The release also provides `REA-sources.tar`
and its digest in `licensing.json`, the locks, inventory, discovery data,
provenance, coverage and CycloneDX SBOM. Both downloads must be under
[GitHub's 2 GiB per-file limit](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases#storage-and-bandwidth-quotas).

See [transport measurements](measurements/README.md) for compression tests and earlier builds.
