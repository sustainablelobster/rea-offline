# REA Offline

Build a Linux x86-64 [Reverse Engineer Anything](https://github.com/morluto/rea)
AppImage on a connected machine. The target needs an existing coding agent and
model. REA's CLI and local MCP server run independently of an agent login.

The [inventory](inventory.json) lists the bundled tools and host requirements.
Pull requests run the offline tests. Successful builds on `main` produce
downloadable candidates. [Version tags](#github-maintenance-and-releases)
publish releases.

## Offline use

Download the image and `SHA256SUMS` from the same GitHub Release. For a
multipart release, download **all** numbered parts, `PARTSUMS`, `SHA256SUMS`
and `restore.sh` to a new directory on the connected machine. Check the
release identity and inspect the script before running it. In that directory run

```sh
sh restore.sh
```

This uses the system shell, awk and GNU coreutils. It checks part names, order,
individual checksums and the final image hash before creating the executable.
Allow an additional image's worth of free space. Existing images are preserved.
A checksum detects corruption. Compare against a trusted digest independently
when verifying authenticity.

Copy the single image and checksum to a directory you control. Pick its permanent
location before running setup. The agent keeps an absolute path to the image.

```sh
sha256sum -c SHA256SUMS
chmod +x REA-x86_64.AppImage
./REA-x86_64.AppImage --version
./REA-x86_64.AppImage setup
```

Select a supported agent, review REA's proposed changes and restart that agent.
For example, these commands check a Codex installation and start a standalone
stdio MCP server, respectively.

```sh
./REA-x86_64.AppImage doctor --client codex --provider ghidra --provider jadx --provider kuna --skill --json
./REA-x86_64.AppImage mcp
```

An unscoped `doctor` may also report absent optional commercial providers.
Provider settings supplied by the caller take precedence over launcher defaults.
Set `REA_OFFLINE_NATIVEAOT=1` to opt into the packaged Ghidra extension on
compatible inputs. The extension is compiled from the pinned MIT sources.

For a FUSE-free installation, extract once in a **new, empty directory** on
an executable filesystem. Keep the resulting directory in place.

```sh
/path/to/REA-x86_64.AppImage --appimage-extract
./squashfs-root/AppRun setup
```

For one-off commands the type 2 runtime also supports
`--appimage-extract-and-run`. It extracts several gigabytes per invocation.
Use the persistent directory for agent registration on a machine without FUSE.

Run `uninstall` through the same launcher to remove REA-managed registrations
and skill files before moving or deleting it. For an upgrade, stop existing
sessions, verify the replacement image, replace it at the same path and rerun
`setup`. Offline mode disables the npm updater and automatic Hopper and AgentEnv installation.
The launcher does not isolate an arbitrary analysis target or firewall tools.
Use a disposable offline environment for untrusted inputs. Software that needs
hardware, a display, a running external service or OS permissions still does.

## Current coverage

The image includes the headless engines listed below and their runtime dependencies.
Host applications, desktop services and container infrastructure stay on the host.
The offline target can register the skill and MCP server without a package manager.

| Function | Included in the image |
|---|---|
| CLI, skill and MCP | REA 7.2.0, Node.js, ps and prlimit |
| Binary analysis | Headless Ghidra 12.2, the Java 25 runtime with javac and jar, NativeAOT extension, Kuna, Rizin, GDB, GNU objdump, YARA and YARA-X |
| Android and .NET | Headless JADX MCP with embedded JADX libraries, Apktool, adb and ILSpyCmd on .NET 10 |
| WebAssembly and JavaScript | WABT's wasm-validate, wasm-objdump and wasm2wat, plus Wakaru |
| Network and device analysis | TShark, capinfos, sigrok-cli and mitmdump |
| Firmware | Binwalk 3.1.0, Unblob and its 15 external commands, CPython 3.10 and pyelftools |

To select YARA-X, point `REA_YARA_COMMAND` to an extracted `bin/yr`.
Binwalk is configured for REA's region inspection. A [local patch](packaging/binwalk-workers.patch)
makes Binwalk wait for all scan results before exiting. Unblob uses its default
Landlock sandbox. An incompatible kernel can prevent extraction.

### Optional host integrations

These settings are only needed for the corresponding workflows. The launcher
preserves caller-supplied paths and leaves installation to the operator.

- Set `REA_BROWSER_EXECUTABLE` or `REA_ELECTRON_EXECUTABLE` to an existing application.
  The image keeps REA's browser integration code. Browser binaries and download
  helpers are excluded.
- With a host installation of Cutter, follow
  [the plugin instructions](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/reverse-engineering-tools.md#cutter-bridge)
  using the extracted `squashfs-root/rea/bridge/cutter/rea_bridge.py`.
- Desktop builds use your AgentEnv installation, Docker client and daemon,
  container images and runtime archive. Supply `REA_AGENT_ENV_COMMAND`,
  `REA_DOCKER_COMMAND` and `REA_BUILD_COMPUTER_REA_ARCHIVE` as needed.
- Optional desktop operations use host xprop and dconf. Their overrides are
  `REA_XPROP_COMMAND` and `REA_DCONF_COMMAND`.
- IDA integrations use an existing licensed installation and a compatible
  MCP bridge. REA 7.2.0 dropped support for the legacy ida-pro-mcp 1.4 proxy.

### Optional integrations

REA 7.2.0 includes Frida 17.31.1 with the Linux x86-64 Node binding and its
runtime dependencies. REA can import the binding offline. The build follows
REA's npm lock, including its `minimatch` override. It uses the upstream
prebuild directly and skips the npm installer. The [license notes](REVIEW.md#optional-integration-review-for-rea-720)
describe the included notices.

The ELF and pwndbg integrations use caller-supplied environments. Their
pwntools and Unicorn pins conflict. The unchanged pwntools distribution
also includes data with unclear reuse terms. See the
[integration decisions](REVIEW.md#optional-integration-review-for-rea-720).

### Tools omitted from the runtime

Upstream uses `dtc` to check device-tree parsing and `mke2fs` to generate
test fixtures. Neither is required for ordinary offline use. Unblob still
uses the bundled `debugfs`.
Standalone JADX, npm, npx and Corepack are unnecessary for the bundled
providers and setup. See [the inventory](inventory.json) for remaining gaps.

## Rebuild

Use Determinate Nix or Nix with flakes enabled on x86-64 Linux. The default
output is a conventional AppImage. No Nix installation is required on the
offline target. Run these from the Git checkout with the build files tracked.

```sh
make fetch
make build
make test
make smoke
```

The first step fetches the locked inputs and build tools and compiles the
patched Binwalk from the Nixpkgs source and pinned Rust dependencies.
The second runs
`nix build --offline .#appimage`, verifies each input, assembles the image and
copies the results to `dist/`. The smoke tests use Docker with network access
disabled and a read-only root. Pull the test images before disconnecting.
The CI baseline covers Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13.
It checks the extracted image against the lock and SBOM, runs REA's
Frida import check, analyzes a generated
Java class with headless Ghidra, starts both MCP servers and verifies that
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
the image and checksums to `dist/` and removes the container on exit.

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
  Other detected keys remain in `settings` for review.
  Heuristic discovery requires review of documentation and newly added integrations.
- [providers.json](providers.json) records observed release feeds. Newer
  versions can violate REA's version checks or the oldest distribution ABI.
  Review compatibility, replace the relevant URLs and hashes together, update
  inventory and repeat the offline checks.
- The assembled image keeps source archives in `legal/sources`, package notices
  in `legal/notices`, common license texts in `native/share/common-licenses`
  and the component inventory in `legal/sbom.json`. The Nix firmware
  components carry sources in `firmware/sources`. The accompanying
  `legal/licensing.json` maps packages to sources and notices. It indexes the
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
- When updating Binwalk, build the new firmware bundle first. Run
  `python3 scripts/crates.py result/bin/binwalk tmp/cache/binwalk-src` with
  `result` pointing at the new `nix build .#firmware` output and the matching
  locked upstream source archive in the cache. Inspect the generated diff
  and repeat the fetch and offline build. The build rejects an unmatched
  dependency graph or mismatched runtime and debug build IDs. If crc32c, Pathfinder
  or the zlib source package changes, review the [supplemental notices](REVIEW.md#evidence-from-the-headless-development-image)
  and update the version-specific source comparisons.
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
After the [scheduled workflow](.github/workflows/update.yml) lands on
`main`, it opens draft PRs using the job token. The job needs Contents,
Pull requests, Actions and Issues write permissions for proposals, explicit
candidate dispatch and failure reporting. It uses the base commit and
proposed tree to recognize an interrupted run. A retry can finish creating
the draft or trigger missing checks without overwriting an edited branch.
Closed proposals are skipped. See [GitHub’s event rules](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule).

[Renovate](renovate.json)
can maintain action and Nix pins when enabled on the repository. No branch
merges automatically.

The Candidate workflow runs on standard Linux runners and records size, disk
usage, build time and peak memory. It tests the same image on all five bases.
Pull requests only run checks. A successful `main` build retains a downloadable
candidate for seven days. To publish, push a new version tag on a commit
reachable from `main`. For REA 7.2.0, use `v7.2.0` for the first package
or `v7.2.0-1`, `v7.2.0-2` and so on for packaging revisions. The version
must match `tools.rea.version` in `inventory.json`.

Each tag starts a fresh build and test run. The publish job downloads that
run's exact candidate, verifies its digest, provenance, locks and reports,
and checks the tag again before creating a GitHub Release. Images of at
least 2 GiB ship as numbered parts of up to 1,900 MiB with `PARTSUMS`,
`SHA256SUMS` and `restore.sh`. Smaller images ship directly. The release
also includes the inventory, discovery data, locks, provenance, licensing
report, coverage and CycloneDX SBOM.

`make benchmark` compares
SquashFS settings and outer archives on a FUSE-capable host. The pinned
runtime supports Zstandard and zlib. XZ is usable for transport and is
reported as unsupported for the inner filesystem. Allow space for
the extracted tree, temporary image, archive and decompressed copy. Run
`python3 scripts/benchmark.py --fast` to benchmark just the current image.

## Transport measurements

The REA 7.2.0 build at `ee28675` used Zstandard level 9. Additional sources
and license evidence added 48,152,576 bytes (2.8%) since `03de639`. It fit
in one release asset with 365 MiB to spare under the 2 GiB threshold.
A forced multipart test split the same image at 1 GiB and restored it
byte for byte.

| Measurement | Earlier build `ebd85b1` | Headless build `03de639` | Build `ee28675` |
|---|---:|---:|---:|
| AppImage bytes | 2,992,499,192 | 1,716,345,336 | 1,764,497,912 |
| Pinned inputs | 995 | 585 | 762 |
| Native binary packages | 202 | 141 | 141 |
| Python wheels | 145 | 42 | 42 |
| SBOM components | 864 | 506 | 644 |

The increase in component count comes from identifying 87 Rust dependencies,
six linked libraries and 45 ILSpy dependencies in the existing distribution.

### Historical compression comparison

The [first full transport comparison](measurements/transport.json) used the
1,842,612,728-byte development image before the addition of Unblob. All three
archives extracted back to the original SHA-256. Savings are relative to the
runnable image, which already uses Zstandard level 15 and 1 MiB SquashFS blocks.

| Outer archive | Bytes saved | Size reduction |
|---|---:|---:|
| 7-Zip `-mx=1` | 9,225,182 | 0.50% |
| XZ `-0` | 8,784,884 | 0.48% |
| Zstandard `-9` | 4,760,860 | 0.26% |

These are quick presets for this payload. The default deliverable stays
executable without a separate decompression step.
