# REA Offline

Build a Linux x86-64 [Reverse Engineer Anything](https://github.com/morluto/rea)
AppImage on a connected machine. The target needs an existing coding agent and
model. REA's CLI and local MCP server run independently of an agent login.

**Development build.** The current image has outstanding coverage and
redistribution reviews. See [the inventory](inventory.json) and [release review](REVIEW.md) before sharing it.
The publication workflow withholds artifacts while any review is pending.

## Offline use

Copy the image and checksum to a directory you control. Pick its permanent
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

The launcher provides REA 7.2.0, Node.js and npm, Ghidra 12.2 with a full
Temurin JDK 25, the NativeAOT extension, Kuna, Rizin, GDB, GNU objdump, both
YARA engines, JADX and its headless MCP adapter, Apktool, adb, ILSpyCmd on
.NET 10, WABT, Wakaru, TShark, capinfos, sigrok-cli, mitmdump, Unblob,
Python, ps, prlimit, xprop and dconf. Set `REA_YARA_COMMAND` to the extracted
`bin/yr` to select YARA-X. Some external programs have additional OS or
device prerequisites. Unblob's format-specific external extractors remain
under review. The image does not include a browser, desktop VM images or
every optional integration. The inventory tracks remaining work explicitly.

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

The first step fetches the locked inputs and build tools. The second runs
`nix build --offline .#appimage`, verifies each input, assembles the image and
copies the results to `dist/`. The smoke tests use Docker with network access
disabled and a read-only root. Pull the test images before disconnecting.
The CI baseline covers Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13.
The launcher uses the host kernel, glibc, standard C++/GCC runtime and base
system shell utilities. It isolates additional native libraries in child wrappers.

On an x86-64 Ubuntu host with Docker and no local Nix installation,
`scripts/container-build.sh` uses a temporary container with a hashed
Determinate installer. It disconnects the builder after fetching, writes
the image and checksums to `dist/` and removes the container on exit.

For debugging on a connected build host, `nix develop` supplies the tools.
Run `python3 scripts/fetch.py` and then `python3 scripts/build.py` to use a
local cache under `tmp/cache` and retain `tmp/build/AppDir`. This development
path uses the bundled JDK when JAVA_HOME is unset. Release builds use Nix's
pinned compiler. The build rejects changed input hashes, escaping symlinks,
unrecognized upstream registration code and changed discovery metadata.

## Maintaining the bundle

- [sources.json](sources.json) locks downloads, including the npm distribution,
  upstream source, native packages, corresponding source files and license texts.
- [inventory.json](inventory.json) records pinned providers, preliminary license
  labels, external requirements and open reviews. [discovery.json](discovery.json)
  records upstream manifest fingerprints and detected configuration keys.
  Heuristic discovery requires review of documentation and newly added integrations.
- [providers.json](providers.json) records observed release feeds. Newer
  versions can violate REA's version checks or the oldest distribution ABI.
  Review compatibility, replace the relevant URLs and hashes together, update
  inventory and repeat the offline checks.
- The assembled image keeps source archives in `legal/sources`, package notices
  in `legal/notices`, common license texts in `native/share/common-licenses`
  and the component inventory in `legal/sbom.json`. Bundled distributions also
  retain their own notices. The SBOM covers primary inputs, native packages
  and detected npm and Python packages. Nested archives require additional review.
- `make inventory` reports unresolved coverage and the current lock digest.
  Resolve each pending entry through packaging or a documented exclusion.
  After reviewing the actual distribution, record the approved digest in
  `inventory.json` as `reviewed_lock`. Any lock change invalidates that review.
  `make audit` must pass for publication.

Run `scripts/refresh-native.sh` to refresh native pins. It uses a temporary
container, verifies the Wireshark repository key and reads the signed package
indices. Run `python3 scripts/wheels.py` with uv and the Python packaging
library available to resolve the pinned Unblob release for Linux CPython
3.10. Both commands change the lock. Inspect their diffs before committing.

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
tag and checks provider feeds. It proposes same-major Node, Apktool, JADX,
YARA-X and mitmdump upgrades by pull request. Other provider versions are
reported separately for compatibility review. The Monday run also refreshes
the Linux package lock. The repository must allow Actions to create pull requests.
The workflow dispatches
candidate checks explicitly for bot-created branches. [Renovate](renovate.json)
can maintain action and Nix pins when enabled on the repository. No branch
merges automatically.

The Candidate workflow runs on standard Linux runners and records size, disk
usage, build time and peak memory. It tests the same image on all five bases.
Only eligible main builds upload a candidate, for seven days. If the image
reaches 2 GiB, distribution pauses for review. `make benchmark` compares
SquashFS settings and outer archives on a FUSE-capable host. The pinned
runtime supports Zstandard and zlib. XZ is usable for transport and is
reported as unsupported for the inner filesystem. Allow space for
the extracted tree, temporary image, archive and decompressed copy. Run
`python3 scripts/benchmark.py --fast` to benchmark just the current image.

After reviewing a successful main build, an authorized reviewer dispatches
**Approve and publish** with its run ID and AppImage SHA-256. The workflow
checks main's commit, run identity, review status, input locks and digest
before publishing the same bytes through a draft GitHub Release. Approval
does not depend on the reviewer's identity type. Older releases are retained.

## Transport measurements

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
