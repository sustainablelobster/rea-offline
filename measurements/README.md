# AppImage transport measurements

Run these benchmarks from the repository root after [building the image](../CONTRIBUTING.md#build-from-source).

`make benchmark` compares SquashFS settings and outer archives on a FUSE-capable host. The pinned
runtime supports Zstandard and zlib. XZ is usable for transport and is
reported as unsupported for the inner filesystem. Allow space for
the extracted tree, temporary image, archive and decompressed copy. Run
`python3 scripts/benchmark.py --fast` to benchmark just the current image.

## REA 7.2.0 runtime and source downloads

Moving source archives and build files out of the AppImage reduced the
download from 2,158,549,496 bytes at `e22d6d1` to 752,638,456 bytes (65.1%).
Both builds have identical bills of materials with 688 components.
The separate `REA-sources.tar` archive is 1,433,118,720 bytes. You only need
the AppImage and its checksum to install REA.

## Earlier AppImages

The REA 7.2.0 build at `ee28675` used Zstandard level 9. Additional sources
and license evidence added 48,152,576 bytes (2.8%) since `03de639`. It fit
in one release asset with 365 MiB to spare under the 2 GiB threshold.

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

The [first full transport comparison](transport.json) used the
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
