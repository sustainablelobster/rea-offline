# Contributing to REA Offline

We package [REA](https://github.com/morluto/rea) for offline use on x86-64
Linux. Keep the [README](README.md) focused on installing, updating and
removing the bundle. Link to upstream for help using REA.

## Build and test

Use Nix with flakes enabled for the build and Docker for the offline tests.
Run these commands from the repository root.

```sh
make fetch
make build
make test
make smoke
make audit
```

`make fetch` downloads the pinned inputs. `make build` assembles the
AppImage, GPLv2-only sources and reports offline in `dist/`. If you use Docker
without a local Nix installation, [scripts/container-build.sh](scripts/container-build.sh)
handles the fetch, build and unit tests. Then run `make smoke` and `make audit`.

- For a quick unit test, run `python3 -m unittest discover -s tests`.
- `make smoke` runs the [same containers as CI](scripts/test-image.sh)
  with networking disabled. For launcher changes, also test the mounted
  AppImage in a temporary home. Verify that setup registers the installed
  path and uninstall preserves unrelated settings.
- `make audit` checks the build reports against the checkout. Use
  `make repro` to check that a rebuild produces identical files.

## Review bundle changes

Keep the AppImage relocatable and use the statically linked Type 2 runtime.
Browsers, Docker, agent clients and models stay on the host.

Review dependency changes in the pull request, including
[automated updates](.github/workflows/update.yml). Check the compatibility
rules in [discovery.json](discovery.json) against the packaged REA release.
`requires` limits the versions REA accepts. Verified versions are advisory.
When a required tool is unavailable, the updater keeps the current REA
release and resolves other updates against it. Check the PR or discovery
summary for held updates. With no diff, the workflow tracks them in an issue.

GitHub deletes branches after merge. To decline an update and remove its
branch, run `gh pr close <number> --delete-branch`. The updater skips the
same proposal on retries.

Ubuntu downloads fall back to the [snapshot archive](https://snapshot.ubuntu.com/)
with the same checksums. The weekly native refresh updates the snapshot
date when its package set changes.

- Check the URL and hash in [sources.json](sources.json), the tool's role in
  [inventory.json](inventory.json) and any new [upstream settings](discovery.json).
- Check upstream redistribution terms and local patches. Preserve licenses
  and notices in the AppImage. Review the shipped files when updating the
  [GPLv2-only source list](scripts/release.py) for `REA-GPLv2-only-sources.tar.xz`.
  Check [source links and relinking instructions](packaging/RELINK.md).
- Check `dist/sbom.json` and `dist/licensing.json` for unexpected components
  or missing notices.

## Publish a release

`make release` builds and tests a candidate locally. Pushing a new tag on a
commit reachable from `main` triggers the [release workflow](.github/workflows/candidate.yml).
The [tag check](scripts/check-tag.sh) expects `v<version>` using
`tools.rea.version` from the inventory. For another release of the same
REA version, append `-<revision>` with a positive integer.

After the first release, the workflow lists commit subjects since the
previous release. Write squash commit subjects as short descriptions of
the changes users will see.
