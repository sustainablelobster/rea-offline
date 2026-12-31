# REA Offline

This repository packages [REA](https://github.com/morluto/rea) for offline
agent use. Keep [README.md](README.md) focused on installing, updating and
removing the bundle. Leave REA usage to upstream.

## Changing the bundle

- Keep the AppImage self-contained and relocatable. Use the statically
  linked Type 2 runtime. Agent registrations must point to the installed
  AppImage, never its temporary mount.
- Keep browsers, Docker, agent clients and models on the host. Check
  [inventory.json](inventory.json) for the rest of the packaging decisions.
- When changing a dependency, update its URL and hash in
  [sources.json](sources.json) and check the inventory and
  [upstream settings](discovery.json). The [update workflow](.github/workflows/update.yml)
  proposes changes for review.
- Review redistribution terms and upstream modifications in the pull request.
  Keep licenses and notices in the AppImage. Ship matching sources, patches
  and [relinking instructions](packaging/RELINK.md) in `REA-sources.tar`.

## Checking changes

Run `python3 -m unittest discover -s tests` for a quick check. For a bundle
change, use `make fetch` then `make release` on x86-64 Linux with Nix flakes
and Docker. This builds and tests locally. `make repro` checks reproducibility.
Without local Nix, use `scripts/container-build.sh` then `make smoke` and
`make audit`.

[CI](.github/workflows/candidate.yml) and `make smoke` use the same
[offline container tests](scripts/test-image.sh). For launcher changes,
also run setup from the mounted AppImage in a temporary home and verify
that uninstall preserves unrelated agent settings.

## Publishing

A new tag on a commit reachable from `main` triggers the release workflow.
Use `v<REA version>` from `tools.rea.version` in the inventory. Append a
suffix `-<revision>` for another release of the same REA version.
See [the tag check](scripts/check-tag.sh) for the accepted format.
