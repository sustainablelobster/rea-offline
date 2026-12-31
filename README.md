# REA Offline

REA Offline is a self-contained Linux AppImage that bundles [Reverse Engineer Anything](https://github.com/morluto/rea) and its reverse engineering tools for use on offline systems.

## Download

Download both files from the latest release and copy them to the same folder
on your **x86-64 Linux** computer.

- [REA-x86_64.AppImage](https://github.com/sustainablelobster/rea-offline/releases/latest/download/REA-x86_64.AppImage)
- [SHA256SUMS](https://github.com/sustainablelobster/rea-offline/releases/latest/download/SHA256SUMS)

## Install

Open a terminal in that folder. Verify the download, install the AppImage
in `~/Applications` and check the REA version.

```sh
sha256sum -c SHA256SUMS &&
  install -Dm755 REA-x86_64.AppImage "$HOME/Applications/REA-x86_64.AppImage" &&
  "$HOME/Applications/REA-x86_64.AppImage" --version
```

If Linux reports a FUSE error, [run without FUSE](docs/offline-guide.md#run-without-fuse).

## Connect your agent

The AppImage supplies the REA skill and MCP server. You need a coding agent
and model that work offline. Command-line users can skip this step.

```sh
"$HOME/Applications/REA-x86_64.AppImage" setup
```

Select your agent, review the proposed changes and choose **Yes, apply**.
Restart your agent. Keep the AppImage in place because your agent uses its
full path to start REA.

## Documentation

- [Included tools and optional software](docs/offline-guide.md#included-tools)
- [Check your setup](docs/offline-guide.md#check-your-setup) · [Troubleshooting](docs/offline-guide.md#troubleshooting)
- [Update](docs/offline-guide.md#update) · [Uninstall](docs/offline-guide.md#uninstall)
- [Upstream REA documentation](https://github.com/morluto/rea#readme)

## License

The packaging code is licensed under [Apache 2.0](LICENSE). Bundled software
retains its [original licenses and notices](NOTICE).
