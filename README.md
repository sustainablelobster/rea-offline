# REA Offline

REA Offline packages [Reverse Engineer Anything](https://github.com/morluto/rea)
and its tools in a single AppImage for offline use on x86-64 Linux.

## Set up your agent

Download [REA-x86_64.AppImage](https://github.com/sustainablelobster/rea-offline/releases/latest/download/REA-x86_64.AppImage)
and [SHA256SUMS](https://github.com/sustainablelobster/rea-offline/releases/latest/download/SHA256SUMS).
Copy both files to the same folder on your offline computer. In that folder,
run these commands to verify the download, install the AppImage and start setup.

```sh
sha256sum -c SHA256SUMS &&
  install -D REA-x86_64.AppImage "$HOME/Applications/REA-x86_64.AppImage" &&
  "$HOME/Applications/REA-x86_64.AppImage" setup
```

Select your agent, review the changes and confirm. Restart your agent to
load the REA skill and MCP server. Leave the AppImage in `~/Applications`
because your agent starts REA from that path.

**Update** by repeating the steps above with the latest download.

**Uninstall** by running `~/Applications/REA-x86_64.AppImage uninstall`
before deleting the AppImage.

## License

The packaging code uses [Apache 2.0](LICENSE). Bundled software retains
its [original licenses and notices](NOTICE).
