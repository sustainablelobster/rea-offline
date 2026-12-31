# REA Offline

**Ask your coding agent how an app works, even if all you have is the compiled file.**

> Use REA to inspect `photos.apk`. When I share a photo, how does the app decide
> whether to resize it? Show me the method that makes that decision and the
> size limit it checks.

[Reverse Engineer Anything (REA)](https://github.com/morluto/rea) lets your agent
inspect local files and show you the evidence behind its answer. **REA Offline**
puts the agent skill, terminal commands and analysis tools like Ghidra, JADX
and Frida in a single executable for Linux. Copy the AppImage to a disconnected
computer and run it. Node.js and Java are included.

**[Download](#download)** · [Install](#install) · [Connect your agent](#connect-your-agent) · [Try the terminal](#try-the-terminal) · [Troubleshooting](docs/offline-guide.md#troubleshooting)

## Download

You need **x86-64 Linux** (`uname -m` prints `x86_64`). The AppImage is about
2.2 GB. We test on Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13.

On a connected computer, choose one download.

- **[Preview build](https://github.com/sustainablelobster/rea-offline/actions/workflows/candidate.yml?query=branch%3Amain)** — Sign in to GitHub and open the newest successful
  run on `main`. Under **Artifacts**, click the name starting with `candidate-`
  and unzip the download. Preview builds expire after seven days.
- **[Release](https://github.com/sustainablelobster/rea-offline/releases)** — When a release is available, open **Assets** and download
  `REA-x86_64.AppImage` and `SHA256SUMS`. For a split release, follow the
  steps below.

<details>
<summary>How to combine a release split into parts</summary>

Download **every** numbered part starting with `REA-x86_64.AppImage.part0000`,
plus `PARTSUMS`, `SHA256SUMS` and `restore.sh` from the same release.
Put them together in a fresh folder on Linux and allow about 4.5 GB for the
parts and the finished image. In that folder, run

```sh
sh restore.sh
```

The script checks each part, creates `REA-x86_64.AppImage` and verifies the
complete file. Only the AppImage and `SHA256SUMS` need to travel with you.

</details>

## Install

Copy `REA-x86_64.AppImage` and `SHA256SUMS` to the same folder on the offline
computer. Open a terminal **in that folder**. These commands verify the copy,
install REA in `~/Applications` for your user and print the version.

```sh
sha256sum -c SHA256SUMS &&
  install -Dm755 REA-x86_64.AppImage "$HOME/Applications/REA-x86_64.AppImage" &&
  "$HOME/Applications/REA-x86_64.AppImage" --version
```

You should see `REA-x86_64.AppImage: OK` and the REA version. If the checksum
fails, copy both files again. If Linux reports a FUSE error,
[extract the AppImage once](docs/offline-guide.md#run-without-fuse).

## Connect your agent

For chat, you need a coding agent and a model that already work offline.
If you don't use an agent, [skip straight to the terminal example](#try-the-terminal).

```sh
"$HOME/Applications/REA-x86_64.AppImage" setup
```

1. Choose your agent, such as Codex, Claude Code or Cursor. Use the arrow
   keys to move, **Space** to toggle a selection and **Enter** to confirm.
2. Review the proposed changes and choose **Yes, apply**. The skill guides
   your agent through an investigation. The local MCP server lets it call
   the analysis tools.
3. Restart your agent, open a new chat and try this prompt.

> Use REA to inspect `/bin/true` without running it. Is it built for x86-64
> or ARM? Quote the file header that tells you.

Look for `elf64-x86-64` in the answer. You can check the evidence yourself
with the command below.

Keep the AppImage in place. Your agent uses its full path to launch REA.

## Try the terminal

This example reads the header of a small program already on your computer.
It works without an agent, a model or the setup wizard.

```sh
"$HOME/Applications/REA-x86_64.AppImage" inspect-with-objdump /bin/true file_headers
```

Find `file format elf64-x86-64` in the output. That identifies a 64-bit ELF
file built for x86-64. Replace `/bin/true` with your own executable to check
its architecture, or run the AppImage with `--help` to explore other commands.

## What else can I ask?

| Give REA | Try asking |
| --- | --- |
| A WebAssembly module | Which functions can JavaScript call, and what arguments do they take? |
| A .NET application | Where does it choose the default folder for exported files? |
| Two versions of a JavaScript bundle | What changed in the way the app rounds prices for display? |
| A saved packet capture | Which requests did my test app make when I opened a document? |

REA analyzes files locally. Your agent controls what it sends to its model.
Use an isolated environment for untrusted files.

## Learn more

- [Included tools and optional software](docs/offline-guide.md#included-tools) · [Supported agents](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/getting-started/installation.md#supported-agents)
- [Check your setup](docs/offline-guide.md#check-your-setup) · [Update](docs/offline-guide.md#update) · [Uninstall](docs/offline-guide.md#uninstall)
- [REA examples and guides](https://rea.tools/guides/) · [Build from source](CONTRIBUTING.md) · [Licenses and notices](REVIEW.md)
