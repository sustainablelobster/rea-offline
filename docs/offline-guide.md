# Using REA offline

[Download and install](../README.md#download) · [Check your setup](#check-your-setup) · [Troubleshooting](#troubleshooting) · [Update](#update) · [Uninstall](#uninstall)

See the [list of supported agents](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/getting-started/installation.md#supported-agents) for client names.

The commands below use the AppImage installed in `~/Applications`. If you
[extracted it](#run-without-fuse), use the extracted `AppRun` in its place.

## Check your setup

The setup wizard registers REA with the selected agents for your user
account. The skill tells the agent how to use REA. The Model Context
Protocol (MCP) connection lets the agent run the tools on your computer.

After running `setup`, look for your agent under **Agents that can use REA**.
Restart the agent so it reads the new configuration.

To check Codex, the REA skill and Ghidra together, run

```sh
cd "$HOME/Applications"
./REA-x86_64.AppImage doctor --client codex --skill --provider ghidra --filter-output healthy --json
```

A result of `true` means those checks passed. If you see `false`, remove
`--filter-output healthy` to see which check failed. Use `claude_code`
for Claude Code, `cursor` for Cursor or another
[supported client ID](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/getting-started/installation.md#supported-agents).
For Android work, replace `ghidra` with `jadx`.

### Connect an agent manually

If the wizard doesn't list your agent, check whether it can launch a local
MCP server over standard input and output. Add a
server named `rea` in the agent's settings. Use the full path to the
AppImage as the command and `mcp` as its only argument.

For clients that use an `mcpServers` JSON object, merge this entry into
your configuration and replace `alex` with your Linux username.

```json
{
  "mcpServers": {
    "rea": {
      "command": "/home/alex/Applications/REA-x86_64.AppImage",
      "args": ["mcp"]
    }
  }
}
```

Restart the client. It starts the server when needed. Running `mcp` yourself
in a terminal can look idle because it waits for the agent's messages.
Manual registration connects the tools. Use the setup wizard if you also
want it to install the skill.

## Included tools

| What you're working with | Tools REA can use locally |
| --- | --- |
| Native programs and libraries | Headless Ghidra, Kuna, Rizin, GDB, GNU objdump, YARA and YARA-X |
| Android packages | Headless JADX, Apktool and adb |
| .NET assemblies | ILSpyCmd and the .NET runtime |
| WebAssembly and JavaScript | WABT and Wakaru |
| Running applications | Frida's Linux x86-64 Node.js binding |
| Network and device recordings | TShark, capinfos, mitmdump and sigrok-cli |
| Firmware and filesystems | Binwalk, Unblob, debugfs and pyelftools |

The AppImage also carries REA's CLI, skill and MCP server, Node.js, Java
and Python. REA selects the tools for each task. You can explore commands
with `./REA-x86_64.AppImage --help` and request machine-readable output
by adding `--json` to an analysis command.

### Optional integrations

You can use the bundled tools without installing a browser, Docker or a
commercial disassembler. The following features use software you supply.
Set any overrides in the environment that launches REA or your agent.

- **Live browser or Electron sessions** use `REA_BROWSER_EXECUTABLE` or
  `REA_ELECTRON_EXECUTABLE`. Inspecting a saved JavaScript bundle works offline.
- **Cutter** uses the included
  [bridge plugin](https://github.com/morluto/rea/blob/rea-agents-7.2.0/docs/reverse-engineering-tools.md#cutter-bridge).
  After extraction, find it at `squashfs-root/rea/bridge/cutter/rea_bridge.py`.
- **IDA, Hopper, Binary Ninja and JEB** require your own installations or
  services. IDA also needs a compatible MCP bridge.
- **Desktop environment builds** use your AgentEnv installation, Docker
  client, daemon, local images and runtime archive. The relevant settings
  are `REA_AGENT_ENV_COMMAND`, `REA_DOCKER_COMMAND` and
  `REA_BUILD_COMPUTER_REA_ARCHIVE`. Desktop integration can also use host
  xprop and dconf through `REA_XPROP_COMMAND` and `REA_DCONF_COMMAND`.
- **pwntools, pwndbg and Unicorn** use separate host environments. See the
  [compatibility notes](../REVIEW.md#optional-integration-review-for-rea-720).

To enable the included NativeAOT extension for a compatible Ghidra input,
set `REA_OFFLINE_NATIVEAOT=1`. To select YARA-X, set `REA_YARA_COMMAND` to
the absolute path of `squashfs-root/bin/yr` after extraction.

## Troubleshooting

### Run without FUSE

If Linux cannot mount the AppImage, extract it once to a **new, empty**
directory on a drive that allows programs to run. Allow about 2.5 GB of
additional space. The command below stops if the directory already exists.

```sh
cd "$HOME/Applications" &&
  mkdir rea-extracted &&
  cd rea-extracted &&
  ../REA-x86_64.AppImage --appimage-extract > /dev/null &&
  ./squashfs-root/AppRun --version
```

Keep the extracted directory in place. To connect an agent, run

```sh
"$HOME/Applications/rea-extracted/squashfs-root/AppRun" setup
```

For terminal use, pass the same commands to `AppRun` as to the AppImage.
The AppImage's `--appimage-extract-and-run` option is also available for
a single command, but extracts several gigabytes each time.

### The checksum fails

Download the AppImage and `SHA256SUMS` from the [same release](https://github.com/sustainablelobster/rea-offline/releases/latest).
Keep both original filenames. Copy the two files to a clean folder on the
offline computer and run `sha256sum -c SHA256SUMS` there. Install only after
you see `REA-x86_64.AppImage: OK`.

### My agent cannot find REA

Check that you started a new agent session after setup. If you moved the
AppImage, run `setup` from its new permanent path and select the same agent.
Use `setup --client codex --dry-run` to preview which files would change
for Codex. The wizard needs an interactive terminal. Use `setup --accessible`
for a sequence of yes/no prompts.

### A tool is missing or doctor reports a problem

A general `doctor` check can report missing optional applications. Run the
[check for your agent and provider](#check-your-setup) first. A path you
set explicitly takes priority over the bundled tool. Clear any stale
overrides and restart your agent. Hardware access, external services and
OS permissions still apply. Unblob also needs a kernel compatible with its
Landlock sandbox.

## Update

Close any sessions using REA. [Download and verify the new image](../README.md#download)
and replace the old one at the **same path**. Run `setup` again and restart
your agent. The launcher disables online updates and automatic Hopper and
AgentEnv installation.

For an extracted installation, extract the new version into a fresh folder
first. Stop the old sessions, move the old directory aside and put the new
one at the original path. Run the new `AppRun setup` before removing the
old directory.

## Uninstall

Close the agent, then run the same launcher you used for setup.

```sh
"$HOME/Applications/REA-x86_64.AppImage" uninstall
```

For an extracted installation, run
`"$HOME/Applications/rea-extracted/squashfs-root/AppRun" uninstall`.
This removes REA-managed registrations and skill files. Add `--purge-data`
if you also want to remove REA caches and state. Remove any manual server
entry yourself, then delete the AppImage or extracted directory.
