#!/bin/sh
# Run as an unprivileged user in a networkless container. Writes only to /tmp.
set -eu
export HOME=/tmp/home
mkdir -p "$HOME/.codex"
cd /tmp
app='/opt/REA Offline'
cli="$app/AppRun"
printf '%s\n' 'model = "preserve-me"' > "$HOME/.codex/config.toml"
"$cli" --version
"$app/node/bin/node" -e '
const root = process.argv[1];
for (const name of ["@napi-rs/lzma", "@lydell/node-pty"]) require(root + "/rea/node_modules/" + name);
' "$app"
for tool in 'node/bin/node' 'jdk/bin/java' 'bin/ps' 'bin/prlimit' 'bin/ilspycmd' 'bin/mitmdump' \
    'kuna/kuna' 'bin/adb' 'bin/wakaru' 'bin/yr' 'bin/gdb' 'bin/yara' 'bin/sigrok-cli' \
    'bin/python3' 'bin/unblob' 'bin/objdump' 'wabt/bin/wasm-validate' 'bin/apktool' 'bin/capinfos' 'bin/tshark'
do
    echo "$tool"
    timeout 90 "$app/$tool" --version > log 2>&1 || { cat log; exit 1; }
    head -1 log
done
"$app/bin/python3" -c 'import ssl, sqlite3, ctypes'
"$app/rizin/bin/rizin" -v
JAVA_HOME="$app/jdk" PATH="$app/jdk/bin:$PATH" "$app/jadx/bin/jadx" --version
"$app/bin/dconf" help >/dev/null
"$app/bin/xprop" -version 2>&1 | grep -q 'unable to open display'
"$app/bin/objdump" -f /bin/true | grep -q 'elf64'
printf '\000asm\001\000\000\000' > empty.wasm
"$app/wabt/bin/wasm-validate" empty.wasm
"$app/wabt/bin/wasm2wat" empty.wasm | grep -q module
"$app/bin/python3" -c 'import struct;open("empty.pcap","wb").write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))'
"$app/bin/capinfos" empty.pcap
"$app/bin/tshark" -n -r empty.pcap
"$cli" inspect-wasm-artifact /tmp/empty.wasm --json > wasm.json
"$cli" inspect-with-objdump /bin/true file_headers --json > headers.json
"$cli" inspect-apktool-client --json > apktool.json
timeout 180 "$cli" setup --client codex --yes --json > setup.json
test -f "$HOME/.agents/skills/reverse-engineer-anything/SKILL.md"
timeout 180 "$cli" doctor --client codex --provider ghidra --provider jadx --provider kuna --skill --json > doctor.json
"$app/node/bin/node" - "$cli" <<'JS'
const fs = require('node:fs'), assert = require('node:assert/strict');
const cli = process.argv[2];
assert.equal(require('./setup.json').status, 'ready');
assert.equal(require('./doctor.json').healthy, true);
const config = fs.readFileSync(process.env.HOME+'/.codex/config.toml', 'utf8');
assert.ok(config.includes('command = "' + cli + '"'));
assert.ok(!config.includes('.mount_'));
const input = JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{
  protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"smoke",version:"1"}
}})+'\n';
const response = require('node:child_process').execFileSync(cli,['mcp'],{input,timeout:90000});
assert.equal(JSON.parse(response).result.serverInfo.name, 'rea');
JS
"$cli" uninstall --json > uninstall.json
grep -q preserve-me "$HOME/.codex/config.toml"
if grep -q 'mcp_servers.rea' "$HOME/.codex/config.toml"; then exit 1; fi
test ! -e "$HOME/.agents/skills/reverse-engineer-anything/SKILL.md"
echo 'Offline checks passed'
