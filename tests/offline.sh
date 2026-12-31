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
# These clean bases and the AppDir must work without an npm runner.
for name in npm npx corepack; do
    if PATH="$app/node/bin:$app/bin:$PATH" command -v "$name"; then exit 1; fi
done
for flag in --install-agentenv --install-hopper; do
    if "$cli" setup "$flag" >log 2>&1; then exit 1; fi
    grep -q 'Online installers are unavailable' log
done
test -s "$app/rea/bridge/cutter/rea_bridge.py"
"$app/node/bin/node" -e '
const root = process.argv[1];
for (const name of ["@napi-rs/lzma", "@lydell/node-pty"]) require(root + "/rea/node_modules/" + name);
' "$app"
"$app/node/bin/node" --input-type=module - "$app/rea" <<'JS'
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const root = process.argv[2];
const { fridaBindingReadiness } = await import(pathToFileURL(root + "/dist/frida/FridaBindingReadiness.js"));
const result = await fridaBindingReadiness(root, "npm", process.env);
assert.equal(result.status, "ready", JSON.stringify(result));
console.log("Frida offline import passed");
JS
for tool in 'node/bin/node' 'jdk/bin/java' 'bin/ps' 'bin/prlimit' 'bin/ilspycmd' 'bin/mitmdump' \
    'kuna/kuna' 'bin/adb' 'bin/wakaru' 'bin/yr' 'bin/gdb' 'bin/yara' 'bin/sigrok-cli' \
    'bin/python3' 'bin/unblob' 'bin/binwalk' 'bin/objdump' 'wabt/bin/wasm-validate' 'bin/apktool' 'bin/capinfos' 'bin/tshark'
do
    echo "$tool"
    timeout 90 "$app/$tool" --version > log 2>&1 || { cat log; exit 1; }
    head -1 log
done
"$app/bin/fsck.erofs" -V
"$app/bin/unblob" --show-external-dependencies > deps
cat deps
if grep -q '✗' deps; then exit 1; fi
for name in jefferson ubireader_extract_files ubireader_extract_images; do
    "$app/bin/$name" --help >/dev/null
done
for name in sasquatch sasquatch-v4be; do
    "$app/bin/$name" -version 2>&1 | grep -q 'unsquashfs version'
done
"$app/bin/python3" -c 'import gzip
with gzip.GzipFile("sample.gz", "wb", mtime=0) as out:
    out.write(b"offline fixture")'
# Exercise REA's single-worker reporting path. Binwalk 3.1.0 could otherwise
# exit successfully before the worker delivered its only result.
for pass in 1 2 3 4 5; do
    "$app/bin/binwalk" --quiet --search-all --threads 1 --log "scan-$pass.json" sample.gz
    "$app/bin/python3" -c 'import json, sys
with open(sys.argv[1]) as f:
    report, = json.load(f)
assert any(item["name"] == "gzip" for item in report["Analysis"]["file_map"])' "scan-$pass.json"
done
"$app/bin/unblob" -p 1 -e /tmp/extracted sample.gz
grep -qx 'offline fixture' extracted/sample.gz_extract/sample
"$app/bin/python3" -c 'import ssl, sqlite3, ctypes, elftools'
"$app/rizin/bin/rizin" -v
printf '%s\n' 'class Example { public static int four() { return 4; } }' > Example.java
"$app/jdk/bin/javac" --release 17 Example.java
# Like REA's Ghidra launcher, give Java a writable home. On Ubuntu Java
# can derive user.home from /etc/passwd even when HOME points into /tmp.
JAVA_TOOL_OPTIONS="-Duser.home=$HOME" JAVA_HOME="$app/jdk" PATH="$app/jdk/bin:$app/bin:$PATH" timeout 180 \
    "$app/ghidra/support/analyzeHeadless" /tmp smoke -import /tmp/Example.class -deleteProject \
    >ghidra.log 2>&1 || { cat ghidra.log; exit 1; }
grep 'REPORT: Analysis succeeded' ghidra.log || { cat ghidra.log; exit 1; }
"$app/bin/objdump" -f /bin/true | grep -q 'elf64'
printf '\000asm\001\000\000\000' > empty.wasm
"$app/wabt/bin/wasm-validate" empty.wasm
"$app/wabt/bin/wasm-objdump" -h empty.wasm | grep -q wasm
"$app/wabt/bin/wasm2wat" empty.wasm | grep -q module
"$app/bin/python3" -c 'import struct;open("empty.pcap","wb").write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))'
"$app/bin/capinfos" empty.pcap
"$app/bin/tshark" -n -r empty.pcap
"$cli" inspect-wasm-artifact /tmp/empty.wasm --json > wasm.json
"$cli" inspect-with-objdump /bin/true file_headers --json > headers.json
"$cli" inspect-apktool-client --json > apktool.json
timeout 180 "$cli" setup --client codex --yes --json > setup.json
# Re-register over an existing installation without duplicating entries.
timeout 180 "$cli" setup --client codex --yes --json > setup.json
test -f "$HOME/.agents/skills/reverse-engineer-anything/SKILL.md"
timeout 180 "$cli" doctor --client codex --provider ghidra --provider jadx --provider kuna --skill --json > doctor.json
"$app/node/bin/node" - "$cli" "$app" <<'JS'
const fs = require('node:fs'), assert = require('node:assert/strict');
const [cli, app] = process.argv.slice(2);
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
// The Java server needs an open stdio session until the handshake completes.
const server = require('node:child_process').spawn(app+'/jdk/bin/java',['-jar',app+'/jadx-mcp.jar'],
    {stdio:['pipe','pipe','inherit'], timeout:60000, killSignal:'SIGKILL'});
const lines = require('node:readline').createInterface({input:server.stdout});
let initialized = false;
lines.once('line', line => {
    assert.equal(JSON.parse(line).result.serverInfo.name, 'jadx-headless-mcp');
    initialized = true;
    server.stdin.end();
    server.kill();
});
server.on('close', () => assert.ok(initialized, 'JADX MCP initialization failed'));
server.stdin.write(input);
JS
"$cli" uninstall --json > uninstall.json
grep -q preserve-me "$HOME/.codex/config.toml"
if grep -q 'mcp_servers.rea' "$HOME/.codex/config.toml"; then exit 1; fi
test ! -e "$HOME/.agents/skills/reverse-engineer-anything/SKILL.md"
echo 'Offline checks passed'
