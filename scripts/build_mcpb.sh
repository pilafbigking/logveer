#!/usr/bin/env bash
# Build the MCP bundle (MCPB) from the release archives:
#   scripts/build_mcpb.sh <assets dir> [out dir]
#     <assets dir> holds logveer-<ver>-macos-universal.zip, logveer-<ver>-linux-{x86_64,aarch64}.tar.gz
#     and logveer-<ver>-windows-x64.zip (the release workflow's artifacts).
#   -> <out dir>/logveer-mcp-<ver>.mcpb (default out dir: <assets dir>) and its SHA-256.
#
# One bundle for all platforms: macOS universal binary, Linux x86_64 + aarch64 (picked by a
# small sh launcher), Windows x64. The tool list in manifest.json comes from the Linux
# x86_64 binary's own `tools/list`, so it cannot drift from the server; on a non-Linux
# machine the macOS binary is asked instead. Needs node (npx) for `@anthropic-ai/mcpb`.
set -euo pipefail
assets=$(cd "$1" && pwd)
out=$(mkdir -p "${2:-$1}" && cd "${2:-$1}" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
MCPB_VERSION=2.1.2

mac=$(ls "$assets"/logveer-*-macos-universal.zip)
ver=$(basename "$mac" | sed -E 's/^logveer-(.*)-macos-universal\.zip$/\1/')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
b=$work/bundle
mkdir -p "$b/server" "$work/x"

unzip -q "$mac" -d "$work/x/mac"
cp "$work"/x/mac/*/logveer "$b/server/logveer-macos"
for arch in x86_64 aarch64; do
  mkdir -p "$work/x/$arch"
  tar -xzf "$assets/logveer-$ver-linux-$arch.tar.gz" -C "$work/x/$arch"
  cp "$work"/x/$arch/*/logveer "$b/server/logveer-linux-$arch"
done
# Windows PowerShell writes backslash paths; unzip warns (exit 1) but extracts.
unzip -q "$assets/logveer-$ver-windows-x64.zip" -d "$work/x/win" || [ $? -eq 1 ]
cp "$(find "$work/x/win" -name logveer.exe | head -1)" "$b/server/logveer.exe"
chmod 755 "$b"/server/logveer-*
cat > "$b/server/logveer-linux.sh" <<'EOF'
#!/bin/sh
# Starts the Linux binary for this machine's architecture.
d=$(dirname "$0")
case "$(uname -m)" in
  aarch64 | arm64) exec "$d/logveer-linux-aarch64" "$@" ;;
  *) exec "$d/logveer-linux-x86_64" "$@" ;;
esac
EOF
chmod 755 "$b/server/logveer-linux.sh"
cp "$root/LICENSE" "$root/NOTICE" "$b/"

probe=$b/server/logveer-linux-x86_64
[ "$(uname -s)" = Linux ] || probe=$b/server/logveer-macos
tools=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"build","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | "$probe" mcp | tail -1)

TOOLS="$tools" VER="$ver" python3 - "$b/manifest.json" <<'EOF'
import json, os, sys
tools = json.loads(os.environ["TOOLS"])["result"]["tools"]
first = lambda d: d.split(". ")[0].rstrip(".") + "."
url = "https://github.com/pilafbigking/logveer"
m = {
    "manifest_version": "0.3",
    "name": "logveer",
    "display_name": "Logveer",
    "version": os.environ["VER"],
    "description": "Compare a failing log with logs from good runs, offline: small, line-numbered, redacted answers so AI agents triage large logs cheaper and faster.",
    "long_description": "Logveer indexes good and bad logs once (message templates, counts, timestamps, tags) and answers small, budgeted questions: an overview, ranked differences, template counts good vs bad, clue regions and exact line ranges. Built for logs of hundreds of MB to several GB (Android logcat and bugreports, CI output, server logs, syslog, dmesg). Everything runs locally and nothing is uploaded; replies are redacted by default.",
    "author": {"name": "Logveer contributors", "url": url},
    "repository": {"type": "git", "url": url},
    "homepage": url,
    "documentation": url + "/blob/main/docs/QUICKSTART.md",
    "support": url + "/issues",
    "license": "Apache-2.0",
    "keywords": ["logs", "diff", "logcat", "bugreport", "triage", "debugging"],
    "server": {
        "type": "binary",
        "entry_point": "server/logveer-macos",
        "mcp_config": {
            "command": "${__dirname}/server/logveer-macos",
            "args": ["mcp"],
            "platform_overrides": {
                "win32": {"command": "${__dirname}/server/logveer.exe", "args": ["mcp"]},
                "linux": {"command": "/bin/sh", "args": ["${__dirname}/server/logveer-linux.sh", "mcp"]},
            },
        },
    },
    "tools": [{"name": t["name"], "description": first(t.get("description", ""))} for t in tools],
    "compatibility": {"platforms": ["darwin", "win32", "linux"]},
}
json.dump(m, open(sys.argv[1], "w"), indent=2)
open(sys.argv[1], "a").write("\n")
EOF

npx -y "@anthropic-ai/mcpb@$MCPB_VERSION" validate "$b/manifest.json"
file=$out/logveer-mcp-$ver.mcpb
rm -f "$file"
npx -y "@anthropic-ai/mcpb@$MCPB_VERSION" pack "$b" "$file" >/dev/null
if command -v sha256sum >/dev/null; then sha256sum "$file"; else shasum -a 256 "$file"; fi
