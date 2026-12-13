#!/usr/bin/env bash
# End-to-end check of a built logveer binary, as a user or an agent would run it:
#   scripts/smoke_test.sh <logveer binary> [<logveer-mcp-*.mcpb>]
# Generates sample logs, runs the CLI views twice (the second call goes through the shared
# index on macOS / Linux), talks MCP over stdio (initialize, tools/list, overview,
# get_clues) and, given an MCPB bundle, starts its server for this platform the way the
# bundle's manifest says and lists its tools. Prints PASS / FAIL per check; exits 1 on
# any failure. Works in Git Bash on Windows.
set -uo pipefail
bin=$1
mcpb=${2:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
check() { # name, command...
  local name=$1; shift
  if out=$("$@" 2>&1); then echo "PASS $name"; else echo "FAIL $name"; echo "$out" | tail -20; fails=$((fails + 1)); fi
}
has() { # name, needle, command...
  local name=$1 needle=$2; shift 2
  out=$("$@" 2>&1)
  if printf '%s' "$out" | grep -q -- "$needle"; then echo "PASS $name"; else echo "FAIL $name (no '$needle')"; echo "$out" | tail -20; fails=$((fails + 1)); fi
}
python=$(command -v python3 || command -v python)

has version "logveer " "$bin" version
check sample "$bin" sample --out "$work/s" --size-mb 2
g0=$work/s/good0.log g1=$work/s/good1.log b=$work/s/bad.log
has diff "OnlyInBad\|FreqSpike\|NumericDrift" "$bin" diff --good "$g0" --good "$g1" --bad "$b" --top 5
has clues "Logveer clues" "$bin" clues --good "$g0" --good "$g1" --bad "$b" --hint "requests fail"
has overview "size: small" "$bin" overview --good "$g0" --good "$g1" --bad "$b"
o1=$("$bin" overview --good "$g0" --good "$g1" --bad "$b" 2>&1)
o2=$("$bin" overview --good "$g0" --good "$g1" --bad "$b" 2>&1)
if [ "$o1" = "$o2" ]; then echo "PASS overview-repeat"; else echo "FAIL overview-repeat"; fails=$((fails + 1)); fi
has count "good" "$bin" count --good "$g0" --good "$g1" --bad "$b" --query "error|timeout"
has page "differences" "$bin" page --good "$g0" --good "$g1" --bad "$b" --limit 5
has view "1" "$bin" view "$b" --from 1 --limit 3

# MCP over stdio. Paths in JSON: Windows wants native paths (cygpath when present).
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
G0=$(native "$g0") G1=$(native "$g1") B=$(native "$b")
mcp_session() { # command... ; stdin: requests
  "$@"
}
requests() {
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"overview\",\"arguments\":{\"good_paths\":[\"$G0\",\"$G1\"],\"bad_path\":\"$B\"},\"_meta\":{\"progressToken\":\"p\"}}}" \
    "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"get_clues\",\"arguments\":{\"good_paths\":[\"$G0\",\"$G1\"],\"bad_path\":\"$B\",\"hint\":{\"description\":\"requests fail\"}}}}"
}
mcp_check() { # label, command...
  local label=$1; shift
  requests | "$@" > "$work/mcp.out" 2> "$work/mcp.err"
  if "$python" - "$work/mcp.out" <<'EOF'
import json, sys
msgs = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
by = {m.get("id"): m for m in msgs if "id" in m}
tools = [t["name"] for t in by[2]["result"]["tools"]]
assert {"overview", "get_clues", "diff", "count", "get_lines"} <= set(tools), tools
ov = by[3]["result"]["content"][0]["text"]
assert "size: small" in ov, ov[:300]
assert not by[3]["result"].get("isError"), ov[:300]
cl = by[4]["result"]["content"][0]["text"]
assert "Logveer clues" in cl, cl[:300]
prog = [m for m in msgs if m.get("method") == "notifications/progress"]
print(f"{len(tools)} tools, {len(prog)} progress notes")
EOF
  then echo "PASS $label"; else echo "FAIL $label"; tail -5 "$work/mcp.err"; fails=$((fails + 1)); fi
}
mcp_check mcp "$bin" mcp

if [ -n "$mcpb" ]; then
  mkdir -p "$work/bundle"
  "$python" -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$mcpb" "$work/bundle"
  chmod +x "$work"/bundle/server/* 2>/dev/null || true # zipfile drops modes; a real install keeps them
  case "$(uname -s)" in
    Darwin) plat=darwin ;; Linux) plat=linux ;; *) plat=win32 ;;
  esac
  cmd=$("$python" - "$work/bundle" "$plat" <<'EOF'
import json, os, sys
d, plat = sys.argv[1], sys.argv[2]
c = json.load(open(os.path.join(d, "manifest.json")))["server"]["mcp_config"]
c = {**c, **c.get("platform_overrides", {}).get(plat, {})}
sys.stdout.buffer.write("\n".join([c["command"]] + c.get("args", [])).replace("${__dirname}", d).encode())
EOF
)
  argv=()
  while IFS= read -r a; do argv+=("${a%$'\r'}"); done <<< "$cmd" # Windows Python prints CRLF
  before=$fails
  mcp_check "mcpb-$plat" "${argv[@]}"
  if [ "$fails" -ne "$before" ]; then
    printf 'bundle command:'; printf ' %q' "${argv[@]}"; echo
    ls -la "$work/bundle/server"
  fi
fi

echo "failures: $fails"
[ "$fails" -eq 0 ]
