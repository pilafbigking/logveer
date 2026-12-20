# Logveer quick start

Logveer compares the log of a failing run with one or more logs of runs that worked,
offline, and turns the difference into a few line-numbered clues. It is meant to be
called by an AI coding agent (Claude Code, Cursor, …) through its command line or its
MCP server, so the agent does not have to page through hundreds of megabytes itself.

What it does and does not do, measured (details in [`bench/README.md`](../bench/README.md)):

- On 10 pairs of 300 MB – 2 GB logs, an agent (Claude Sonnet) **with** Logveer found the
  fault as often as without it (8/10 both), at **39% lower cost** (USD 2.12 vs 3.46 in
  total) and **about half the time** (median 275 s vs 557 s).
- On 12 pairs of real Kubernetes CI logs (64–155 MB), using Logveer showed no measurable
  benefit over not using it (9/12 found both, USD 0.26 vs 0.27 per hit, median 43 s vs 40 s).
- On 63 smaller real cases the agent found 55/63 with Logveer and 50/63 without; that gap
  is **not statistically significant** (p ≈ 0.18).
- So: Logveer makes triage of big logs cheaper and faster. It does not find problems the
  model could not find on its own.
- Pasting Logveer's clue pack into a chat *instead of* letting the agent work found much
  less (33/63, 2/10). Let the agent call the tool.

Caveats: one model, one run per case; the large logs are semi-synthetic (real phone
logcat lines, reshuffled and repeated to reach the size).

Everything runs locally. Output sent to the model is redacted by default (IP addresses,
emails, tokens and keys, IMEI/IMSI, MAC addresses, user names in paths).

## Install

One line (macOS, Linux x86_64 / aarch64; checks the release's SHA-256 before installing
into `~/.local/bin`):

```bash
curl -fsSL https://raw.githubusercontent.com/pilafbigking/logveer/main/scripts/install.sh | sh
```

Other ways:

- **From source** (recent stable Rust, 1.88 or newer): `cargo install --path crates/logveer-cli` in a clone of the repository.
- **Prebuilt archives**: the GitHub release page has
  `logveer-<version>-macos-universal.zip`, `-linux-x86_64.tar.gz`, `-linux-aarch64.tar.gz`
  (static, no dependencies), `-windows-x64.zip`, and `SHA256SUMS`.
  - macOS, if you downloaded the zip with a browser: `xattr -d com.apple.quarantine ./logveer` (not notarized yet).
  - Windows: unzip and run `.\logveer.exe version` in PowerShell; if SmartScreen warns, "More info → Run anyway" (not signed yet).

Check it works:

```bash
logveer version
logveer sample --out /tmp/lv && logveer diff --good /tmp/lv/good0.log --good /tmp/lv/good1.log --bad /tmp/lv/bad.log
```

## Hook it into your agent (MCP)

**Claude Desktop and other MCPB clients**: download `logveer-mcp-<version>.mcpb` from the
release page and open it (one file for macOS, Linux and Windows; nothing else to install).

**Claude Code**

```bash
claude mcp add logveer -- logveer mcp                    # this project only
claude mcp add --scope user logveer -- logveer mcp       # every project
```

Or commit a `.mcp.json` at the root of a project so everyone on the team gets it:

```json
{
  "mcpServers": {
    "logveer": { "command": "logveer", "args": ["mcp"] }
  }
}
```

**Cursor**: the same JSON in `~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json`
(one project).

**Codex** (OpenAI): `codex mcp add logveer -- logveer mcp`, then in `~/.codex/config.toml`
raise the call timeout so the first indexing of multi-GB logs is not cut off:

```toml
[mcp_servers.logveer]
command = "logveer"
args = ["mcp"]
tool_timeout_sec = 1800
```

For the skill, copy `skills/logveer/SKILL.md` to `~/.codex/skills/logveer/SKILL.md`.
All Logveer tools are marked read-only, so `codex exec` runs them without asking.

If `logveer` is not on the PATH the agent sees, use the absolute path
(e.g. `/home/you/.local/bin/logveer`).

The server speaks MCP over stdio. Its tools: `overview` (start here: sizes, kind,
comparability, suggested app, first page of differences, and whether the logs are small
enough to read directly), `get_clues` (a few regions with context, within a byte budget),
`diff` (ranked differences, paged), `count` (instant grep over message templates of both
sides), `get_lines` (raw lines by number), `find_similar_segments` (where a range of the
bad log appears in a good one) and `diff_logs` (older JSON form). Every reply is small and
line-numbered. The first call on a pair indexes it (about 10-20 s per GB on SSD) and
reports progress to clients that ask for it; later calls take about a second. Copy
`skills/logveer/SKILL.md` into your agent's skills to teach it the workflow.

The command line works just as well for agents that prefer the shell: `logveer overview`,
`logveer clues`, `logveer page`, `logveer count`, `logveer view`. On macOS and Linux these
share one index through a background `logveer` process (started by the first call, gone
after 15 idle minutes); set `LOGVEER_NO_DAEMON=1` to run everything in the calling process.

## Three typical workflows

### 1. A CI job failed; the previous run was green

Download the logs of the failing run and of one or two green runs of the same job, then
ask the agent:

> The `integration` job failed in run 812 and passed in 809 and 810. Logs are in
> `ci/`. Use logveer to find where 812 differs and tell me the likely cause.

By hand:

```bash
logveer clues --good ci/809.log --good ci/810.log --bad ci/812.log
logveer diff  --good ci/809.log --good ci/810.log --bad ci/812.log --domain ci --top 20
```

CI boilerplate (checkout, cache, dependency install, shell echo) is ranked down, so the
first lines are usually the test or build step that broke.

### 2. An Android app misbehaves on one phone

Record a whole-device logcat (or take a bugreport) of a run that worked and of the one
that failed. Start recording before the app starts, so its process can be found.

```bash
logveer clues --good ok.log --bad bad.log --app com.example.app
logveer diff  --good ok.log --bad bad.log --app auto       # pick the app started in every run
logveer clues --good ok-bugreport.zip --bad bad-bugreport.zip --hint "app closes when opening the camera"
```

Without `--app`, background noise from other apps dominates a whole-device log. Crashes,
ANRs, kills and restarts are listed first in the clues, the target app's on top. Line
numbers always refer to the original files, even after filtering.

### 3. A huge server log, a bad day vs a good day

```bash
logveer view big.log --from 7000000 --limit 20        # raw lines at once (1 GB in ~0.3 s)
logveer diff --good monday.log.gz --bad tuesday.log.gz --progress --top 30
logveer lines --good monday.log.gz --bad tuesday.log.gz --file bad --from 1203311 --limit 40
logveer segments --good monday.log.gz --bad tuesday.log.gz --source bad --lines 1203300:1203340
```

The agent's version of this: call `diff_logs`, then `get_lines` around the top few
differences, instead of `grep`-ing and reading the whole file. That is where the cost and
time saving comes from.

## Command reference

```bash
logveer diff     --good <F>... --bad <F> [--top N] [--mute ID,..] [--hint TEXT] [--domain D] [--json [--all-lines]]
logveer clues    --good <F>... --bad <F> [--hint TEXT] [--time T] [--budget BYTES] [--regions N] [--app PKG|auto] [--json]
logveer export   --good <F>... --bad <F> (--html | --md | --txt) <OUT>
logveer segments --good <F>... --bad <F> --source bad|good:N --lines START:END
logveer lines    --good <F>... --bad <F> --file bad|good:N --from LINE [--limit N]
logveer view     <F> [--from LINE] [--limit N]
logveer overview --good <F>... --bad <F> [--max-bytes N]
logveer page     --good <F>... --bad <F> [--offset N] [--limit N]
logveer count    --good <F>... --bad <F> --query 'TEXT|TEXT'
logveer call     <TOOL> '<JSON arguments>'
logveer redact   [F|-] [--map]
logveer sample   --out <DIR> [--size-mb N]
logveer mcp
```

Files may be plain text, `.gz`, `.zip`, `.tar`, `.tar.gz` / `.tgz`, an Android
bugreport `.zip`, or a directory. `diff`, `segments` and `lines` take `--app`, `--pid`
and `--tag` filters. `logveer help` has the details.

## Feedback

Open an issue on GitHub. Most useful: a pair of your own logs (redacted is fine,
`logveer redact` helps) where Logveer helped or missed, and what you expected.
