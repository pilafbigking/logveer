# Logveer

Logveer compares the log of a failing run with logs of runs that worked and turns the
difference into a few line-numbered clues. It is a command line and an MCP server for AI
coding agents (Claude Code, Cursor, …): instead of `grep`-ing and reading hundreds of
megabytes, the agent asks Logveer where the bad run diverges and reads only those lines.

- **Measured effect** ([`bench/README.md`](bench/README.md), "真实大模型 A/B"): on 10 pairs
  of 300 MB – 2 GB semi-synthetic logs, Claude Sonnet with Logveer found the fault as often
  as without it (8/10 both with CLI at 39% lower cost and about half the time; 10/10 with
  MCP v4 at USD 0.17/hit vs 8/10 at USD 0.43/hit without). On 63 smaller real cases: 55/63
  with vs 50/63 without, not statistically significant. On 12 pairs of real Kubernetes CI
  logs (64–155 MB), there was no measurable benefit over not using Logveer (9/12 both,
  USD 0.26 vs 0.27/hit, median 43 s vs 40 s). Logveer makes large-log triage cheaper and
  faster when grep is slow or insufficient; it does not find what the model could not.
- **Local and redacted**: nothing leaves your machine unless your agent sends it; what the
  tools return is redacted by default.
- **Inputs**: plain text, `.gz`, `.zip`, `.tar.*`, directories, Android logcat and
  bugreports, CI logs, server logs. Opens a 1.1 GB file for reading in ~0.3 s.
- **Open source**, Apache-2.0, no size, count or feature limits.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/pilafbigking/logveer/main/scripts/install.sh | sh
# or, from a clone:
cargo install --path crates/logveer-cli
```

## Use with an agent

```bash
claude mcp add logveer -- logveer mcp
```

Claude Desktop: open `logveer-mcp-<version>.mcpb` from the release page (one file for
macOS, Linux and Windows). For best results also give the agent
[`skills/logveer/SKILL.md`](skills/logveer/SKILL.md).

Cursor: add `{"mcpServers": {"logveer": {"command": "logveer", "args": ["mcp"]}}}` to
`~/.cursor/mcp.json`. Codex: `codex mcp add logveer -- logveer mcp`. Then ask, e.g. "the nightly job failed in `bad.log`, `ok.log` is
last night's green run; use logveer to find what changed".

Or on the command line:

```bash
logveer clues --good ok.log --bad failed.log            # a few regions, ready for an AI prompt
logveer diff  --good ok1.log --good ok2.log --bad failed.log --top 20
logveer diff  --good ok.log --bad bad.log --app auto    # Android whole-device logcat
```

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for Cursor / project config, three typical
workflows and the command reference. Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md).
The rest of the project documentation (`README.md`, `SPEC.md`, `AGENTS.md`, `bench/`) is
in Chinese.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
