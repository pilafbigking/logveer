<div align="center">

<img src="docs/assets/banner.svg" alt="Logveer — Semantic log diff CLI and MCP server for AI agents" width="100%"/>

<p>
  <a href="https://github.com/pilafbigking/logveer/releases"><img src="https://img.shields.io/github/v/release/pilafbigking/logveer?style=flat-square&color=f97316" alt="Release"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License"/></a>
  <a href="https://github.com/pilafbigking/homebrew-tap"><img src="https://img.shields.io/badge/homebrew-pilafbigking%2Ftap-fbbf24?style=flat-square" alt="Homebrew"/></a>
  <a href="https://registry.modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP_Registry-io.github.pilafbigking%2Flogveer-10b981?style=flat-square" alt="MCP Registry"/></a>
  <a href="https://github.com/pilafbigking/logveer/actions/workflows/smoke.yml"><img src="https://github.com/pilafbigking/logveer/actions/workflows/smoke.yml/badge.svg" alt="Smoke"/></a>
</p>

<p>
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="#install">Install</a> ·
  <a href="#use-with-ai-agents-mcp">MCP Setup</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#cli-usage">CLI Usage</a> ·
  <a href="docs/QUICKSTART.md">Quick Start</a>
</p>

</div>

Logveer compares the log of a failing run against one or more passing runs—offline, in Rust—and turns hundreds of megabytes or gigabytes into small, line-numbered, redacted clues for AI agents (`Claude Code`, `Claude Desktop`, `Cursor`, `Codex`) and engineers.

<p align="center">
  <img src="docs/assets/terminal-demo.svg" alt="Logveer semantic diff terminal demo" width="100%"/>
</p>

---

## Why Logveer? (and When Not to Use It)

| Where Logveer helps | Where plain `grep` is enough |
| :--- | :--- |
| **300 MB – 2 GB logs**: cuts LLM cost by **40–60%** and triage time by **50–77%** (MCP v4: **10/10** found at **\$0.17/hit** vs **8/10** at **\$0.43/hit** without). | **Small logs (< 50 MB / < 200k lines)**: agents can read or `grep` raw files directly; use Logveer only as a pointer. |
| **Silent & non-keyword faults**: missing callbacks, latency regressions (`20 ms -> 4000 ms`), and numeric drifts (`rssi: -49.9 -> -76.7`) that never print `ERROR`. | **100 MB keyword-rich CI logs**: on 12 real Kubernetes CI pairs (64–155 MB), Logveer showed no measurable benefit over plain `grep` (**9/12** both, **\$0.26 vs \$0.27/hit**). |
| **Shell-less MCP clients (Claude Desktop)**: opens `.gz`, `.zip`, `.tar.*`, and Android `bugreport.zip` natively without needing shell tools. | **Cross-device silent faults**: comparing two completely different phone chipsets/ROMs remains noisy (2% shared templates). |
| **Local & redacted by default**: nothing leaves your machine; IPs, emails, tokens, keys, IMEI/IMSI, MACs, and user home paths are scrubbed before reaching the model. | |

---

## How It Works

```mermaid
flowchart LR
    A["Good & Bad Logs<br/>(.log, .gz, .zip, bugreport)"] --> B["Streaming Indexer<br/>& Drain Clustering"]
    B --> C["Semantic Diff Engine<br/>(OnlyInBad, Drift, Stalls, Divergence)"]
    C --> D["Local Reversible Redactor<br/>(IP, Email, Keys, Paths)"]
    D --> E["Budgeted Replies<br/>(MCP Tools / CLI with Line Numbers)"]
```

- **Index once, query in < 1 s**: MCP keeps the last 2 analyses in memory; the CLI shares indexes via a local background daemon (`15m` idle timeout on macOS/Linux).
- **Large vs. small threshold**: if any input exceeds **200,000 lines or 50 MB**, `overview` advises the agent to query strictly through tools instead of reading raw files.

---

## Install

### Homebrew (macOS / Linux)

```bash
brew install pilafbigking/tap/logveer
```

### Claude Desktop (`.mcpb` bundle)

Download `logveer-mcp-<version>.mcpb` from [GitHub Releases](https://github.com/pilafbigking/logveer/releases) and double-click to install. One bundle covers macOS, Linux (`x86_64` / `aarch64`), and Windows (`x64`).

### Shell Script / Cargo / Windows

```bash
# macOS / Linux prebuilt binary (verifies SHA-256)
curl -fsSL https://raw.githubusercontent.com/pilafbigking/logveer/main/scripts/install.sh | sh

# From source (Rust 2024 edition)
cargo install --path crates/logveer-cli
```

Windows prebuilt `.zip` archives are attached to every [Release](https://github.com/pilafbigking/logveer/releases).

---

## Use with AI Agents (MCP)

```bash
# Claude Code
claude mcp add logveer -- logveer mcp

# Codex CLI
codex mcp add logveer -- logveer mcp
```

For **Cursor**, add to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "logveer": { "command": "logveer", "args": ["mcp"] }
  }
}
```

Pair with [`skills/logveer/SKILL.md`](skills/logveer/SKILL.md) for best results. All MCP tools are marked read-only and redact sensitive values by default (`redact: false` disables).

| MCP Tool | CLI Equivalent | Purpose |
| :--- | :--- | :--- |
| `overview` | `logveer overview` | File stats, comparability, suggested `--app`/`--domain`, scale hint, and page 1 diffs |
| `get_clues` | `logveer clues` | Up to 5 ranked regions with surrounding context and matching healthy snippets |
| `diff` | `logveer page` | Paginated semantic differences (`OnlyInBad`, `NumericDrift`, `slower steps`) |
| `count` | `logveer count` | Template-level grep across all good/bad files with line numbers |
| `get_lines` | `logveer lines` / `view` | Read exact raw line ranges (multi-line stack traces grouped as one entry) |
| `find_similar_segments` | `logveer segments` | Locate the closest matching sequence in another log |

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.svg" alt="Logveer benchmark summary" width="100%"/>
</p>

| Dataset | Without Logveer | With Logveer (CLI) | With Logveer (MCP) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Large logs** (300 MB–2 GB, 10 pairs) | 8/10 · \$0.43/hit · 557 s | 8/10 · \$0.27/hit (−39%) · 275 s | **10/10** · **\$0.17/hit** · **130 s** | Semi-synthetic phone logcat; Claude Sonnet A/B |
| **Mid logs** (20–100 MB, 6 pairs) | 4/6 · \$0.33/hit · 39 s | — | **6/6** · **\$0.20/hit** · **29 s** | Semi-synthetic phone logcat |
| **Real Kubernetes CI** (64–155 MB, 12 pairs) | 9/12 · \$0.27/hit · 40 s | — | 9/12 · \$0.26/hit · 43 s | No measurable benefit (concurrent e2e noise; `grep` is fast) |
| **Smaller real cases** (63 cases) | 50/63 (79%) | 55/63 (87%, p ≈ 0.18) | — | Not statistically significant; gains concentrated in bugreports |
| **CiDiff benchmark** (100 labeled pairs) | CiDiff F1 0.55 · Top-1 6% | **F1 0.542 · Top-1/5/10: 91/97/97%** | — | Median runtime **14 ms** vs LogJuicer 38 ms |

Full methodology, hardware details, and limitations: [`bench/README.md`](bench/README.md).

---

## CLI Usage

```bash
# Generate synthetic logs with injected faults (TLS error, retry storm, RSSI drift, DNS stall)
logveer sample --out /tmp/lv --size-mb 10

# Diff a failing log against healthy baselines (supports .gz, .zip, .tar.*, bugreport.zip)
logveer diff --good /tmp/lv/good0.log --good /tmp/lv/good1.log --bad /tmp/lv/bad.log

# Whole-device Android logcat: isolate one app by process lifetime + system crash/ANR/DNS reports
logveer diff --good g0.log --good g1.log --bad bad.log --app auto
```

<details>
<summary>More CLI commands (clues, segment matching, HTML export, fast raw view, redaction)</summary>

```bash
# Compact clue pack ready for an AI prompt
logveer clues --good ok.log --bad failed.log --hint "checkout timeout"

# Find where a bad log slice corresponds in the good log
logveer segments --good ok.log --bad failed.log --source bad --lines 1200:1240

# Export a redacted, single-file interactive HTML diff report
logveer export --html report.html --good ok.log --bad failed.log --app auto

# Instant raw line viewer (~0.3 s / 7 MB on 1.1 GB file, no clustering)
logveer view huge.log --from 7000000 --limit 20

# Standalone local redactor (IPs, emails, keys, IMEI/IMSI, MACs, user paths)
logveer redact app.log --map
```

</details>

---

## Documentation & License

- [Quick Start & Client Configuration](docs/QUICKSTART.md)
- [Chinese README (简体中文)](README.zh-CN.md)
- [Product Spec (`SPEC.md`)](SPEC.md) · [Developer Conventions (`AGENTS.md`)](AGENTS.md) · [Benchmarks (`bench/README.md`)](bench/README.md)
- [Contributing](CONTRIBUTING.md)

Licensed under [Apache-2.0](LICENSE) (see [NOTICE](NOTICE)). No file size, file count, or feature limits.
