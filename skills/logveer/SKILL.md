---
name: logveer
description: Compare a failing run's log with logs from good runs, offline, without reading the whole files. Use when debugging from logs that are large (tens of MB to GB: Android logcat / bugreport, CI output, server, syslog, dmesg) and a log from a working run exists, or when one big failing log has to be triaged. Gives a file overview, ranked differences, template counts good vs bad and exact line ranges, each call small and line-numbered.
---

# Logveer: large-log triage by comparison

Logveer indexes the logs once (message templates, counts, timestamps, tags) and answers
small, budgeted questions about them. The MCP server keeps the index in memory, so only
the first call on a pair is slow (about a minute per GB on a slow disk; seconds on SSD);
every later call returns in about a second and a few KB.

<!-- agent -->
## How to use it

First decide the mode. If you have a shell, check the sizes yourself (`ls -l`, `wc -l`):
**small** means every file is at most 200,000 lines and 50 MB, anything bigger is **large**.
Without a shell, call **`overview`** (good_paths, bad_path): its `size:` line says which.
Line numbers in every reply are raw line numbers of the original files.

### Small logs

Reading these directly is cheap, and the raw files are the ground truth. Logveer points;
you do the analysis. Skip `overview`:

1. Call **`get_clues`** once, with `hint: {"description": "<problem report>"}` and `app`
   if known: a few regions of the bad log where it departs from the good one, with context.
2. Read and grep both raw files yourself around those regions and beyond, write small
   scripts if useful, and compare the flow step by step. A fault may be in none of
   Logveer's views, e.g. two adjacent single lines swapped, or one number that changed.
3. Use `count` / `diff` only to cross-check a hypothesis.

### Large logs

Call **`overview`** first: sizes, time spans, log kind, comparability, the suggested app
filter, top tags and page 1 of the ranked differences. Then work from the index, not from
the raw files: do not `cat`, `grep`, `sort | uniq -c` or open them yourself; each pass
costs minutes and floods your context. The first call indexes the logs (about 10-20 s per
GB on SSD, longer on slow disks); later calls take about a second.

1. If `overview` prints a `suggested app:` line, use that app by default, even when the
   problem report does not name it (a report about "the app" usually means the one started
   in every run): pass `filter: {"apps": ["<package>"]}` to every later call and the same
   package as `app` to `get_clues`. Other processes are dropped, system reports about the
   app kept. Use the same filter on every call: a new filter means a new index. Drop the
   filter only if the report is clearly about another process or the system as a whole.
2. **`get_clues`** (with `hint` and `app`): up to 5 regions of the bad log, best first, each
   with context and the matching part of the good log. Crashes / ANRs / kills come first.
3. **`diff`**: more ranked differences, one line each: `#id` template, category (OnlyInBad,
   OnlyInGood = missing from bad, FreqSpike, FreqDrop, NumericDrift), counts good/bad,
   first line. Page with `offset`. With an app filter it often shows silent faults (a
   missing, slower, reordered or repeated step, a changed number) that are drowned in the
   whole-device diff, so run it filtered too when the problem is about one app.
4. **`count`** (`query: "text|other text"` or `template_ids`): an instant grep over message
   templates of both sides with per-file counts and first line numbers, to test a
   hypothesis ("is this step missing in bad?"). Numbers and ids are `<*>`: search for words.
5. **`get_lines`** (`file: "bad"` or `"good:0"`, `start_line`, `end_line`): read only the
   ranges you need, and the same flow in the good log (`find_similar_segments` finds it).

### Before answering (both modes)

Read your candidate and the same flow in the good log. Errors present in the good log too
are noise; what matters is what is new, missing, more or less frequent, reordered, slower
or numerically different in the bad log. If a fault is a missing line, point at the
bad-log range where it should have appeared.
<!-- /agent -->

## Install

```bash
cargo install --git https://github.com/pilafbigking/logveer logveer-cli
```

or download a prebuilt `logveer` binary and put it on `PATH`.

### Claude Code

```bash
claude mcp add logveer -- logveer mcp
```

The first call on a GB-sized pair can take a few minutes on a slow disk; raise the tool
timeout if your client cuts it off, e.g. `MCP_TOOL_TIMEOUT=1800000 claude`.

### Other MCP clients (Cursor, Codex, ...)

```json
{"mcpServers": {"logveer": {"command": "logveer", "args": ["mcp"]}}}
```

### Without MCP

The same views exist on the command line. On macOS and Linux they share one index through
a background `logveer` process (started by the first call, gone after 15 idle minutes), so
only the first call on a pair is slow:

```bash
logveer overview --good good.log --bad bad.log
logveer clues --good good.log --bad bad.log --hint "app closes after login" --app com.example.app
logveer page --good good.log --bad bad.log --app com.example.app --offset 0 --limit 15
logveer count --good good.log --bad bad.log --query "login|token" --lines 5
logveer view bad.log --from 120345 --limit 40
logveer call get_lines '{"good_paths":["/abs/good.log"],"bad_path":"/abs/bad.log","start_line":120345,"end_line":120385}'
```

Replies are redacted (IPs, emails, tokens, device ids, user names) unless `redact: false`
/ `--no-redact`. Everything runs locally; nothing is uploaded.
