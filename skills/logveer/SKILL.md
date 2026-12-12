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

On large logs (overview shows more than about 200,000 lines or 50 MB), work from the
index, not from the raw files: do not `cat`, `grep`, `sort | uniq -c` or open them
yourself; each pass costs minutes and floods your context. On smaller logs Logveer is a
shortcut, not a replacement: reading and grepping them directly is fine and often needed.
Line numbers in every reply are raw line numbers of the original files.

1. **`overview`** (good_paths, bad_path): sizes, time spans, log kind, comparability,
   suggested app filter, top tags good vs bad. If the logs are whole-device Android logs
   and you know the app, pass `filter: {"apps": ["<package>"]}` to later calls (other
   processes dropped, system reports about the app kept). Use the same filter on every
   call: a new filter means a new index.
2. **`get_clues`** (add `hint: {"description": "<problem report>"}` and `app` if known):
   up to 5 regions of the bad log, best first, each with context and the matching part of
   the good log. Crashes / ANRs / kills come first on Android.
3. **`diff`**: ranked differences, one line each: `#id` template, category (OnlyInBad,
   OnlyInGood = missing from bad, FreqSpike, FreqDrop, NumericDrift), counts good/bad,
   first line. Page 1 also lists the first divergence, slower steps (timing between
   consecutive steps) and order inversions. Use `offset` from `more: offset=N` to page.
   A diff with a filter often shows silent faults (a missing step, a slow step, a changed
   number) that are drowned in the whole-device diff.
4. **`count`** (`query: "text|other text"` or `template_ids`): an instant grep over
   message templates of both sides with per-file counts and first line numbers. Use it to
   test a hypothesis: "is this step missing in bad?", "how often does this retry happen?".
   Numbers and ids are `<*>` in templates, so search for the words.
5. **`get_lines`** (`file: "bad"` or `"good:0"`, `start_line`, `end_line`): read only the
   ranges you need, e.g. 20-40 lines around a difference, and the same flow in the good log
   (`find_similar_segments` finds it when line numbers differ).

Before answering:
- If the problem is about one app and the logs are whole-device, also run `diff` (and
  `get_clues`) with `filter: {"apps": ["<package>"]}`: silent faults (a missing, slower,
  reordered or repeated step, a changed number) usually only show there.
- Check your candidate: read it with `get_lines` and the same flow in the good log. A
  crash or error that the good log has too is not the answer; look for what differs.

Errors present in the good log too are noise; what matters is what is new, missing,
more or less frequent, reordered, slower or numerically different in the bad log.
If a fault is a missing line, point at the bad-log range where it should have appeared.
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

The same views exist on the command line (each run re-reads the files, so prefer MCP for
more than two or three calls on large logs):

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
