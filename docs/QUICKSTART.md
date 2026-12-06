# LogFork quick start / 快速上手

LogFork compares the log of a failing run with logs of runs that worked, offline, and tells you where they start to differ.
LogFork 离线对比"失败那次"和"正常几次"的日志，告诉你从哪里开始不一样。

This is an early trial build (command line + MCP). / 这是早期试用版（命令行 + MCP）。

## Install / 安装

- **macOS** (Apple Silicon and Intel): unzip, then
  ```bash
  xattr -d com.apple.quarantine ./logfork   # the build is not notarized yet / 尚未公证
  ./logfork version
  ```
- **Windows** (x64): unzip, then in PowerShell `.\logfork.exe version`. If SmartScreen warns, choose "More info → Run anyway" (not signed yet / 尚未签名).

## Use / 用法

```bash
# 1–N good runs vs the bad run; .gz / .zip work too
logfork diff --good ok1.log --good ok2.log --bad failed.log

# Android whole-device logcat: compare only the app under test
logfork diff --good ok1.log --good ok2.log --bad failed.log --app auto      # or --app com.example.app
logfork diff ... --tag OkHttp,NetworkMonitor                              # or by tag / --pid

# machine-readable, HTML report
logfork diff ... --json
logfork export --good ok1.log --bad failed.log --html report.html

# the same region in another file, raw lines, local redaction
logfork segments --good ok1.log --bad failed.log --source bad --lines 1200:1240
logfork lines --good ok1.log --bad failed.log --file bad --from 1200 --limit 30
logfork redact failed.log > failed.redacted.log

# try it without your own logs
logfork sample --out demo && logfork diff --good demo/good0.log --good demo/good1.log --bad demo/bad.log
```

Line numbers always refer to the original files. / 行号始终是原文件的行号。

## With Claude Code / Cursor (MCP)

```bash
claude mcp add logfork -- /absolute/path/to/logfork mcp
```

Tools: `diff_logs`, `find_similar_segments`, `get_lines`. Results are redacted (IPs, emails, tokens, device ids, user names) before they reach the model.
返回给 AI 的内容默认先在本地脱敏。

## Feedback / 反馈

Most useful: a pair of your own logs (redacted is fine) where LogFork helped or missed, and how long finding the problem usually takes you.
最有用的反馈：一组你自己的日志（脱敏后即可），LogFork 帮上忙或漏掉的地方，以及你平时找这类问题要多久。
