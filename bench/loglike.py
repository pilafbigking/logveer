#!/usr/bin/env python3
"""Is a text file a log, or code / diff / config / prose pasted into an issue?

score = share of non-empty lines that look like log records (timestamp, level word,
stack frame, `[component]`, `key=value` pairs, sanitizer/kernel markers) minus the share
that look like source code, diff hunks or YAML/TOML/JSON config. Used to keep pasted
non-logs out of the benchmark.
"""

from __future__ import annotations

import re

TS = re.compile(r"\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}[ T]\d{1,2}:\d{2}|\b\d{1,2}:\d{2}:\d{2}\b|^\s*\[\s*\d+\.\d+\]|^[A-Z][a-z]{2} +\d{1,2} \d{2}:")
LEVEL = re.compile(r"(^|[\s\[(|:])(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL|PANIC|[VDIWEF])([\]\s:)|/]|$)")
FRAME = re.compile(r"^\s*(at [\w$.<>]+\(|#\d+\s+(0x[0-9a-f]+|pc )|\d+[.:]?\s+0x[0-9a-f]{6,}|File \".*\", line \d+|Traceback|Caused by:|goroutine \d+|panic:|\w+\.(go|rs|c|cc|cpp|py|java|kt):\d+)")
MARK = re.compile(r"==\d+==|\b(Exception|Error|error|failed|FAILED|Segmentation|SIGSEGV|SIGABRT|abort|killed|timeout|timed out)\b")
KV = re.compile(r"\b\w+=\S+.*\b\w+=\S+")
CODE = re.compile(r"^\s*(import \w|from [\w.]+ import |def \w+\(|class \w+[(:{ ]|(pub )?fn \w+|func \w+|let \w+ =|const \w+ =|var \w+ =|return\b|if \(|for \(|for \w+ in .*:$|while \(|#include|package \w+;?$|public |private |static |use [\w:]+;|require\(|@[A-Z]\w+$|[}\])]+[;,]?$|\{$|//|/\*|--- a/|\+\+\+ b/|diff --git|index [0-9a-f]+\.\.|@@ -\d)|[;{]\s*$|^[+-]\s+\S")
CONF = re.compile(r"^\s*[a-z_][a-z0-9_.-]*:(\s+[^\s].{0,60})?$|^\s*- [a-z_][\w.-]*(:|$)|^\s*\[[a-z_][\w.-]*\]\s*$|^\s*\"[\w.-]+\":\s|^\s*[a-z_][\w.]* = \S")
SHELL = re.compile(r"^\s*(\$|#|>)\s+\w|^\s*(sudo|cd|ls|docker|kubectl|git|npm|pip|cargo|make|curl|echo|export) ")


def score(text: str, max_lines: int = 3000) -> float:
    logl = codel = n = 0
    for line in text.splitlines()[:max_lines]:
        s = line.strip()
        if not s:
            continue
        n += 1
        is_log = bool(TS.search(line) or FRAME.search(line) or LEVEL.search(line) or MARK.search(line)
                      or line.lstrip().startswith("=="))
        if is_log:
            logl += 1
        elif CODE.search(line) or CONF.search(line) or SHELL.search(line):
            codel += 1
    if n == 0:
        return 0.0
    return (logl - codel) / n


def is_log(text: str) -> bool:
    return score(text) > THRESHOLD


THRESHOLD = -0.1


LINE_NO = re.compile(r"^\s*\d+  ")


def from_view(out: str) -> str:
    """Text of `logveer view` output without the header line and line numbers."""
    return "\n".join(LINE_NO.sub("", l, count=1) for l in out.splitlines()[1:] if LINE_NO.match(l))
