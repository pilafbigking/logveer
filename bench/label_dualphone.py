#!/usr/bin/env python3
"""Pairs and fault lines for the dual-phone silent-fault benchmark.

Recordings come from bench/android/lf_dual.ps1 (one folder per phone, renamed
from its adb serial to a vendor alias such as qcom / mtk,
one sub-folder per scenario, good0-2.log / bad0-2.log = `logcat -b all`).
The test app (bench/android/probe, Flow.java) logs the injected step under its
own tags, so the fault lines of a bad log are found by the scenario's pattern
among the app's own lines (pid of the `PrSession: session start` line). For a
fault that removes lines (missing, noise) the truth is the bad-log line right
before the gap, which both logs share. For crash the truth is the app's
AndroidRuntime block plus the system's reports of that crash (am_crash,
"has died", am_proc_died, "Force finishing activity").

Pairs per scenario:
  same   good_i vs bad_i on one phone (3 per phone)
  cross  good_i of one phone vs bad_i of the other (3 per direction)
The "same" scenario has no fault: its pairs measure false positives.

Only line numbers, a 16-hex SHA-1 of each fault range's first line and the
device model/platform go into the JSON; logs stay outside the repository.

    python3 -I bench/label_dualphone.py ROOT --out bench/results/dualphone-labels-2026-12-11.json
"""
import argparse
import hashlib
import json
import os
import re

TRUTH = {
    "missing": r"PrSync\s*: sync data received",
    "order": r"PrAuth\s*: client ready|PrConfig\s*: store loaded",
    "slow": r"PrCache\s*: warm (start|done)",
    "retry": r"PrNet\s*: GET /v1/profile status=\d+, retry",
    "noise": r"PrAuth\s*: token refresh requested",
    "degrade": r"PrRender\s*: frame stats|PrUpload\s*: chunk",
    "crash": r"AndroidRuntime\s*: ",
    "same": None,
}
# crash: also the system's reports of the same crash naming the package (other pids)
CRASH_SYS = re.compile(r"dev\.logveer\.probe.*(has died|errorType=crash)|am_crash: .*dev\.logveer\.probe"
                       r"|am_proc_died: .*dev\.logveer\.probe|Force finishing activity dev\.logveer\.probe")
SILENT = ("missing", "order", "slow", "retry", "noise", "degrade")
THREADTIME = re.compile(r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+(\d+)\s+\d+ [VDIWEF] ")
START = re.compile(r"PrSession\s*: session start")


def h(text):
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def fault_lines(path, scenario):
    pat = TRUTH[scenario]
    if not pat:
        return [], None
    pat = re.compile(pat)
    lines = [t.rstrip("\r") for t in open(path, encoding="utf-8", errors="replace", newline="").read().split("\n")]
    pid = None
    for t in lines:
        if START.search(t):
            pid = THREADTIME.match(t).group(1)
            break
    hits = []
    for n, t in enumerate(lines, 1):
        m = THREADTIME.match(t)
        if m and ((m.group(1) == pid and pat.search(t)) or (scenario == "crash" and CRASH_SYS.search(t))):
            hits.append(n)
    spans = []
    for n in hits:
        if spans and n == spans[-1][1] + 1:
            spans[-1][1] = n
        else:
            spans.append([n, n])
    return [{"lines": s, "sha1": h(lines[s[0] - 1])} for s in spans], pid


def vendor(dev):
    soc = dev.get("soc", "").lower()
    return "mtk" if "mediatek" in soc else "qcom" if soc in ("qti", "qcom") else soc or "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs", type=int, default=3)
    a = ap.parse_args()
    phones = {}
    for s in sorted(os.listdir(a.root)):
        f = os.path.join(a.root, s, "device.txt")
        if os.path.exists(f):
            phones[s] = dict(kv.split("=", 1) for kv in open(f, encoding="utf-8-sig").read().split())
    pairs, problems = [], []
    for sc in TRUTH:
        for gs in phones:
            for bs in phones:
                for i in range(a.runs):
                    good = os.path.join(gs, sc, f"good{i}.log")
                    bad = os.path.join(bs, sc, f"bad{i}.log")
                    if not (os.path.exists(os.path.join(a.root, good)) and os.path.exists(os.path.join(a.root, bad))):
                        continue
                    fault, pid = fault_lines(os.path.join(a.root, bad), sc)
                    if TRUTH[sc] and not fault:
                        problems.append(f"{bad}: no fault line (pid {pid})")
                    gv, bv = vendor(phones[gs]), vendor(phones[bs])
                    pairs.append({
                        "key": f"{sc}/{gv}{i}-{bv}{i}",
                        "good": good, "bad": bad, "fault": fault,
                        "groups": {"scenario": sc, "pairing": "same" if gs == bs else "cross",
                                   "direction": f"{gv}->{bv}",
                                   "class": "silent" if sc in SILENT else ("control" if sc == "crash" else "good-vs-good")},
                    })
    devices = {vendor(d): {k: d.get(k) for k in ("model", "platform", "soc", "android")} for d in phones.values()}
    json.dump({"description": __doc__.split("\n\n")[0], "devices": devices, "truth_patterns": TRUTH,
               "pairs": pairs}, open(a.out, "w"), indent=1)
    print(f"{len(pairs)} pairs from {len(phones)} phones -> {a.out}")
    for p in problems:
        print("WARN", p)


if __name__ == "__main__":
    main()
