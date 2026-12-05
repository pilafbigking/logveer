#!/usr/bin/env python3
"""Paired real logs: the same Android operation recorded as success and failure.

Scenario (recorded with bench/android/lf_run.ps1 over adb): force-stop Chrome,
clear logcat, open a Wikipedia URL in Chrome, wait 15 s, dump
`logcat -v threadtime`. "good" runs have the network on; "bad" runs have
Wi-Fi and mobile data switched off 5 s before the clear.

Phone logs contain other apps' personal data, so they stay outside the
repository (--data). Only scores go into bench/results/ (no log text).

Line-level truth is regex based (TRUTH below): every line matching one of the
patterns is a symptom of being offline. Each pattern was checked to occur in
no good run. The first truth line is the "first fault".

    python3 -I bench/run_android.py --data ../logfork-data/android \
        --logjuicer /path/to/logjuicer --out bench/results/android-<date>.json
"""

import argparse
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_loghub import LOGFORK, run_logfork, run_logjuicer  # noqa: E402

TRUTH = [
    # Chrome / Cronet itself
    r"Failed to read DnsConfig",
    r"cr_OfflineIndicator: setConnectionState connectionState=1",
    r"ERR_INTERNET_DISCONNECTED",
    r"OfflinePageAutoFetch",
    r"Error posting from syncer",
    # other apps and the system noticing the same outage
    r"connect failed",
    r"cgi trace error",
    r'finding property "net\.dns',
    r"DNS resultType : 3",
]
TRUTH_RE = re.compile("|".join(TRUTH))


START = re.compile(r"Start proc (\d+):([\w.]+)")


def app_only(path, app, out):
    """Keep only lines from `app`'s processes, like `adb logcat --pid`."""
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines(keepends=True)
    pids = {m.group(1) for line in lines for m in [START.search(line)] if m and m.group(2) == app}
    with open(out, "w", encoding="utf-8") as f:
        f.writelines(line for line in lines if len(line.split()) > 2 and line.split()[2] in pids)
    return out


def truth_lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return {i + 1 for i, line in enumerate(f) if TRUTH_RE.search(line)}


def score(res, truth):
    first_fault = min(truth) if truth else None
    ranked = res["ranked"]
    rank = next((i + 1 for i, x in enumerate(ranked) if x in truth), None)
    top10 = ranked[:10]
    return {
        "first_line": res["first"],
        "first_is_fault": res["first"] in truth,
        "first_near": res["first"] is not None and first_fault is not None and abs(res["first"] - first_fault) <= 50,
        "first_fault_rank": rank,
        "hit1": rank == 1,
        "hit5": rank is not None and rank <= 5,
        "hit10": rank is not None and rank <= 10,
        "prec10": round(sum(x in truth for x in top10) / len(top10), 3) if top10 else 0.0,
        "flagged": res["flagged"],
        "wall_ms": res["wall_ms"],
        "rss_mb": res["rss_mb"],
        "top5": [t[:160] for t in res["texts"][:5]],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--logjuicer", default=None)
    ap.add_argument("--app", default="com.android.chrome")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if not os.path.exists(LOGFORK):
        sys.exit("build first: cargo build --release -p logfork-cli")
    names = sorted(f[:-4] for f in os.listdir(a.data) if f.endswith(".log"))
    goods = [os.path.join(a.data, n + ".log") for n in names if n.startswith("good")]
    bads = [os.path.join(a.data, n + ".log") for n in names if n.startswith("bad")]
    for g in goods:
        if truth_lines(g):
            sys.exit(f"truth pattern occurs in a good run: {g}")

    out = {"truth_patterns": TRUTH}
    with tempfile.TemporaryDirectory() as tmp:
        out["whole_device"] = compare(goods, bads, a.logjuicer, tmp)
        sub = os.path.join(tmp, "app")
        os.makedirs(sub)
        cut = lambda p: app_only(p, a.app, os.path.join(sub, os.path.basename(p)))
        # LogJuicer gets pre-filtered copies; LogFork uses its own --app filter
        # on the original files, so its line numbers are scored against the
        # original truth lines.
        out["app_only"] = compare(
            [cut(g) for g in goods], [cut(b) for b in bads], a.logjuicer, tmp,
            lf=(goods, bads, ["--app", a.app]),
        )
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        # Result files are committed: keep scores only, no log text.
        for part in ("whole_device", "app_only"):
            for row in out[part]["pairs"]:
                for t in ("logfork", "logjuicer"):
                    row.get(t, {}).pop("top5", None)
        json.dump(out, open(a.out, "w"), indent=2)


def compare(goods, bads, lj, tmp, lf=None):
    """lf: (goods, bads, extra args) for LogFork when it reads other files."""
    lf_goods, lf_bads, extra = lf or (goods, bads, [])
    rows, fps = [], []
    for b, lb in zip(bads, lf_bads):
        t = truth_lines(b)
        row = {"bad": os.path.basename(b), "truth_lines": len(t), "first_fault": min(t)}
        row["lines"] = sum(1 for _ in open(b, "rb"))
        row["logfork"] = score(run_logfork(lf_goods, lb, extra), truth_lines(lb))
        if lj:
            row["logjuicer"] = score(run_logjuicer(lj, goods, b, tmp), t)
        rows.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    for i, b in enumerate(goods):  # leave-one-out good vs other goods
        rest = goods[:i] + goods[i + 1 :]
        lrest = lf_goods[:i] + lf_goods[i + 1 :]
        row = {"bad": os.path.basename(b), "logfork_items": run_logfork(lrest, lf_goods[i], extra)["flagged"]}
        if lj:
            row["logjuicer_lines"] = run_logjuicer(lj, rest, b, tmp)["flagged"]
        fps.append(row)
        print("FP", json.dumps(row), flush=True)
    return {"pairs": rows, "good_vs_good": fps}


if __name__ == "__main__":
    main()
