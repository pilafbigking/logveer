#!/usr/bin/env python3
"""Paired real logs: the same Android operation recorded as success and failure.

Recorded with bench/android/lf_run.ps1 over adb: force-stop Chrome, clear
logcat, open a Wikipedia URL in Chrome, wait 15 s, dump `logcat -v threadtime`.
Scenarios (--scenario):

  offline  bad runs have Wi-Fi and mobile data switched off 5 s before the clear
  dns      bad runs open a host under .invalid, which can never resolve
  crash    bad runs `am crash` Chrome 6 s after opening (it hits Chrome's GPU
           process, which the browser then restarts)

Test-app scenarios (bench/android/probe, recorded with lf_probe.ps1):

  perm     bad runs have the app's location permission revoked
  store    bad runs ask for more space than the system can allocate (it refuses;
           nothing is written)
  anr      bad runs stall the main thread 15 s while a tap arrives
  http     the app loads 5 feed pages from a local server (lf_server.py via adb
           reverse); bad runs get HTTP 503 for every page
  mem      bad runs fill the app's own Java heap until OutOfMemoryError (not
           the system low-memory killer, which would kill other apps first)

Phone logs contain other apps' personal data, so they stay outside the
repository (--data, --bad-data). Only scores go into bench/results/.

Line-level truth is regex based (SCENARIOS below): every line matching one of
the patterns is a symptom of the failure. Each pattern was checked to occur in
no good run. The first truth line is the "first fault".

    python3 -I bench/run_android.py --data ../logfork-data/android \
        --logjuicer /path/to/logjuicer --out bench/results/android-<date>.json
    python3 -I bench/run_android.py --scenario crash \
        --data ../logfork-data/android-goods2 --bad-data ../logfork-data/android-crash
"""

import argparse
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_loghub import LOGFORK, run_logfork, run_logjuicer  # noqa: E402

SCENARIOS = {
    "offline": [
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
    ],
    "dns": [
        # Chrome logs nothing about it in its own processes; only the system's
        # DNS listener (system_server) records the failed lookups.
        r"\(com\.android\.chrome\), 7\(NODATA\)",
    ],
    "crash": [
        r"AndroidRuntime",
        r"java_exception_reporter",
        r"chromium: \tat ",
        r"Fatal signal",
        r"libsigchain",
        r"GPU process",
        r"GPU state invalid",
        r"LogcatCrashExtractor|Minidump|MDUpload",
        # system side
        r"ActivityManager: crash :",
        r"com\.android\.chrome:privileged_process\d+ \(pid \d+\) has died",
        r"crashed service",
        r"CRASH_DEXOPT",
    ],
    "perm": [
        r"E LfProbe",
        r"permission check result=-1",
    ],
    "store": [
        r"E LfProbe",
    ],
    "anr": [
        r"is not responding",
        r"unresponsive",
        r"Canceling events for",
        r"ANR in",
        r"anr : ",
        r"Input dispatching timed out",
        r"dropping inconsistent event",
        r"Completed ANR",
        r"E ActivityManager",
        # the system dumps the stuck app's stacks for the ANR report
        r"Signal Catcher",
        r"Wrote stack traces",
        r"libdebuggerd_client",
        r"kDebuggerdJavaBacktrace",
        r"tombstone",
        r"processing MotionEvent",
        r"took \d{4,}ms",
    ],
    "http": [
        r"E LfProbe",
        r"status=5\d\d",
        r"feed incomplete",
    ],
    "mem": [
        r"OutOfMemory",
        r"E AndroidRuntime",
        r"dev\.logfork\.probe \(pid \d+\) has died",
        r"Clamp target GC heap|Alloc concurrent|WaitForGcToComplete|Waiting for a blocking GC",
        r"crash : dev\.logfork",
        r"Force finishing activity dev\.logfork",
        r"Channel is unrecoverably broken|Consumer closed input channel",
        r"AppError : uid=\d+, pkg=dev\.logfork",
    ],
}
APP = {s: "dev.logfork.probe" for s in ("perm", "store", "anr", "http", "mem")}
TRUTH_RE = None


START = re.compile(r"Start proc (\d+):([\w.]+)")


SYSTEM_APP_TAGS = {"ActivityManager", "InputDispatcher", "NetdEventListenerService", "DropBoxManagerService", "lowmemorykiller", "lmkd"}


def app_only(path, app, out):
    """Same rule as LogFork's --app: lines from `app`'s processes, plus system
    reports naming `app` (a tag in SYSTEM_APP_TAGS, or level E / F)."""
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines(keepends=True)
    pids = {m.group(1) for line in lines for m in [START.search(line)] if m and m.group(2) == app}
    named = re.compile(r"(?<![\w.])" + re.escape(app) + r"(?!\w)")

    def keep(line):
        w = line.split()
        if len(w) > 2 and w[2] in pids:
            return True
        about = len(w) > 5 and (w[4] in ("E", "F") or w[5].rstrip(":") in SYSTEM_APP_TAGS)
        return about and named.search(line) is not None

    with open(out, "w", encoding="utf-8") as f:
        f.writelines(line for line in lines if keep(line))
    return out


def truth_lines(path):
    if TRUTH_RE is None:
        raise RuntimeError("scenario not set")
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
    ap.add_argument("--data", required=True, help="folder with good*.log (and bad*.log)")
    ap.add_argument("--bad-data", default=None, help="folder with bad*.log, default --data")
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), default="offline")
    ap.add_argument("--logjuicer", default=None)
    ap.add_argument("--app", default=None, help="default: com.android.chrome, or the test app")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    global TRUTH_RE
    TRUTH_RE = re.compile("|".join(SCENARIOS[a.scenario]))
    a.app = a.app or APP.get(a.scenario, "com.android.chrome")
    if not os.path.exists(LOGFORK):
        sys.exit("build first: cargo build --release -p logfork-cli")
    logs = lambda d, pre: [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.startswith(pre) and f.endswith(".log")]
    goods = logs(a.data, "good")
    bads = logs(a.bad_data or a.data, "bad")
    for g in goods:
        if truth_lines(g):
            sys.exit(f"truth pattern occurs in a good run: {g}")

    out = {"scenario": a.scenario, "truth_patterns": SCENARIOS[a.scenario]}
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
        row = {"bad": os.path.basename(b), "truth_lines": len(t), "first_fault": min(t) if t else None}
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
