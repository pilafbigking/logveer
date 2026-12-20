#!/usr/bin/env python3
"""Large-input robustness: wall time, peak memory and correctness of
`logveer diff` and `logveer clues` on 300 MB - 2 GB pairs, their .gz
versions and real Android bugreport .zip files.

Usage:
  python3 -I bench/run_large_robust.py ./target/release/logveer [--out FILE]
      [--sets plain,gz,app,zip] [--only SUBSTR] [--no-warm] [--repeat N]
      [--root DIR] [--gz-root DIR]

Data stays outside the repository:
  plain  pairs from bench/results/large-ab-labels-2026-12-11.json
         (root $LOGVEER_DATA_ROOT/ab-large)
  gz     the same pairs gzipped under $LOGVEER_DATA_ROOT/ab-large-gz/<dir>/
         {good,bad}.log.gz, where present (make them with `gzip -c`)
  app    the plain pairs with `diff --app dev.logveer.probe` (the test app
         in the recordings): the per-app filter path
  zip    bugreport .zip pairs: the dual-phone set (../logfork-data beside the
         main checkout; each run against the same phone's healthy run) and the
         public bugreports in $LOGVEER_DATA_ROOT/android-bugreports (each
         against the next one, a different device)

Per run it records wall seconds and peak memory footprint from
`/usr/bin/time -l`, plus correctness:
  diff   best rank (1-based) of a difference whose bad lines touch a fault
         line +-5, and whether any difference does
  clues  whether a shown region covers a fault line +-5
and a sha1 of the outputs with timings stripped, so before/after runs can be
checked for byte-identical results. Writes only file names, sizes, timings
and ranks; no log text.

The external USB drive reads at about 40 MB/s and seeks slowly, so for timing
copy the pairs to an internal disk and pass --root / --gz-root (same
<dir>/{good,bad}.log layout). With --repeat N the wall time is the median of
N runs and the memory the largest.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

BENCH = os.path.dirname(os.path.abspath(__file__))
LABELS = os.path.join(BENCH, "results", "large-ab-labels-2026-12-11.json")
DATA_ROOT = os.environ.get("LOGVEER_DATA_ROOT", "")
GZ_ROOT = os.environ.get("LOGVEER_GZ_ROOT") or (os.path.join(DATA_ROOT, "ab-large-gz") if DATA_ROOT else "")
BR_DIR = os.environ.get("LOGVEER_BR_DIR") or (os.path.join(DATA_ROOT, "android-bugreports") if DATA_ROOT else "")


def repo_root():
    # The main checkout (not a worktree): logfork-data sits beside it.
    g = subprocess.run(["git", "-C", BENCH, "rev-parse", "--git-common-dir"], capture_output=True, text=True)
    return os.path.dirname(os.path.abspath(os.path.join(BENCH, g.stdout.strip())))


DUAL = os.path.join(repo_root(), "..", "logfork-data", "android", "dualphone")
NEAR = 5


def timed(cmd):
    p = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True)
    err = p.stderr.decode("utf-8", "replace")
    real = re.search(r"([\d.]+) real", err)
    rss = re.search(r"(\d+)\s+maximum resident set size", err)
    foot = re.search(r"(\d+)\s+peak memory footprint", err)
    return {
        "ok": p.returncode == 0,
        "exit": p.returncode,
        "wall_s": float(real.group(1)) if real else None,
        "max_rss_mb": round(int(rss.group(1)) / 2**20, 1) if rss else None,
        "peak_footprint_mb": round(int(foot.group(1)) / 2**20, 1) if foot else None,
        "stderr_tail": "" if p.returncode == 0 else err.strip().splitlines()[-3:],
    }, p.stdout


def strip_times(v):
    if isinstance(v, dict):
        return {k: strip_times(x) for k, x in v.items() if k != "elapsed_ms"}
    if isinstance(v, list):
        return [strip_times(x) for x in v]
    return v


def digest(v):
    return hashlib.sha1(json.dumps(strip_times(v), sort_keys=True).encode()).hexdigest()[:16]


def near(lines, faults):
    return any(abs(a - f) <= NEAR for a in lines for f in faults)


def warm(paths):
    for p in paths:
        subprocess.run(["cat", p], stdout=subprocess.DEVNULL)


def timed_n(cmd, n):
    runs = [timed(cmd) for _ in range(n)]
    best = dict(runs[-1][0])
    walls = sorted(r[0]["wall_s"] for r in runs if r[0]["wall_s"] is not None)
    if walls:
        best["wall_s"] = walls[len(walls) // 2]
        best["wall_all_s"] = [r[0]["wall_s"] for r in runs]
    for k in ("max_rss_mb", "peak_footprint_mb"):
        vals = [r[0][k] for r in runs if r[0][k] is not None]
        best[k] = max(vals) if vals else None
    best["ok"] = all(r[0]["ok"] for r in runs)
    return best, runs[-1][1]


def run_pair(bin_, good, bad, faults, do_warm, repeat=1, extra=()):
    if do_warm:
        warm([good, bad])
    row = {"good_bytes": os.path.getsize(good), "bad_bytes": os.path.getsize(bad)}
    d, out = timed_n([bin_, "diff", "--good", good, "--bad", bad, *extra, "--json", "--all-lines"], repeat)
    row["diff"] = d
    if d["ok"]:
        v = json.loads(out)
        row["diff"]["items_total"] = v.get("items_total")
        row["diff"]["sha"] = digest(v)
        if faults:
            ranks = [i + 1 for i, it in enumerate(v["items"]) if near(it.get("bad_lines") or [it.get("first_bad_line", 0)], faults)]
            row["diff"]["fault_rank"] = ranks[0] if ranks else None
    if extra:
        return row
    c, out = timed_n([bin_, "clues", "--good", good, "--bad", bad, "--json"], repeat)
    row["clues"] = c
    if c["ok"]:
        v = json.loads(out)
        row["clues"]["sha"] = digest(v)
        row["clues"]["regions"] = len(v.get("regions", []))
        if faults:
            shown = []
            for r in v.get("regions", []):
                for a, b in r.get("shown_ranges") or [[r["bad_start_line"], r["bad_end_line"]]]:
                    shown.extend(range(a, b + 1))
            row["clues"]["covers_fault"] = near(shown, faults)
    return row


def plain_cases(only, root=None):
    lab = json.load(open(LABELS))
    root = root or os.path.expandvars(lab["root"])
    for p in lab["pairs"]:
        if only and only not in p["good"]["path"]:
            continue
        g, b = os.path.join(root, p["good"]["path"]), os.path.join(root, p["bad"]["path"])
        yield p, g, b


def bugreport_pairs(br_dir=BR_DIR):
    """(good, bad) pairs: dual-phone runs against the same phone's healthy run;
    the public bugreports each against the next one (different devices)."""
    out = []
    for vendor in sorted(glob.glob(os.path.join(DUAL, "*"))):
        same = os.path.join(vendor, "same", "bugreport.zip")
        for bad in sorted(glob.glob(os.path.join(vendor, "*", "bugreport.zip"))):
            if bad != same and os.path.exists(same):
                out.append((same, bad))
    if br_dir and os.path.isdir(br_dir):
        brs = sorted(glob.glob(os.path.join(br_dir, "*.zip")))
        out += [(brs[(i + 1) % len(brs)], b) for i, b in enumerate(brs)]
    return [(os.path.normpath(g), os.path.normpath(b)) for g, b in out]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bin")
    ap.add_argument("--out")
    ap.add_argument("--sets", default="plain,gz,app,zip")
    ap.add_argument("--only")
    ap.add_argument("--no-warm", action="store_true")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--root", help="plain pairs root (default: the labels' root)")
    ap.add_argument("--gz-root", default=GZ_ROOT)
    ap.add_argument("--br-dir", default=BR_DIR)
    a = ap.parse_args()
    sets = a.sets.split(",")
    rows = []

    def emit(row):
        rows.append(row)
        d, c = row.get("diff", {}), row.get("clues", {})
        print(
            f"{row['set']:5} {row['key']:42} diff {d.get('wall_s')}s {d.get('peak_footprint_mb')}MB"
            f" rank={d.get('fault_rank')} | clues {c.get('wall_s')}s {c.get('peak_footprint_mb')}MB"
            f" cover={c.get('covers_fault')} {'' if d.get('ok') and c.get('ok', True) else 'FAILED ' + str(d.get('stderr_tail') or c.get('stderr_tail'))}",
            flush=True,
        )

    for p, good, bad in plain_cases(a.only, a.root):
        faults = p["fault_lines"]
        have = os.path.exists(good) and os.path.exists(bad)
        if "plain" in sets and have:
            r = run_pair(a.bin, good, bad, faults, not a.no_warm, a.repeat)
            emit({"set": "plain", "key": p["key"], "size_mb": p["size_mb"], **r})
        if "app" in sets and have:
            r = run_pair(a.bin, good, bad, faults, not a.no_warm, a.repeat, ("--app", "dev.logveer.probe"))
            emit({"set": "app", "key": p["key"], "size_mb": p["size_mb"], **r})
        if "gz" in sets and a.gz_root:
            d = os.path.join(a.gz_root, os.path.basename(os.path.dirname(good)))
            g, b = os.path.join(d, "good.log.gz"), os.path.join(d, "bad.log.gz")
            if os.path.exists(g) and os.path.exists(b):
                r = run_pair(a.bin, g, b, faults, not a.no_warm, a.repeat)
                emit({"set": "gz", "key": p["key"], "size_mb": p["size_mb"], **r})
    if "zip" in sets:
        for good, bad in bugreport_pairs(a.br_dir):
            if a.only and a.only not in bad:
                continue
            r = run_pair(a.bin, good, bad, None, not a.no_warm, a.repeat)
            key = "/".join(bad.split(os.sep)[-3:]) if bad.endswith("bugreport.zip") else os.path.basename(bad)
            emit({"set": "zip", "key": key[:42], "size_mb": round(os.path.getsize(bad) / 1e6, 1), **r})
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"bin": a.bin, "rows": rows}, f, indent=1)


if __name__ == "__main__":
    sys.exit(main())
