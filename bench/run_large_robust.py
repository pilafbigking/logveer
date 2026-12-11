#!/usr/bin/env python3
"""Large-input robustness: wall time, peak memory and correctness of
`logveer diff` and `logveer clues` on 300 MB - 2 GB pairs, their .gz
versions and real Android bugreport .zip files.

Usage:
  python3 -I bench/run_large_robust.py ./target/release/logveer [--out FILE]
      [--sets plain,gz,zip] [--only SUBSTR] [--no-warm]

Data stays outside the repository:
  plain  pairs from bench/results/large-ab-labels-2026-12-11.json
         (root /Volumes/Expansion/log/ab-large)
  gz     the same pairs gzipped under /Volumes/Expansion/log/ab-large-gz/<dir>/
         {good,bad}.log.gz, where present (make them with `gzip -c`)
  zip    bugreport .zip pairs: the dual-phone set (../logfork-data beside the
         main checkout; each run against the same phone's healthy run) and the
         public bugreports in /Volumes/Expansion/log/android-bugreports (each
         against the next one, a different device)

Per run it records wall seconds and peak memory footprint from
`/usr/bin/time -l`, plus correctness:
  diff   best rank (1-based) of a difference whose bad lines touch a fault
         line +-5, and whether any difference does
  clues  whether a shown region covers a fault line +-5
and a sha1 of the outputs with timings stripped, so before/after runs can be
checked for byte-identical results. Writes only file names, sizes, timings
and ranks; no log text.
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
GZ_ROOT = "/Volumes/Expansion/log/ab-large-gz"
BR_DIR = "/Volumes/Expansion/log/android-bugreports"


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


def run_pair(bin_, good, bad, faults, do_warm):
    if do_warm:
        warm([good, bad])
    row = {"good_bytes": os.path.getsize(good), "bad_bytes": os.path.getsize(bad)}
    d, out = timed([bin_, "diff", "--good", good, "--bad", bad, "--json", "--all-lines"])
    row["diff"] = d
    if d["ok"]:
        v = json.loads(out)
        row["diff"]["items_total"] = v.get("items_total")
        row["diff"]["sha"] = digest(v)
        if faults:
            ranks = [i + 1 for i, it in enumerate(v["items"]) if near(it.get("bad_lines") or [it.get("first_bad_line", 0)], faults)]
            row["diff"]["fault_rank"] = ranks[0] if ranks else None
    c, out = timed([bin_, "clues", "--good", good, "--bad", bad, "--json"])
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


def plain_cases(only):
    lab = json.load(open(LABELS))
    for p in lab["pairs"]:
        if only and only not in p["good"]["path"]:
            continue
        yield p, os.path.join(lab["root"], p["good"]["path"]), os.path.join(lab["root"], p["bad"]["path"])


def bugreport_pairs():
    """(good, bad) pairs: dual-phone runs against the same phone's healthy run;
    the public bugreports each against the next one (different devices)."""
    out = []
    for vendor in sorted(glob.glob(os.path.join(DUAL, "*"))):
        same = os.path.join(vendor, "same", "bugreport.zip")
        for bad in sorted(glob.glob(os.path.join(vendor, "*", "bugreport.zip"))):
            if bad != same and os.path.exists(same):
                out.append((same, bad))
    brs = sorted(glob.glob(os.path.join(BR_DIR, "*.zip")))
    out += [(brs[(i + 1) % len(brs)], b) for i, b in enumerate(brs)]
    return [(os.path.normpath(g), os.path.normpath(b)) for g, b in out]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bin")
    ap.add_argument("--out")
    ap.add_argument("--sets", default="plain,gz,zip")
    ap.add_argument("--only")
    ap.add_argument("--no-warm", action="store_true")
    a = ap.parse_args()
    sets = a.sets.split(",")
    rows = []

    def emit(row):
        rows.append(row)
        d, c = row.get("diff", {}), row.get("clues", {})
        print(
            f"{row['set']:5} {row['key']:42} diff {d.get('wall_s')}s {d.get('peak_footprint_mb')}MB"
            f" rank={d.get('fault_rank')} | clues {c.get('wall_s')}s {c.get('peak_footprint_mb')}MB"
            f" cover={c.get('covers_fault')} {'' if d.get('ok') and c.get('ok') else 'FAILED ' + str(d.get('stderr_tail') or c.get('stderr_tail'))}",
            flush=True,
        )

    for p, good, bad in plain_cases(a.only):
        faults = p["fault_lines"]
        if "plain" in sets:
            r = run_pair(a.bin, good, bad, faults, not a.no_warm)
            emit({"set": "plain", "key": p["key"], "size_mb": p["size_mb"], **r})
        if "gz" in sets:
            d = os.path.join(GZ_ROOT, os.path.basename(os.path.dirname(good)))
            g, b = os.path.join(d, "good.log.gz"), os.path.join(d, "bad.log.gz")
            if os.path.exists(g) and os.path.exists(b):
                r = run_pair(a.bin, g, b, faults, not a.no_warm)
                emit({"set": "gz", "key": p["key"], "size_mb": p["size_mb"], **r})
    if "zip" in sets:
        for good, bad in bugreport_pairs():
            if a.only and a.only not in bad:
                continue
            r = run_pair(a.bin, good, bad, None, not a.no_warm)
            key = "/".join(bad.split(os.sep)[-3:]) if bad.endswith("bugreport.zip") else os.path.basename(bad)
            emit({"set": "zip", "key": key[:42], "size_mb": round(os.path.getsize(bad) / 1e6, 1), **r})
    if a.out:
        with open(a.out, "w") as f:
            json.dump({"bin": a.bin, "rows": rows}, f, indent=1)


if __name__ == "__main__":
    sys.exit(main())
