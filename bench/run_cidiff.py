#!/usr/bin/env python3
"""Real CI logs: LogFork vs LogJuicer (and CiDiff's published outputs) on the
CiDiff dataset (Hubner et al., ISSTA 2025; Zenodo 15527909, data CC-BY-4.0).

17,906 GitHub Actions jobs that passed and then failed with the same workflow:
<dataset>/<owner>/<repo>/<run>/success.log and failure.log. Data stays outside
the repository.

    python3 -I bench/run_cidiff.py --dataset ../logfork-data/cidiff/dataset \
        --csv ../logfork-data/cidiff/csv --logjuicer /path/to/logjuicer \
        --sample 2000 --out bench/results/cidiff-<date>.json

Accuracy: the 100 pairs a CiDiff author labelled by hand (`human` rows of
csv/annotations.csv: every failure-log line that helps explain the failure).
Line numbers there are 0-based over the non-blank lines after removing the
GitHub timestamp and ANSI colours, so both tools get the logs with ANSI codes
and blank lines removed (timestamps kept) and lines line up one to one.

  precision / recall / f1  the paper's metric: the set of failure-log lines a
                           tool outputs vs the labelled set, per pair, then
                           averaged (no output: 0). LogFork: every bad line of
                           each reported template (`--all-lines`); LogJuicer:
                           anomaly lines; CiDiff, LCS-diff, bigram, keyword:
                           their rows in annotations.csv.
  hit1 / hit5 / hit10      a labelled line among the first k results.
                           LogFork: items in severity order (first bad line of
                           each); others: output lines in file order.
  first_rank               1-based rank of the first labelled result.
  output_lines             size of the output set (what a reader faces).

Scale: a seeded random sample of the full set (--sample, 0 = all), per tool
wall time, peak memory and output size.
"""

import argparse
import csv
import json
import os
import random
import re
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGFORK = os.path.join(ROOT, "target", "release", "logfork")
STAMP = re.compile(rb"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}.\d{7}Z ?)?")
ANSI = re.compile(rb"\x1b?\[(?:\d+)?(?:;\d+)*m")
BASELINES = ["cidiff", "lcs-diff", "bigram", "keyword"]
TIMEOUT = 600


def clean(src, dst):
    """ANSI colours and blank lines out (as CiDiff's annotator), timestamps kept."""
    with open(src, "rb") as f, open(dst, "wb") as o:
        for line in f.read().splitlines():
            line = ANSI.sub(b"", line)
            if line[STAMP.match(line).end():].strip():
                o.write(line + b"\n")


def timed(cmd):
    t = time.perf_counter()
    try:
        p = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, TIMEOUT * 1000, None, "timeout"
    wall = round((time.perf_counter() - t) * 1000)
    m = re.search(rb"(\d+)\s+maximum resident set size", p.stderr)
    rss = round(int(m.group(1)) / 1048576, 1) if m else None
    err = None if p.returncode == 0 else p.stderr.decode(errors="replace")[-300:]
    return p.stdout, wall, rss, err


def run_logfork(good, bad):
    out, wall, rss, err = timed([LOGFORK, "diff", "--json", "--all-lines", "--top", "100000",
                                 "--good", good, "--bad", bad])
    if err:
        return {"error": err, "wall_ms": wall}
    v = json.loads(out)
    ranked = [it["first_bad_line"] - 1 for it in v["items"] if "first_bad_line" in it]
    lines = {n - 1 for it in v["items"] for n in it.get("bad_lines", [])}
    return {"ranked": ranked, "lines": lines, "items": v["items_total"], "wall_ms": wall, "rss_mb": rss}


def run_logjuicer(lj, good, bad, tmp):
    d = tempfile.mkdtemp(dir=tmp)
    for sub, f in (("good", good), ("bad", bad)):
        os.makedirs(os.path.join(d, sub))
        os.link(f, os.path.join(d, sub, "job.log"))
    rep = os.path.join(d, "r.json")
    _, wall, rss, err = timed([lj, "--report", rep, "diff", os.path.join(d, "good"), os.path.join(d, "bad")])
    if err or not os.path.exists(rep):
        shutil.rmtree(d)
        return {"error": err or "no report", "wall_ms": wall}
    r = json.load(open(rep))
    shutil.rmtree(d)
    pos = [a["anomaly"]["pos"] - 1 for lr in r["log_reports"] for a in lr["anomalies"]]
    return {"ranked": pos, "lines": set(pos), "wall_ms": wall, "rss_mb": rss}


def score(ranked, lines, truth):
    common = lines & truth
    p = len(common) / len(lines) if lines else 0.0
    r = len(common) / len(truth)
    first = next((i + 1 for i, x in enumerate(ranked) if x in truth), None)
    return {
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
        "hit1": first == 1,
        "hit5": first is not None and first <= 5,
        "hit10": first is not None and first <= 10,
        "first_rank": first,
        "output_lines": len(lines),
    }


def prep(dataset, path, tmp):
    d = os.path.join(tmp, path.replace("/", "__"))
    os.makedirs(d, exist_ok=True)
    g, b = os.path.join(d, "success.log"), os.path.join(d, "failure.log")
    clean(os.path.join(dataset, path, "success.log"), g)
    clean(os.path.join(dataset, path, "failure.log"), b)
    return d, g, b


def accuracy(args, tmp):
    ann = {}
    for row in csv.DictReader(open(os.path.join(args.csv, "annotations.csv"))):
        ann.setdefault(row["path"], {}).setdefault(row["type"], set()).add(int(row["line"]))
    rows = []
    for path in sorted(p for p, t in ann.items() if "human" in t):
        truth = ann[path]["human"]
        d, g, b = prep(args.dataset, path, tmp)
        n = sum(1 for _ in open(b, "rb"))
        row = {"path": path, "labelled": len(truth), "failure_lines": n}
        if max(truth) >= n:
            row["warning"] = f"label beyond end of cleaned log ({max(truth)} >= {n})"
        tools = {"logfork": run_logfork(g, b)}
        if args.logjuicer:
            tools["logjuicer"] = run_logjuicer(args.logjuicer, g, b, tmp)
        for name, res in tools.items():
            if "error" in res:
                row[name] = {"error": res["error"]}
                continue
            row[name] = score(res["ranked"], res["lines"], truth) | {"wall_ms": res["wall_ms"]}
        for name in BASELINES:
            out = ann[path].get(name, set())
            row[name] = score(sorted(out), out, truth)
        shutil.rmtree(d)
        rows.append(row)
        print("ACC", json.dumps(row), flush=True)
    return rows


def scale(args, tmp):
    pairs = [f"{r['repository'].strip()}/{r[' run'].strip()}"
             for r in csv.DictReader(open(os.path.join(args.csv, "dataset.csv")))]
    random.Random(args.seed).shuffle(pairs)
    if args.sample:
        pairs = pairs[: args.sample]
    rows = []
    for i, path in enumerate(pairs):
        if not os.path.exists(os.path.join(args.dataset, path, "failure.log")):
            rows.append({"path": path, "missing": True})
            continue
        d, g, b = prep(args.dataset, path, tmp)
        row = {"path": path, "bytes": os.path.getsize(g) + os.path.getsize(b),
               "failure_lines": sum(1 for _ in open(b, "rb"))}
        lf = run_logfork(g, b)
        row["logfork"] = ({"error": lf["error"]} if "error" in lf else
                          {"wall_ms": lf["wall_ms"], "rss_mb": lf["rss_mb"], "items": lf["items"],
                           "output_lines": len(lf["lines"])})
        if args.logjuicer:
            lj = run_logjuicer(args.logjuicer, g, b, tmp)
            row["logjuicer"] = ({"error": lj["error"]} if "error" in lj else
                                {"wall_ms": lj["wall_ms"], "rss_mb": lj["rss_mb"],
                                 "output_lines": len(lj["lines"])})
        shutil.rmtree(d)
        rows.append(row)
        if i % 100 == 0:
            print("SCALE", i, json.dumps(row), flush=True)
    return rows


def q(xs, f):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    return round(xs[min(len(xs) - 1, int(f * len(xs)))], 1)


def summarize(acc, sc):
    s = {"accuracy": {}, "scale": {}}
    tools = ["logfork", "logjuicer"] + BASELINES
    for t in tools:
        rs = [r[t] for r in acc if t in r and "error" not in r[t]]
        if not rs:
            continue
        mean = lambda k: round(statistics.mean(float(x[k]) for x in rs), 3)
        s["accuracy"][t] = {
            "pairs": len(rs),
            "errors": sum(1 for r in acc if "error" in r.get(t, {})),
            **{k: mean(k) for k in ("precision", "recall", "f1", "hit1", "hit5", "hit10")},
            "found_any": round(sum(x["first_rank"] is not None for x in rs) / len(rs), 3),
            "median_first_rank": q([x["first_rank"] for x in rs], 0.5),
            "median_output_lines": q([x["output_lines"] for x in rs], 0.5),
        }
    for t in ("logfork", "logjuicer"):
        rs = [r[t] for r in sc if t in r and "error" not in r[t]]
        if not rs:
            continue
        s["scale"][t] = {
            "pairs": len(rs),
            "errors": sum(1 for r in sc if "error" in r.get(t, {})),
            "timeouts": sum(1 for r in sc if r.get(t, {}).get("error") == "timeout"),
            **{f"wall_ms_p{int(f * 100)}": q([x["wall_ms"] for x in rs], f) for f in (0.5, 0.9, 0.99)},
            "wall_ms_max": max(x["wall_ms"] for x in rs),
            "rss_mb_p50": q([x["rss_mb"] for x in rs], 0.5),
            "rss_mb_max": max(x["rss_mb"] or 0 for x in rs),
            "output_lines_p50": q([x["output_lines"] for x in rs], 0.5),
            "output_lines_p90": q([x["output_lines"] for x in rs], 0.9),
        }
    if sc:
        s["scale"]["sample_bytes_p50"] = q([r.get("bytes") for r in sc], 0.5)
        s["scale"]["sample_bytes_max"] = max(r.get("bytes", 0) for r in sc)
        s["scale"]["missing"] = sum(1 for r in sc if r.get("missing"))
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--csv", required=True)
    ap.add_argument("--logjuicer")
    ap.add_argument("--sample", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--skip-scale", action="store_true")
    ap.add_argument("--out")
    args = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="lf_cidiff_")
    try:
        acc = accuracy(args, tmp)
        sc = [] if args.skip_scale else scale(args, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    s = summarize(acc, sc)
    print(json.dumps(s, indent=2))
    if args.out:
        json.dump({"summary": s, "accuracy": acc, "scale": sc}, open(args.out, "w"), indent=1)


if __name__ == "__main__":
    main()
