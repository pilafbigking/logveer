#!/usr/bin/env python3
"""Real-data comparison: Logveer vs LogJuicer on Loghub datasets.

Loghub data is "freely available for research or academic work": this is an
internal evaluation only. Data stays outside the repository and numbers are
not for marketing.

    python3 -I bench/run_loghub.py --data ../logveer-data \
        --logjuicer /path/to/logjuicer --out bench/results/loghub-<date>.json

BGL (line-level alert labels):
  The log is cut into windows of --window lines. A "bad" window has alerts,
  the first one at least 20% in, and alerts make up at most 20% of it. Its
  baselines are the two most recent alert-free windows before it. Labels are
  stripped before the tools see the text. Alert-free triples measure false
  alarms.

  Per pair, for each tool:
    first_exact   first flagged line == first alert line
    first_near    first flagged line within 50 lines of the first alert
    first_alert   first flagged line is an alert line
    hit1 / hit10  top 1 / top 10 flagged results include an alert line
                  (Logveer: items by severity, using each item's first bad
                  line; LogJuicer: anomalies in report order)
    prec10        share of the top 10 that are alert lines
    flagged       Logveer: items; LogJuicer: anomaly lines

Hadoop (job-level labels only, a weak proxy):
  A failed job's ApplicationMaster log vs the normal runs of the same program.
  hit5 = a WARN/ERROR/FATAL or exception line among the top 5 results.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGVEER = os.path.join(ROOT, "target", "release", "logveer")


def timed(cmd):
    """Run under /usr/bin/time -l; return (stdout, wall_ms, max_rss_mb)."""
    t = time.perf_counter()
    p = subprocess.run(["/usr/bin/time", "-l"] + cmd, capture_output=True, text=True)
    wall = (time.perf_counter() - t) * 1000
    if p.returncode != 0:
        sys.exit(f"{' '.join(cmd)} failed:\n{p.stderr[-2000:]}")
    m = re.search(r"(\d+)\s+maximum resident set size", p.stderr)
    rss = int(m.group(1)) / 1048576 if m else None
    return p.stdout, round(wall), round(rss, 1) if rss else None


def run_logveer(goods, bad, extra=()):
    args = [LOGVEER, "diff", "--json", "--top", "200", *extra]
    for g in goods:
        args += ["--good", g]
    out, wall, rss = timed(args + ["--bad", bad])
    v = json.loads(out)
    items = [it.get("first_bad_line") for it in v["items"]]
    fd = (v["first_divergence"] or {}).get("line")
    first = fd if fd is not None else next((x for x in items if x), None)
    return {"first": first, "ranked": items, "texts": [it.get("first_bad_text", it["pattern"]) for it in v["items"]],
            "flagged": v["items_total"], "timing": v["timing_total"], "wall_ms": wall, "rss_mb": rss}


def run_logjuicer(lj, goods, bad, tmp):
    d = tempfile.mkdtemp(dir=tmp)
    dirs = []
    for i, f in enumerate(goods + [bad]):
        sub = os.path.join(d, f"g{i}" if i < len(goods) else "bad")
        os.makedirs(sub)
        os.link(f, os.path.join(sub, "app.log"))
        dirs.append(sub)
    rep = os.path.join(d, "r.json")
    _, wall, rss = timed([lj, "--report", rep, "diff"] + dirs)
    r = json.load(open(rep))
    anoms = [a["anomaly"] for lr in r["log_reports"] for a in lr["anomalies"]]
    pos = [a["pos"] for a in anoms]
    return {"first": min(pos) if pos else None, "ranked": pos, "texts": [a["line"] for a in anoms],
            "flagged": len(pos), "wall_ms": wall, "rss_mb": rss}


def score_lines(res, alerts, first_alert):
    top10 = [x for x in res["ranked"][:10]]
    return {
        "first_line": res["first"],
        "first_exact": res["first"] == first_alert,
        "first_near": res["first"] is not None and abs(res["first"] - first_alert) <= NEAR,
        "first_alert": res["first"] in alerts,
        "hit1": bool(top10) and top10[0] in alerts,
        "hit10": any(x in alerts for x in top10),
        "prec10": round(sum(x in alerts for x in top10) / len(top10), 3) if top10 else 0.0,
        "flagged": res["flagged"],
        "wall_ms": res["wall_ms"],
        "rss_mb": res["rss_mb"],
    }


def bgl(data, window, max_pairs, max_fp, lj, tmp):
    path = os.path.join(data, "BGL", "BGL.log")
    alerts = {}
    with open(path, "rb") as f:
        for i, line in enumerate(f):
            if not line.startswith(b"- "):
                alerts.setdefault(i // window, []).append(i % window + 1)
    n_windows = (i // window) + 1
    clean = [w for w in range(n_windows - 1) if w not in alerts]  # last window may be short
    bad = [
        w
        for w in range(n_windows - 1)
        if w in alerts and alerts[w][0] > 0.2 * window and len(alerts[w]) <= 0.2 * window
        and sum(c < w for c in clean) >= 2
    ][:max_pairs]
    fp_bad = [c for c in clean if sum(x < c for x in clean) >= 2]
    step = max(1, len(fp_bad) // max_fp)
    fp_bad = fp_bad[::step][:max_fp]
    need = set(bad) | set(fp_bad)
    for w in list(need):
        need.update([c for c in clean if c < w][-2:])

    files = {}
    with open(path, "rb") as f:
        outs = {}
        for i, line in enumerate(f):
            w = i // window
            if w in need:
                if w not in outs:
                    files[w] = os.path.join(tmp, f"bgl_{w}.log")
                    outs[w] = open(files[w], "wb")
                outs[w].write(line.split(b" ", 1)[1])  # drop the label column
        for o in outs.values():
            o.close()

    rows, fps = [], []
    for w in bad:
        base = [files[c] for c in [c for c in clean if c < w][-2:]]
        al = set(alerts[w])
        row = {"window": w, "alerts": len(al), "first_alert": alerts[w][0]}
        row["logveer"] = score_lines(run_logveer(base, files[w]), al, alerts[w][0])
        if lj:
            row["logjuicer"] = score_lines(run_logjuicer(lj, base, files[w], tmp), al, alerts[w][0])
        rows.append(row)
        print("BGL", json.dumps(row), flush=True)
    for w in fp_bad:
        base = [files[c] for c in [c for c in clean if c < w][-2:]]
        lf = run_logveer(base, files[w])
        row = {"window": w, "logveer_items": lf["flagged"], "logveer_timing": lf["timing"]}
        if lj:
            row["logjuicer_lines"] = run_logjuicer(lj, base, files[w], tmp)["flagged"]
        fps.append(row)
        print("BGL-FP", json.dumps(row), flush=True)
    return rows, fps


NEAR = 50  # lines; BGL labels miss many precursors (e.g. a FATAL a few lines earlier)

LEVEL = re.compile(r"\b(WARN|ERROR|FATAL)\b|Exception|Error:")


def hadoop(data, lj, tmp):
    root = os.path.join(data, "Hadoop")
    labels, prog, kind = {}, None, None
    for line in open(os.path.join(root, "abnormal_label.txt")):
        line = line.strip()
        if line.startswith("### "):
            prog = line[4:]
        elif line.endswith(":"):
            kind = line[:-1]
        elif line.startswith("+ "):
            labels[line[2:]] = (prog, kind)
    am = lambda app: os.path.join(root, app, sorted(os.listdir(os.path.join(root, app)))[0])
    rows = []
    for app, (p, k) in sorted(labels.items()):
        if k == "Normal":
            continue
        normals = [a for a, (pp, kk) in labels.items() if pp == p and kk == "Normal"][:2]
        if len(normals) < 1:
            continue
        goods, bad = [am(a) for a in normals], am(app)
        row = {"app": app, "program": p, "failure": k}
        for name, res in [("logveer", run_logveer(goods, bad))] + (
            [("logjuicer", run_logjuicer(lj, goods, bad, tmp))] if lj else []
        ):
            row[name] = {
                "hit5": any(LEVEL.search(t or "") for t in res["texts"][:5]),
                "flagged": res["flagged"],
                "wall_ms": res["wall_ms"],
            }
        rows.append(row)
        print("Hadoop", json.dumps(row), flush=True)
    return rows


def mean(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 3) if xs else None


def median(xs):
    xs = sorted(x for x in xs if x is not None)
    return xs[len(xs) // 2] if xs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--logjuicer", default=None)
    ap.add_argument("--window", type=int, default=20000)
    ap.add_argument("--pairs", type=int, default=40)
    ap.add_argument("--fp", type=int, default=20)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if not os.path.exists(LOGVEER):
        sys.exit("build first: cargo build --release -p logveer-cli")

    with tempfile.TemporaryDirectory() as tmp:
        rows, fps = bgl(a.data, a.window, a.pairs, a.fp, a.logjuicer, tmp)
        hrows = hadoop(a.data, a.logjuicer, tmp)

    tools = ["logveer"] + (["logjuicer"] if a.logjuicer else [])
    summary = {"bgl": {"pairs": len(rows), "window_lines": a.window}, "bgl_fp": {"pairs": len(fps)}, "hadoop": {"jobs": len(hrows)}}
    for t in tools:
        summary["bgl"][t] = {
            k: mean([r[t][k] for r in rows]) for k in ["first_exact", "first_near", "first_alert", "hit1", "hit10", "prec10"]
        }
        summary["bgl"][t]["flagged_median"] = median([r[t]["flagged"] for r in rows])
        summary["bgl"][t]["wall_ms_median"] = median([r[t]["wall_ms"] for r in rows])
        summary["bgl"][t]["rss_mb_median"] = median([r[t]["rss_mb"] for r in rows])
        summary["hadoop"][t] = {
            "hit5": mean([r[t]["hit5"] for r in hrows]),
            "flagged_median": median([r[t]["flagged"] for r in hrows]),
        }
    summary["bgl_fp"]["logveer_items_mean"] = mean([r["logveer_items"] for r in fps])
    summary["bgl_fp"]["logveer_items_zero"] = mean([r["logveer_items"] == 0 for r in fps])
    if a.logjuicer:
        summary["bgl_fp"]["logjuicer_lines_mean"] = mean([r["logjuicer_lines"] for r in fps])
        summary["bgl_fp"]["logjuicer_lines_zero"] = mean([r["logjuicer_lines"] == 0 for r in fps])
    print(json.dumps(summary, indent=2))
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        json.dump({"summary": summary, "bgl": rows, "bgl_fp": fps, "hadoop": hrows}, open(a.out, "w"), indent=2)


if __name__ == "__main__":
    main()
