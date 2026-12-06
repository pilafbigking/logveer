#!/usr/bin/env python3
"""Synthetic benchmark: does `logveer diff` find the injected faults, and how
quiet is it on good-vs-good? Uses `logveer sample` ground truth (truth.json).

    cargo build --release -p logveer-cli
    python3 -I bench/run_synth.py --seeds 5 --size-mb 10 --out bench/results/synth.json

Metrics per seed:
  error_rank        rank of the injected error template in `items` (1 = top)
  divergence_exact  first divergence line == injected error line
  drift_found       RSSI template reported as NumericDrift
  stall_found       DNS stall reported as a timing regression on the right line
  fp_items          items reported when the "bad" file is another good run
  elapsed_ms        index + diff time reported by logveer
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "logveer")


def run(args):
    out = subprocess.run([BIN] + args, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"logveer {' '.join(args)} failed:\n{out.stderr}")
    return out.stdout


def diff(goods, bad):
    args = ["diff", "--json", "--top", "200"]
    for g in goods:
        args += ["--good", g]
    args += ["--bad", bad]
    t = time.perf_counter()
    v = json.loads(run(args))
    v["_wall_ms"] = round((time.perf_counter() - t) * 1000)
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--size-mb", type=int, default=10)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if not os.path.exists(BIN):
        sys.exit("build first: cargo build --release -p logveer-cli")

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for seed in range(1, a.seeds + 1):
            d = os.path.join(tmp, f"s{seed}")
            run(["sample", "--out", d, "--size-mb", str(a.size_mb), "--seed", str(seed)])
            truth = json.load(open(os.path.join(d, "truth.json")))["bad.log"]
            g = [os.path.join(d, "good0.log"), os.path.join(d, "good1.log")]
            v = diff(g, os.path.join(d, "bad.log"))
            items = v["items"]
            rank = next((i + 1 for i, it in enumerate(items) if "handshake failed" in it["pattern"]), None)
            drift = any(it["category"] == "NumericDrift" and "rssi" in it["pattern"] for it in items)
            stall = any(
                t["to"].startswith("dns resolved") and t["bad_lines"][1] == truth["stall_line"]
                for t in v["timing"]
            )
            fp = diff(g[:1], g[1])
            rows.append(
                {
                    "seed": seed,
                    "error_rank": rank,
                    "divergence_exact": (v["first_divergence"] or {}).get("line") == truth["error_line"],
                    "drift_found": drift,
                    "stall_found": stall,
                    "fp_items": fp["items_total"],
                    "fp_timing": fp["timing_total"],
                    "elapsed_ms": v["elapsed_ms"],
                    "wall_ms": v["_wall_ms"],
                }
            )
            print(json.dumps(rows[-1]))

    n = len(rows)
    summary = {
        "seeds": n,
        "size_mb_good": a.size_mb,
        "size_mb_bad": a.size_mb * 3 // 2,
        "error_top1": sum(r["error_rank"] == 1 for r in rows) / n,
        "error_top10": sum(r["error_rank"] is not None and r["error_rank"] <= 10 for r in rows) / n,
        "divergence_exact": sum(r["divergence_exact"] for r in rows) / n,
        "drift_found": sum(r["drift_found"] for r in rows) / n,
        "stall_found": sum(r["stall_found"] for r in rows) / n,
        "fp_items_mean": sum(r["fp_items"] for r in rows) / n,
        "fp_timing_mean": sum(r["fp_timing"] for r in rows) / n,
        "elapsed_ms_median": sorted(r["elapsed_ms"] for r in rows)[n // 2],
        "rows": rows,
    }
    print(json.dumps({k: v for k, v in summary.items() if k != "rows"}, indent=2))
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w") as f:
            json.dump(summary, f, indent=2)


if __name__ == "__main__":
    main()
