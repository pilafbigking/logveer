#!/usr/bin/env python3
"""Non-circular issue benchmark for domain packs (`logveer diff --domain`).

Why a new harness: `run_exhaustive_audit.py` passes the issue *title* as
`--hint` and also takes its ground-truth words mostly from the title, so a
"hit" can be the hint echoing back (in a 400-issue sample every case's ground
truth contained title words). Here:

* ground truth = identifier-like words from the resolution discussion that
  are NOT in the title (versions, hashes, URLs and paths dropped);
* cases are split by a stable hash of repo#number into `dev` (tune rules
  here) and `test` (report only, look at it last);
* each case runs with the title as hint and without any hint;
* a grep baseline (first 10 distinct error-looking lines of the bad file)
  shows what a plain `grep -i error` would have found.

Domain modes: `none` (no --domain), `matched` (the case's product domain),
`wrong` (a fixed different domain, to measure harm from a wrong pick).

Example:
  python3 bench/run_domain_eval.py --split dev --per-domain 150 --modes none,matched \
      --out bench/results/domain-eval-dev.json
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "logveer")
DATA_ROOT = os.environ.get("LOGVEER_DATA_ROOT", "")
CLEAN_INDEX = os.environ.get("LOGVEER_CLEAN_INDEX") or (
    os.path.join(DATA_ROOT, "issue-benchmarks", "clean_benchmark_index.jsonl") if DATA_ROOT else ""
)
TMP_ROOT = "/tmp/lv_domain_eval"

# Benchmark topic -> product domain (the 10 domains offered to users).
DOMAIN_MAP = {
    "mobile_android": "android",
    "mobile_ios": "ios",  # reported separately; no product domain pack for iOS
    "modem_4g5g": "modem",
    "telecom_5g_core": "modem",
    "web_runtime_lang": "backend",
    "ai_ml_infra": "backend",
    "saas_collab_erp": "backend",
    "blockchain_fin": "backend",
    "database": "data",
    "distributed_data": "data",
    "storage_filesystem": "data",
    "cloud_k8s": "k8s",
    "virtualization": "k8s",
    "observability": "k8s",
    "network_proxy": "network",
    "linux_kernel_os": "linux",
    "hpc_scheduler": "linux",
    "iot_embedded": "embedded",
    "robotics_automotive": "embedded",
    "ci_devtools": "ci",
}
# A deliberately unrelated domain for the "wrong pick" check.
WRONG_OF = {
    "android": "linux", "modem": "ci", "backend": "embedded", "data": "android",
    "k8s": "embedded", "network": "ci", "linux": "backend", "embedded": "data",
    "ci": "network", "general": "modem",
}

STOP = {
    "this", "that", "with", "from", "have", "been", "were", "when", "what", "which", "there",
    "their", "would", "could", "should", "thanks", "thank", "please", "issue", "issues", "error",
    "errors", "fixed", "fixes", "using", "used", "also", "just", "still", "same", "here", "work",
    "works", "working", "version", "release", "released", "github", "commit", "merged", "closing",
    "closed", "duplicate", "comment", "comments", "think", "maybe", "about", "after", "before",
    "into", "only", "some", "other", "more", "does", "doesn", "didn", "will", "your", "they",
    "them", "then", "than", "like", "need", "needs", "make", "made", "file", "files", "line",
    "lines", "logs", "test", "tests", "problem", "update", "updated", "latest", "main", "master",
}
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{3,40}")
VERSIONISH = re.compile(r"^v?\d+([._-]\d+)+|^[0-9a-f]{7,}$|\.(md|html|png|jpg)$", re.I)
ERRORISH = re.compile(r"error|fail|fatal|panic|exception|crash|abort|timeout|timed out|refused|denied|oom|killed|segfault", re.I)


def tokens(text: str) -> set[str]:
    out = set()
    for m in TOKEN_RE.findall(text or ""):
        low = m.lower().rstrip(".:-")
        if len(low) < 4 or low in STOP or low.startswith("http") or VERSIONISH.search(low):
            continue
        out.add(low)
    return out


def identifierish(tok: str, raw_text: str) -> bool:
    # Same rule as the old "strict" set, applied to the original spelling.
    for m in TOKEN_RE.findall(raw_text):
        if m.lower().rstrip(".:-") == tok:
            if "_" in m or ":" in m or "." in m or any(c.isdigit() for c in m) or any(c.isupper() for c in m[1:]):
                return True
    return False


def ground_truth(meta: dict) -> tuple[set[str], set[str]]:
    title = meta.get("title") or ""
    rc = meta.get("resolution_comments") or []
    rc_txt = " ".join((c.get("body") or "")[:600] for c in rc[:5] if isinstance(c, dict))
    loose = tokens(rc_txt) - tokens(title)
    strict = {t for t in loose if identifierish(t, rc_txt)}
    return loose, strict


def split_of(rec: dict) -> str:
    h = hashlib.sha1(f"{rec['repo']}#{rec['number']}".encode()).digest()[0]
    return "dev" if h % 2 == 0 else "test"


def run(args: list[str], timeout: int = 60) -> tuple[dict | None, str | None, float]:
    t = time.perf_counter()
    try:
        p = subprocess.run([BIN] + args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "timeout", time.perf_counter() - t
    ms = (time.perf_counter() - t) * 1000
    if p.returncode != 0:
        return None, (p.stderr or p.stdout).strip().splitlines()[-1][:160] if (p.stderr or p.stdout).strip() else f"rc={p.returncode}", ms
    try:
        return json.loads(p.stdout), None, ms
    except json.JSONDecodeError:
        return None, "bad json", ms


def rank(texts: list[str], gt: set[str]) -> int | None:
    if not gt:
        return None
    for i, t in enumerate(texts[:10], 1):
        low = t.lower()
        if any(g in low for g in gt):
            return i
    return 0


def grep_baseline(bad: str) -> list[str]:
    res = subprocess.run([BIN, "view", bad, "--limit", "200000"], capture_output=True, text=True, timeout=60)
    seen, out = set(), []
    for line in res.stdout.splitlines():
        if ERRORISH.search(line):
            key = re.sub(r"\d+", "#", line)[:200]
            if key not in seen:
                seen.add(key)
                out.append(line)
                if len(out) == 10:
                    break
    return out


def eval_case(job):
    rec, pdom, modes = job
    try:
        meta = json.load(open(os.path.join(rec["dir"], "issue.json"), encoding="utf-8"))
    except Exception as e:
        return {"err": f"meta:{e}"}
    loose, strict = ground_truth(meta)
    if not loose:
        return {"skip": "no_gt"}
    out = {"key": f"{rec['repo']}#{rec['number']}", "pdom": pdom, "mode": rec["mode"],
           "n_loose": len(loose), "n_strict": len(strict), "runs": {}}
    os.makedirs(TMP_ROOT, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=TMP_ROOT) as td:
        if rec["mode"] in ("pair", "multi_file") and len(rec["valid_files"]) >= 2:
            gp = os.path.join(rec["dir"], rec["good_file"] or rec["valid_files"][0]["name"])
            bp = os.path.join(rec["dir"], rec["bad_file"] or rec["valid_files"][1]["name"])
        else:
            gp = os.path.join(td, "empty_baseline.log")
            open(gp, "w").close()
            bp = os.path.join(rec["dir"], rec["valid_files"][0]["name"])
        try:
            g = grep_baseline(bp)
            out["runs"]["grep"] = {"l": rank(g, loose), "s": rank(g, strict)}
        except Exception:
            out["runs"]["grep"] = {"err": "grep"}
        for dmode in modes:
            dom = None if dmode == "none" else (pdom if dmode == "matched" else WRONG_OF[pdom])
            if dmode != "none" and dom == "general":
                continue
            for hint in ("title", "nohint"):
                a = ["diff", "--json", "--top", "10", "--good", gp, "--bad", bp]
                if hint == "title":
                    a += ["--hint", rec["title"]]
                if dom:
                    a += ["--domain", dom]
                res, err, ms = run(a)
                tag = f"{dmode}/{hint}"
                if err:
                    out["runs"][tag] = {"err": err}
                    continue
                texts = [((it.get("pattern") or "") + " " + (it.get("first_bad_text") or "") + " " + (it.get("module") or ""))
                         for it in res.get("items") or []]
                out["runs"][tag] = {"l": rank(texts, loose), "s": rank(texts, strict), "ms": round(ms), "n": len(texts)}
    return out


def summarize(cases: list[dict]) -> dict:
    agg = collections.defaultdict(lambda: collections.defaultdict(lambda: {"n": 0, "l1": 0, "l5": 0, "l10": 0, "sn": 0, "s1": 0, "s5": 0, "s10": 0, "err": 0}))
    for c in cases:
        for tag, r in c["runs"].items():
            for dom in (c["pdom"], "ALL"):
                a = agg[dom][tag]
                if "err" in r:
                    a["err"] += 1
                    continue
                a["n"] += 1
                for k, v in (("l", r["l"]),):
                    if v:
                        a["l1"] += v == 1
                        a["l5"] += v <= 5
                        a["l10"] += v <= 10
                if r["s"] is not None:
                    a["sn"] += 1
                    if r["s"]:
                        a["s1"] += r["s"] == 1
                        a["s5"] += r["s"] <= 5
                        a["s10"] += r["s"] <= 10
    out = {}
    for dom, tags in sorted(agg.items()):
        out[dom] = {}
        for tag, a in sorted(tags.items()):
            n, sn = max(a["n"], 1), max(a["sn"], 1)
            out[dom][tag] = {
                "n": a["n"], "err": a["err"], "strict_n": a["sn"],
                "loose": [round(a["l1"] / n * 100, 1), round(a["l5"] / n * 100, 1), round(a["l10"] / n * 100, 1)],
                "strict": [round(a["s1"] / sn * 100, 1), round(a["s5"] / sn * 100, 1), round(a["s10"] / sn * 100, 1)],
            }
    return out


def main() -> None:
    global BIN
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["dev", "test"], default="dev")
    ap.add_argument("--per-domain", type=int, default=150, help="cases per product domain (0 = all)")
    ap.add_argument("--modes", default="none", help="comma list of none,matched,wrong")
    ap.add_argument("--domains", default="", help="only these product domains")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--bin", default=BIN, help="logveer binary to test")
    ap.add_argument("--index", default=CLEAN_INDEX, help="clean_benchmark_index.jsonl (or set LOGVEER_CLEAN_INDEX / LOGVEER_DATA_ROOT)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    BIN = a.bin
    if not a.index or not os.path.exists(a.index):
        sys.exit(f"missing index file: {a.index!r} (pass --index or set LOGVEER_CLEAN_INDEX / LOGVEER_DATA_ROOT)")
    modes = [m for m in a.modes.split(",") if m]
    want = {d for d in a.domains.split(",") if d}

    rows = [json.loads(l) for l in open(a.index, encoding="utf-8")]
    by_dom = collections.defaultdict(list)
    for r in rows:
        pdom = DOMAIN_MAP.get(r["domain"], "general")
        if split_of(r) == a.split and (not want or pdom in want):
            by_dom[pdom].append(r)
    rng = random.Random(a.seed)
    jobs = []
    for pdom, rs in sorted(by_dom.items()):
        rs = sorted(rs, key=lambda r: (r["repo"], str(r["number"])))
        if a.per_domain:
            rs = rng.sample(rs, min(a.per_domain, len(rs)))
        jobs += [(r, pdom, modes) for r in rs]
    print(f"{a.split}: {len(jobs)} cases over {len(by_dom)} domains, modes={modes}", flush=True)

    t0 = time.time()
    cases, skipped, errs = [], collections.Counter(), collections.Counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for i, res in enumerate(ex.map(eval_case, jobs), 1):
            if "skip" in res:
                skipped[res["skip"]] += 1
            elif "err" in res:
                errs[res["err"][:60]] += 1
            else:
                cases.append(res)
            if i % 200 == 0:
                print(f"  {i}/{len(jobs)} ({time.time() - t0:.0f}s)", flush=True)
    out = {
        "bin": os.path.basename(a.bin),
        "split": a.split, "per_domain": a.per_domain, "modes": modes, "seed": a.seed,
        "cases": len(cases), "skipped": dict(skipped), "errors": dict(errs),
        "elapsed_s": round(time.time() - t0, 1),
        "summary": summarize(cases),
        "per_case": cases,
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(out, open(a.out, "w"), ensure_ascii=False, indent=1)
    s = out["summary"].get("ALL", {})
    for tag, v in s.items():
        print(f"ALL {tag:18} n={v['n']:5} loose@1/5/10={v['loose']} strict(n={v['strict_n']})@1/5/10={v['strict']}")


if __name__ == "__main__":
    sys.exit(main())
