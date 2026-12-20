#!/usr/bin/env python3
"""Clue-region coverage within a budget: does a small clue pack contain the fault?

Product goal (2026-12-10): Logveer does not have to name the root cause; it
hands an engineer a few short regions of the bad log ("clues") to paste into
an AI prompt. So the metric is: within K regions and B bytes, is some fault
line inside a region or within +-N lines of one?

Regions come from either
  * `logveer diff --json` (default): each ranked item -> its first bad line
    +-CTX lines (items without a bad line, e.g. Vanished, are skipped), or
  * `logveer clues --json` (`--source clues`, format not final): read by
    `regions_from_clues`, a list of regions with bad-log start/end lines.
Regions are taken in rank order; overlapping ones are merged (a region that
adds no new line is not counted); a region that does not fit the remaining
byte budget is trimmed to the lines nearest its anchor. Each line costs its
length + 1, capped at 512 bytes (a clue pack truncates long lines).

Datasets (each skipped when its data is missing):
  cidiff     CiDiff 100 hand-labelled pairs (labelled failure lines).
  human      human root-cause labels (bench/results/human-labels-large-dev*):
             accepted template hashes mapped back to every line of those
             templates in the bad log.
  issues     issue pairs from the corpus with comparability labels
             (bench/results/comparability-labels-2026-12-10.json): hand-set
             fault lines where the reviewer could judge, reported per hand
             label; `issues_auto`: a weak automatic truth (bad lines naming an
             identifier from the resolution discussion) over all pairs, per
             heuristic label.
  xplatform  cross-platform Android directory pairs
             (bench/results/xplatform-labels-2026-12-10.json; synthetic ones
             are generated on demand by bench/gen_xplatform.py). Run with the
             user's one-line description as --hint, and again without
             (`xplatform_nohint`).
  bugreport  whole-device Android bugreport pairs
             (bench/results/bugreport-labels-2026-12-11.json): bad = an issue's
             bugreport, good = a healthy bugreport or another issue's unrelated
             one, mostly on another chip vendor. Run with the hint that does not
             name the package (`bugreport`) and with the one that does
             (`bugreport_pkg`); grouped by good_kind, platform direction
             (good vendor -> bad vendor) and fault kind. `bugreport_crashlist`
             is the reference rule: the first 5 FATAL EXCEPTION / Fatal signal /
             ANR in lines of the bad log in file order, each +-CTX lines.
  dualphone  the dual-phone silent-fault golden set
             (bench/results/dualphone-labels-2026-12-11.json, recorded with
             bench/android/lf_dual.ps1 on a Qualcomm and a MediaTek phone; logs
             in ../logfork-data/android/dualphone): whole-device logcat
             (`dualphone`; copies without the recorder's own `adbd ... am start`
             line, which names the fault flag) and filtered to the test app (`dualphone_app`: copies
             keeping the app's pid from `Start proc` plus lines naming the
             package, since `clues --app` names the target app without
             filtering; fault lines follow by their hash); grouped by scenario, same/cross phone,
             direction and class (silent / control / good-vs-good). With
             both sources, `dualphone_pack` adds per pair what the K5_B4096
             pack says: region scores (false positives on good-vs-good pairs)
             and whether the vanished lines of missing/noise are listed.
             `--datasets dualphone_single` runs the same cases with an empty
             good log (`dualphone_single`, `dualphone_app_single`) and, when
             run together with `dualphone`, prints paired vs single-file
             coverage and the silent pairs only the paired run covers.

    python3 -I bench/run_region_eval.py --out bench/results/region-eval-<date>.json
"""

import argparse
import bisect
import collections
import concurrent.futures
import csv
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "bench")
BIN = os.path.join(ROOT, "target", "release", "logveer")
DATA = os.path.join(os.path.dirname(ROOT), "logfork-data")
if not os.path.isdir(DATA):  # worktree: .claude/worktrees/<name>
    DATA = os.path.normpath(os.path.join(ROOT, "..", "..", "..", "..", "logfork-data"))
ISSUE_ROOT = os.environ.get("LOGVEER_ISSUE_ROOT") or os.path.join(os.environ.get("LOGVEER_DATA_ROOT", ""), "issue-benchmarks")
# Labels built on third-party logs are kept outside the public repository:
# LOGVEER_INTERNAL_RESULTS points at the folder that holds them.
INTERNAL = os.environ.get("LOGVEER_INTERNAL_RESULTS") or os.path.join(BENCH, "results")
HUMAN = [os.path.join(INTERNAL, f"human-labels-large-dev{s}-2026-12-10.json") for s in ("", "-2", "-3")]
COMPAR = os.path.join(INTERNAL, "comparability-labels-2026-12-10.json")
XPLAT = os.path.join(INTERNAL, "xplatform-labels-2026-12-10.json")
BUGREPORT = os.path.join(INTERNAL, "bugreport-labels-2026-12-11.json")
DUALPHONE = os.environ.get("DUALPHONE_LABELS") or os.path.join(BENCH, "results", "dualphone-labels-2026-12-11.json")
DUALPHONE_ROOT = os.environ.get("DUALPHONE_ROOT") or os.path.join(DATA, "android", "dualphone")
PROBE_PKG = "dev.logveer.probe"
HIGH_SCORE = 1.0  # a clue region at or above this counts as "high-score" on good-vs-good pairs
VANISHED = {"missing": re.compile(r"sync committed|feed shown"), "noise": re.compile(r"token refreshed")}

CTX = 5
LINE_CAP = 512
KS, BS, NS = (3, 5, 10), (2048, 4096, 8192), (0, 5, 20)
K0, B0 = 5, 4096
TIMEOUT = 600


# ---------------------------------------------------------------- regions

def regions_from_diff(v, ctx=CTX):
    """[(start, end, anchor)] 1-based inclusive bad-log lines, rank order."""
    out = []
    for it in v.get("items") or []:
        a = it.get("first_bad_line")
        if a:
            out.append((max(1, a - ctx), a + ctx, a))
    return out


def regions_from_clues(v):
    """Adapter for `logveer clues --json` (format not final). Accepts a list
    under `regions` / `clues` / `items`; each region gives its bad-log lines as
    start/end, bad_start/bad_end, {bad: {start, end}}, lines: [s, e] or line."""
    seq = v if isinstance(v, list) else next((v[k] for k in ("regions", "clues", "items") if isinstance(v.get(k), list)), [])
    out = []
    for r in seq:
        if "bad_start_line" in r:  # clues.rs v1: the lines actually shown to the AI
            shown = [x["line_no"] for x in r.get("bad_excerpt") or []] or [r["bad_start_line"], r["bad_end_line"]]
            out.append((min(shown), max(shown), int(r["bad_start_line"])))
            continue
        src = r.get("bad") if isinstance(r.get("bad"), dict) else r
        s = src.get("start") or src.get("bad_start") or src.get("start_line")
        e = src.get("end") or src.get("bad_end") or src.get("end_line")
        if s is None and isinstance(src.get("lines"), list) and src["lines"]:
            s, e = src["lines"][0], src["lines"][-1]
        if s is None:
            s = e = src.get("line") or src.get("first_bad_line")
        if s is None:
            continue
        e = e or s
        a = src.get("anchor") or s
        out.append((int(s), int(e), int(a)))
    return out


# ---------------------------------------------------------------- logveer

def run_json(args, timeout=TIMEOUT):
    try:
        p = subprocess.run([BIN] + args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    if p.returncode != 0:
        tail = (p.stderr or p.stdout).strip().splitlines()
        return None, (tail[-1][:200] if tail else f"rc={p.returncode}")
    try:
        return json.loads(p.stdout), None
    except json.JSONDecodeError:
        return None, "bad json"


VIEW_LINE = re.compile(r"^\s*(\d+)  (.*)$")


def view(path, start, count):
    """{line_no: text} via `logveer view` (same numbering as diff, archives too)."""
    p = subprocess.run([BIN, "view", path, "--from", str(start), "--limit", str(count)],
                       capture_output=True, text=True, errors="replace", timeout=TIMEOUT)
    out = {}
    for ln in p.stdout.splitlines():  # the header goes to stderr
        m = VIEW_LINE.match(ln)
        if m:
            out[int(m.group(1))] = m.group(2)
    return out


def analyse(good, bad, source, extra=()):
    goods = good if isinstance(good, list) else [good]
    cmd = ["clues" if source == "clues" else "diff", "--json", "--top", "50", *extra]
    for g in goods:
        cmd += ["--good", g]
    cmd += ["--bad", bad]
    v, err = run_json(cmd)
    if err:
        return None, err
    return (regions_from_clues(v) if source == "clues" else regions_from_diff(v)), None


def line_costs(bad, regions, kmax=max(KS)):
    """Byte cost of every line the first regions could use."""
    cost, need = {}, []
    for s, e, _ in regions[: kmax * 3]:
        need.append((s, e))
    need.sort()
    merged = []
    for s, e in need:
        if merged and s <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    for s, e in merged:
        for n, t in view(bad, s, e - s + 1).items():
            cost[n] = min(LINE_CAP, len(t.encode()) + 1)
    return cost


# ---------------------------------------------------------------- scoring

def select(regions, cost, K, B):
    """Lines chosen within K regions / B bytes, and the bytes used."""
    chosen, used, k = set(), 0, 0
    for s, e, a in regions:
        if k >= K or used >= B:
            break
        new = [n for n in range(s, e + 1) if n in cost and n not in chosen]
        if not new:
            continue
        new.sort(key=lambda n: (abs(n - a), n))
        add = []
        for n in new:
            if used + cost[n] > B:
                break
            add.append(n)
            used += cost[n]
        if not add:
            break
        chosen.update(add)
        k += 1
    return sorted(chosen), used


def covered(lines, truth, N):
    for t in truth:
        i = bisect.bisect_left(lines, t - N)
        if i < len(lines) and lines[i] <= t + N:
            return True
    return False


def score_case(regions, cost, truth):
    res = {}
    combos = {(K0, b) for b in BS} | {(k, B0) for k in KS}
    for K, B in combos:
        lines, used = select(regions, cost, K, B)
        res[f"K{K}_B{B}"] = {"bytes": used, **{f"N{N}": covered(lines, truth, N) for N in NS}}
    return res


def summarize(rows):
    rows = [r for r in rows if "score" in r]
    if not rows:
        return {"cases": 0}
    out = {"cases": len(rows)}
    for key in rows[0]["score"]:
        out[key] = {f"N{N}": round(100 * sum(r["score"][key][f"N{N}"] for r in rows) / len(rows), 1) for N in NS}
        out[key]["median_bytes"] = statistics.median(r["score"][key]["bytes"] for r in rows)
    return out


def table(name, s):
    if not s.get("cases"):
        return f"{name}: no cases"
    lines = [f"{name}  (n={s['cases']})", f"  {'budget':14} {'N=0':>6} {'N=5':>6} {'N=20':>6} {'med bytes':>10}"]
    order = [f"K{k}_B{B0}" for k in KS] + [f"K{K0}_B{b}" for b in BS if b != B0]
    for key in [k for k in order if k in s] or [k for k in s if k.startswith("K")]:
        x = s[key]
        lines.append(f"  {key:14} {x['N0']:6.1f} {x['N5']:6.1f} {x['N20']:6.1f} {x['median_bytes']:10.0f}")
    return "\n".join(lines)


def evaluate(case, source):
    """case: key, good (path or list), bad, truth (set of bad lines), extra args."""
    row = {k: case[k] for k in case if k in ("key", "group", "groups", "synthetic", "relocated", "lost")}
    row["truth_lines"] = len(case["truth"])
    if not case["truth"]:
        row["skip"] = "no truth"
        return row
    if source == "clues":
        return evaluate_clues(case, row)
    regions, err = analyse(case["good"], case["bad"], source, case.get("extra", ()))
    if err:
        row["error"] = err
        return row
    cost = line_costs(case["bad"], regions)
    row["regions"] = len(regions)
    row["score"] = score_case(regions, cost, case["truth"])
    return row


def evaluate_clues(case, row):
    """Run `logveer clues` at each budget and score only the bad lines it shows;
    bytes = the Markdown pack size it reports (what would be pasted to the AI)."""
    goods = case["good"] if isinstance(case["good"], list) else [case["good"]]
    res = {}
    for K, B in sorted({(K0, b) for b in BS} | {(k, B0) for k in KS}):
        cmd = ["clues", "--json", "--regions", str(K), "--budget", str(B), *case.get("extra", ())]
        for g in goods:
            cmd += ["--good", g]
        v, err = run_json(cmd + ["--bad", case["bad"]])
        if err:
            row["error"] = err
            return row
        lines = sorted({n for r in v.get("regions") or [] for s, e in r.get("shown_ranges") or [] for n in range(s, e + 1)})
        res[f"K{K}_B{B}"] = {"bytes": v.get("markdown_bytes", 0), **{f"N{N}": covered(lines, case["truth"], N) for N in NS}}
        row["regions"] = len(v.get("regions") or [])
    row["score"] = res
    return row


# ---------------------------------------------------------------- datasets

STAMP = re.compile(rb"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}.\d{7}Z ?)?")
ANSI = re.compile(rb"\x1b?\[(?:\d+)?(?:;\d+)*m")


def cidiff_cases(tmp):
    base = os.path.join(DATA, "cidiff")
    ann_path = os.path.join(base, "csv", "annotations.csv")
    if not os.path.exists(ann_path):
        return []
    ann = collections.defaultdict(set)
    for row in csv.DictReader(open(ann_path)):
        if row["type"] == "human":
            ann[row["path"]].add(int(row["line"]) + 1)  # 0-based over cleaned lines

    def clean(src, dst):  # as run_cidiff.py: ANSI and blank lines out
        with open(src, "rb") as f, open(dst, "wb") as o:
            for line in f.read().splitlines():
                line = ANSI.sub(b"", line)
                if line[STAMP.match(line).end():].strip():
                    o.write(line + b"\n")

    cases = []
    for path in sorted(ann):
        d = os.path.join(tmp, "cidiff", path.replace("/", "__"))
        os.makedirs(d, exist_ok=True)
        g, b = os.path.join(d, "success.log"), os.path.join(d, "failure.log")
        clean(os.path.join(base, "dataset", path, "success.log"), g)
        clean(os.path.join(base, "dataset", path, "failure.log"), b)
        cases.append({"key": path, "good": g, "bad": b, "truth": ann[path]})
    return cases


def human_cases(tmp):
    if not os.path.isdir(ISSUE_ROOT):
        return []
    empty = os.path.join(tmp, "empty.log")
    open(empty, "w").close()
    cases = []
    for f in HUMAN:
        if not os.path.exists(f):
            continue
        for c in json.load(open(f))["cases"]:
            if not c.get("accept"):
                continue
            goods = [os.path.join(ISSUE_ROOT, g) for g in c.get("good", [])]
            goods = [g if os.path.exists(g) else empty for g in goods] or [empty]
            cases.append({"key": c["key"], "group": os.path.basename(f), "good": goods,
                          "bad": os.path.join(ISSUE_ROOT, c["bad"]), "accept": set(c["accept"])})
    return cases


def human_truth(case):
    """Every bad line of an accepted template (same hash as run_human_eval.py)."""
    cmd = ["diff", "--json", "--all-lines", "--top", "100000"]
    for g in case["good"]:
        cmd += ["--good", g]
    v, err = run_json(cmd + ["--bad", case["bad"]])
    if err:
        return set()
    truth = set()
    for it in v.get("items") or []:
        h = hashlib.sha1((it.get("pattern") or "")[:300].encode()).hexdigest()[:16]
        if h in case["accept"]:
            truth.update(it.get("bad_lines") or [it.get("first_bad_line")])
    truth.discard(None)
    return truth


def ranges(spec):
    out = set()
    for s, e in spec or []:
        out.update(range(s, e + 1))
    return out


def issue_cases(auto):
    """auto=False: hand-reviewed pairs, hand-set fault lines, grouped by the hand label.
    auto=True: every pair, weak truth (bad lines naming an identifier from the
    resolution discussion, first 200k lines), grouped by the heuristic label."""
    if not (os.path.exists(COMPAR) and os.path.isdir(ISSUE_ROOT)):
        return []
    cases = []
    for c in json.load(open(COMPAR))["pairs"]:
        if not auto and not c.get("manual"):
            continue
        base = os.path.join(ISSUE_ROOT, c["dir"])
        cases.append({"key": c["key"], "group": c["auto"] if auto else c["manual"], "dir": base,
                      "good": os.path.join(base, c["good"]), "bad": os.path.join(base, c["bad"]),
                      "truth": set() if auto else ranges(c.get("fault_lines"))})
    return cases


def token_truth(case):
    sys.path.insert(0, BENCH)
    from run_domain_eval import ground_truth  # identifier words from the resolution, not in the title
    try:
        meta = json.load(open(os.path.join(case["dir"], "issue.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    _, strict = ground_truth(meta)
    if not strict:
        return set()
    lines = view(case["bad"], 1, 200000)
    return {n for n, t in lines.items() if any(w in t.lower() for w in strict)}


def xplat_cases(tmp, regen):
    if not os.path.exists(XPLAT):
        return []
    lab = json.load(open(XPLAT))
    cases = []
    synth = [p for p in lab["pairs"] if p.get("synthetic")]
    if synth:
        out = os.path.join(tmp, "xplatform")
        gen = os.path.join(BENCH, "gen_xplatform.py")
        subprocess.run([sys.executable, "-I", gen, "--out", out, "--check", XPLAT], check=True)
    for p in lab["pairs"]:
        root = os.path.join(tmp, "xplatform") if p.get("synthetic") else p.get("root", "")
        if not p.get("synthetic") and not (os.path.exists(os.path.join(root, p["bad"])) and os.path.exists(p["good"] if os.path.isabs(p["good"]) else os.path.join(root, p["good"]))):
            continue  # real data not mounted
        cases.append({"key": p["key"], "group": "synthetic" if p.get("synthetic") else "real",
                      "synthetic": bool(p.get("synthetic")),
                      "good": os.path.join(root, p["good"]), "bad": os.path.join(root, p["bad"]),
                      "truth": ranges(p["fault_lines"]), "extra": p.get("args", [])})
    return cases


CRASH_LIST = re.compile(r"FATAL EXCEPTION: |Fatal signal \d+ |\bANR in ")


def line_hash(text):
    """Anchor for a labelled line without storing its text."""
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def relocate(bad, fault):
    """Fault ranges in the current numbering. Each range stores the hash of its
    first line; if Logveer's bundle numbering changed (e.g. a different split of
    the bugreport text), the range moves to the nearest line with that hash.
    Returns (ranges, moved, lost)."""
    out, moved, lost, full = [], 0, 0, None
    for f in fault:
        s, e, h = f["lines"][0], f["lines"][1], f.get("sha1")
        if not h or line_hash(view(bad, s, 1).get(s, "")) == h:
            out.append((s, e))
            continue
        if full is None:
            full = collections.defaultdict(list)
            for n, t in view(bad, 1, 100000000).items():
                full[line_hash(t)].append(n)
        cand = full.get(h)
        if not cand:
            lost += 1
            continue
        n = min(cand, key=lambda x: abs(x - s))
        out.append((n, n + e - s))
        moved += 1
    return out, moved, lost


def bugreport_cases(with_pkg):
    if not (os.path.exists(BUGREPORT) and os.path.isdir(ISSUE_ROOT)):
        return []
    cases = []
    for p in json.load(open(BUGREPORT))["pairs"]:
        bad = os.path.join(ISSUE_ROOT, p["bad"])
        good = p["good"] if os.path.isabs(p["good"]) else os.path.join(ISSUE_ROOT, p["good"])
        if not (os.path.exists(bad) and os.path.exists(good)):
            continue
        hint = p["hint_with_package"] if with_pkg else p["hint"]
        cases.append({"key": p["key"], "good": good, "bad": bad, "fault": p["fault"],
                      "extra": ["--hint", hint],
                      "groups": {"good_kind": p["good_kind"], "direction": p["direction"],
                                 "fault": p["fault_kind"]}})
    return cases


def bugreport_truth(case):
    spans, moved, lost = relocate(case["bad"], case["fault"])
    case["relocated"], case["lost"] = moved, lost
    return ranges(spans)


def crashlist_case(case, k=K0):
    """Reference rule: first k crash-list lines of the bad log, +-CTX each."""
    case["truth"] = bugreport_truth(case)
    row = {"key": case["key"], "groups": case["groups"], "truth_lines": len(case["truth"])}
    p = subprocess.Popen([BIN, "view", case["bad"], "--from", "1", "--limit", "100000000"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    hits = []
    for ln in p.stdout:
        m = VIEW_LINE.match(ln)
        if m and CRASH_LIST.search(m.group(2)):
            hits.append(int(m.group(1)))
    p.wait()
    lines = sorted({n for a in hits[:k] for n in range(max(1, a - CTX), a + CTX + 1)})
    shown = {}
    for a in hits[:k]:
        shown.update(view(case["bad"], max(1, a - CTX), 2 * CTX + 1))
    used = sum(min(LINE_CAP, len(t.encode()) + 1) for t in shown.values())
    row["crash_list_size"] = len(hits)
    row["relocated"], row["lost"] = case["relocated"], case["lost"]
    row["in_list"] = covered(sorted(hits), case["truth"], 0)
    row["score"] = {f"K{k}_B0": {"bytes": used, **{f"N{N}": covered(lines, case["truth"], N) for N in NS}}}
    return row


LOGCAT_PID = re.compile(r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+(\d+)\s")


# adbd logs the recorder's own launch command, which carries the fault flag
# ("--ez fault true"): a harness artifact that real logs do not have.
LAUNCH_CMD = re.compile(r" adbd\s*: .*am start -n " + re.escape(PROBE_PKG))


def app_only(src, dst, pkg=PROBE_PKG, keep_all=False):
    """Copy of a threadtime logcat without the recorder's launch-command lines;
    unless keep_all, only the app's process (pid from `Start proc <pid>:pkg`)
    and other lines naming the package."""
    if os.path.exists(dst):
        return dst
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    start = re.compile(r"Start proc (\d+):" + re.escape(pkg) + r"[/ ]")
    text = open(src, encoding="utf-8", errors="replace", newline="").read().split("\n")
    if text and text[-1] == "":
        text.pop()
    pids = {m.group(1) for t in text for m in [start.search(t)] if m}
    with open(dst + ".tmp", "w", encoding="utf-8", newline="") as o:
        for t in text:
            if LAUNCH_CMD.search(t):
                continue
            m = LOGCAT_PID.match(t)
            if keep_all or (m and m.group(1) in pids) or pkg in t:
                o.write(t.rstrip("\r") + "\n")
    os.replace(dst + ".tmp", dst)
    return dst


def dualphone_cases(app, tmp=None, single=False):
    if not (os.path.exists(DUALPHONE) and os.path.isdir(DUALPHONE_ROOT)):
        return []
    cases = []
    for p in json.load(open(DUALPHONE))["pairs"]:
        g = dict(p["groups"])
        g["scenario_pairing"] = f"{g['scenario']}/{g['pairing']}"
        g["class_pairing"] = f"{g['class']}/{g['pairing']}"
        good, bad = os.path.join(DUALPHONE_ROOT, p["good"]), os.path.join(DUALPHONE_ROOT, p["bad"])
        sub = "dualphone_app" if app else "dualphone"
        good = app_only(good, os.path.join(tmp, sub, p["good"]), keep_all=not app)
        bad = app_only(bad, os.path.join(tmp, sub, p["bad"]), keep_all=not app)
        if single:
            good = os.path.join(tmp, "empty.log")
            open(good, "a").close()
        cases.append({"key": p["key"], "good": good, "bad": bad, "fault": p["fault"], "groups": g})
    return cases


def pair_vs_single(paired, single, key=f"K{K0}_B{B0}", n="N5"):
    """Per scenario/pairing: covered with the good log vs with an empty one."""
    sg = {r["key"]: r for r in single if "score" in r}
    both = [(r, sg[r["key"]]) for r in paired if "score" in r and r["key"] in sg]
    out = {}
    for g in sorted({r["groups"]["scenario_pairing"] for r, _ in both}) + ["silent/same", "silent/cross", "silent/all"]:
        if g.startswith("silent/"):
            pr = [(a, b) for a, b in both if a["groups"]["class"] == "silent"
                  and (g == "silent/all" or a["groups"]["pairing"] == g.split("/")[1])]
        else:
            pr = [(a, b) for a, b in both if a["groups"]["scenario_pairing"] == g]
        p = [a["score"][key][n] for a, _ in pr]
        q = [b["score"][key][n] for _, b in pr]
        out[g] = {"n": len(pr), "paired": sum(p), "single": sum(q),
                  "paired_only": sum(x and not y for x, y in zip(p, q)),
                  "single_only": sum(y and not x for x, y in zip(p, q))}
    return out


def dualphone_pack(case):
    """What the K5_B4096 clue pack of one pair says beyond line coverage."""
    cmd = ["clues", "--json", "--regions", str(K0), "--budget", str(B0), *case.get("extra", ()),
           "--good", case["good"], "--bad", case["bad"]]
    v, err = run_json(cmd)
    row = {"key": case["key"], "groups": case["groups"]}
    if err:
        row["error"] = err
        return row
    scores = [round(r.get("score", 0.0), 3) for r in v.get("regions") or []]
    row.update(regions=len(scores), scores=scores, high=sum(x >= HIGH_SCORE for x in scores),
               total_differences=v.get("total_differences"), incidents=len(v.get("incidents") or []))
    pat = VANISHED.get(case["groups"]["scenario"])
    if pat:
        shown = [it["pattern"] for r in v.get("regions") or [] for it in r.get("items") or []]
        row["vanished_in_regions"] = any(pat.search(x) for x in shown)
        row["vanished_in_missing"] = any(pat.search(it.get("pattern", "")) for it in v.get("missing") or [])
        row["vanished_in_markdown"] = row["vanished_in_regions"] or row["vanished_in_missing"]
    return row


def pack_summary(rows):
    out = {}
    for d in ("scenario_pairing", "class_pairing"):
        for g in sorted({r["groups"][d] for r in rows}):
            rs = [r for r in rows if r["groups"][d] == g and "error" not in r]
            if not rs:
                continue
            x = {"n": len(rs), "high_mean": round(statistics.mean(r["high"] for r in rs), 2),
                 "high_max": max(r["high"] for r in rs), "high_le2": sum(r["high"] <= 2 for r in rs),
                 "top_score_median": statistics.median([r["scores"][0] if r["scores"] else 0 for r in rs]),
                 "total_differences_median": statistics.median(r["total_differences"] or 0 for r in rs)}
            if any("vanished_in_markdown" in r for r in rs):
                x["vanished_reported"] = sum(r.get("vanished_in_markdown", False) for r in rs)
            out[f"{d}={g}"] = x
    return out


# ---------------------------------------------------------------- main

def run_all(cases, source, jobs, prep=None):
    def one(c):
        if prep:
            c["truth"] = prep(c)
        return evaluate(c, source)
    with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
        return list(ex.map(one, cases))


def main():
    global BIN
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=BIN)
    ap.add_argument("--source", choices=("diff", "clues"), default="diff")
    ap.add_argument("--datasets", default="cidiff,human,issues,xplatform")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--out")
    a = ap.parse_args()
    BIN = a.bin
    want = a.datasets.split(",")
    tmp = tempfile.mkdtemp(prefix="lv_region_")
    report, rows_all = {"source": a.source, "ctx": CTX, "line_cap": LINE_CAP}, {}
    try:
        if "cidiff" in want:
            rows_all["cidiff"] = run_all(cidiff_cases(tmp), a.source, a.jobs)
        if "human" in want:
            rows_all["human"] = run_all(human_cases(tmp), a.source, a.jobs, prep=human_truth)
        if "issues" in want:
            rows_all["issues"] = run_all(issue_cases(False), a.source, a.jobs)
            rows_all["issues_auto"] = run_all(issue_cases(True), a.source, a.jobs, prep=token_truth)
        if "xplatform" in want:
            xp = xplat_cases(tmp, True)
            rows_all["xplatform"] = run_all(xp, a.source, a.jobs)
            for c in xp:
                c["extra"] = [x for i, x in enumerate(c.get("extra", [])) if x != "--hint" and (i == 0 or c["extra"][i - 1] != "--hint")]
            rows_all["xplatform_nohint"] = run_all(xp, a.source, a.jobs)
        if "bugreport" in want:
            rows_all["bugreport"] = run_all(bugreport_cases(False), a.source, a.jobs, prep=bugreport_truth)
            rows_all["bugreport_pkg"] = run_all(bugreport_cases(True), a.source, a.jobs, prep=bugreport_truth)
            with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
                rows_all["bugreport_crashlist"] = list(ex.map(crashlist_case, bugreport_cases(False)))
        packs = {}
        if "dualphone_single" in want:
            for name, app in (("dualphone_single", False), ("dualphone_app_single", True)):
                rows_all[name] = run_all(dualphone_cases(app, tmp, single=True), a.source, a.jobs, prep=bugreport_truth)
        if "dualphone" in want:
            for name, app in (("dualphone", False), ("dualphone_app", True)):
                cs = dualphone_cases(app, tmp)
                rows_all[name] = run_all(cs, a.source, a.jobs, prep=bugreport_truth)
                with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
                    packs[name] = list(ex.map(dualphone_pack, cs))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    summ = {}
    for name, rows in rows_all.items():
        summ[name] = summarize(rows)
        summ[name]["errors"] = sum(1 for r in rows if "error" in r)
        summ[name]["skipped"] = sum(1 for r in rows if "skip" in r)
        groups = sorted({r.get("group") for r in rows if r.get("group")})
        if len(groups) > 1 or name.startswith(("issues", "xplatform")):
            summ[name]["by_group"] = {g: summarize([r for r in rows if r.get("group") == g]) for g in groups}
        dims = sorted({d for r in rows for d in r.get("groups") or {}})
        if name.startswith("dualphone"):
            dims = ["class_pairing", "scenario_pairing"]
        if dims:
            summ[name]["by_group"] = {f"{d}={g}": summarize([r for r in rows if (r.get("groups") or {}).get(d) == g])
                                      for d in dims for g in sorted({(r.get("groups") or {}).get(d) for r in rows})}
        if name.endswith("crashlist"):
            summ[name]["in_list"] = sum(1 for r in rows if r.get("in_list"))
    for name, s in summ.items():
        print(table(name, s))
        print(f"  errors {s['errors']}  skipped (no truth) {s['skipped']}" + (f"  fault in full crash list {s['in_list']}" if "in_list" in s else ""))
        for g, gs in (s.get("by_group") or {}).items():
            print(table(f"  {name}/{g}", gs))
        print()
    for name, rows in packs.items():
        ps = pack_summary(rows)
        summ[name]["pack"] = ps
        print(f"{name}: K{K0}_B{B0} pack, regions with score >= {HIGH_SCORE} (high) and vanished lines reported")
        for g, x in ps.items():
            print(f"  {g:34} n={x['n']:3} high mean {x['high_mean']:4} max {x['high_max']} (<=2: {x['high_le2']})"
                  f"  top score med {x['top_score_median']:.2f}  diffs med {x['total_differences_median']}"
                  + (f"  vanished reported {x['vanished_reported']}" if "vanished_reported" in x else ""))
        print()
    for name in ("dualphone", "dualphone_app"):
        if name in rows_all and name + "_single" in rows_all:
            cmp_ = pair_vs_single(rows_all[name], rows_all[name + "_single"])
            summ[name]["pair_vs_single"] = cmp_
            print(f"{name}: paired vs single-file (empty good log), K{K0}_B{B0}, +-5 lines")
            for g, x in cmp_.items():
                print(f"  {g:18} n={x['n']:3}  paired {x['paired']:3}  single {x['single']:3}"
                      f"  only paired {x['paired_only']:3}  only single {x['single_only']:3}")
            print()
    report["summary"] = summ
    report["packs"] = packs
    report["cases"] = {n: [{k: v for k, v in r.items()} for r in rows] for n, rows in rows_all.items()}
    if a.out:
        json.dump(report, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
