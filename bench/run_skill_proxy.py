#!/usr/bin/env python3
"""What a "model + skill" could find without Logveer, and what only Logveer finds.

A skill proxy reads the bad log alone (no good log, no clustering, no stats),
the way an agent with a checklist and grep would:
  1. incident lines (crash, ANR, process killed, reboot, panic, assert, CI error);
     those naming a word from the problem description first;
  2. error-level lines naming a description word;
  3. the last error-level lines and the tail of the log.
Anchors are deduplicated by a digit-masked shape and shown +-5 lines, then cut
to the same K regions / B bytes as `run_region_eval.py`.

This is a cheap, optimistic-for-grep lower bound of a model + skill: a real
model would also read the description semantically. Cases the proxy covers are
"grep-solvable"; the rest are where a log *comparison* has to earn its keep.

  python3 -I bench/run_skill_proxy.py --logveer /path/g_rc.json \
      [--datasets cidiff,human,issues,xplatform,bugreport] [--out x.json]

--logveer is a `run_region_eval.py --source clues --out` report on the same
cases; the split table compares the two per case (K5_B4096, +-5 lines).
"""
import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_region_eval as R  # noqa: E402

INCIDENT = re.compile(
    r"FATAL EXCEPTION|Fatal signal \d+|\bANR in\b|Application Not Responding|am_proc_died|am_kill\b"
    r"|lowmemorykiller|Process \S+ \(pid \d+\) has died|has died: |Force finishing activity"
    r"|WATCHDOG KILLING SYSTEM PROCESS|\*\*\* FATAL EXCEPTION IN SYSTEM PROCESS|Kernel panic|kernel BUG"
    r"|Unable to handle kernel|Traceback \(most recent call last\)|panicked at|^panic: |Segmentation fault"
    r"|SIGSEGV|SIGABRT|Assertion [^\n]{0,200}failed|AssertionError|assert(ion)? failed|Abort(ed)? trap|core dumped"
    r"|##\[error\]|Process completed with exit code [1-9]|exit status [1-9]|returned non-zero exit status"
    r"|Build FAILED|BUILD FAILURE|FAILED\b|\bFAIL:|npm ERR!|error\[E\d+\]|error: |Error: |Exception: "
    r"|Caused by: |OutOfMemoryError|Out of memory|oom-kill|Killed process", re.I)
LEVEL = re.compile(
    r"^\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+\d+\s+\d+ [EF] |\b[EF]/[\w.$-]+\(|\[(ERROR|ERR|FATAL|CRIT|error|fatal)\]"
    r"|\b(ERROR|FATAL|CRITICAL|SEVERE)\b|level=(error|fatal)")
SHAPE = re.compile(r"0x[0-9a-f]+|[0-9a-f]{6,}|\d+", re.I)
STOP = set("the a an to of in on and or for with is are was be not no when after before from app android "
           "device phone crash crashes error fails failed failure issue bug log logs".split())
TAIL = 10
# Cheap gate before the regexes (Python's re has no multi-literal search).
KEYS = ("fatal", "anr", "not responding", "died", "kill", "panic", "fail", "error", "err!", "exception",
        "assert", "abort", "sig", "traceback", "memory", "bug", "dump", "exit", "watchdog", "caused",
        "unable to handle", "crit", "severe", "segmentation", "e/", " e ", " f ", "f/")


def words(hint):
    out = set()
    for w in re.findall(r"[A-Za-z][\w.]{2,}", hint or ""):
        w = w.lower()
        if w not in STOP:
            out.add(w)
            out.update(p for p in w.split(".") if len(p) > 3 and p not in STOP and p not in ("com", "android"))
    return out


def hint_of(case):
    ex = list(case.get("extra") or ())
    return ex[ex.index("--hint") + 1] if "--hint" in ex else ""


def read_all(path):
    p = subprocess.Popen([R.BIN, "view", path, "--from", "1", "--limit", "100000000"],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    lines = {}
    for ln in p.stdout:
        m = R.VIEW_LINE.match(ln)
        if m:
            lines[int(m.group(1))] = m.group(2)
    p.wait()
    return lines


def anchors(lines, hint_words):
    inc_hint, inc, err_hint, errs = [], [], [], []
    for n in sorted(lines):
        t = lines[n][:2000]
        low = t.lower()
        if not any(k in low for k in KEYS):
            continue
        named = bool(hint_words) and any(w in low for w in hint_words)
        if INCIDENT.search(t):
            (inc_hint if named else inc).append(n)
        elif LEVEL.search(t):
            (err_hint if named else errs).append(n)
    last = max(lines) if lines else 0
    tail = list(range(max(1, last - TAIL + 1), last + 1))
    ordered = inc_hint + err_hint + inc[-20:][::-1] + errs[-20:][::-1] + tail[::-1]
    seen, out = set(), []
    for n in ordered:
        key = SHAPE.sub("#", lines[n])[:160]
        if key in seen:
            continue
        seen.add(key)
        out.append(n)
    return out


def proxy_case(case):
    row = {"key": case["key"], "group": case.get("group"), "groups": case.get("groups")}
    if not case["truth"]:
        row["skip"] = "no truth"
        return row
    lines = read_all(case["bad"])
    regs = [(max(1, a - R.CTX), a + R.CTX, a) for a in anchors(lines, words(hint_of(case)))]
    cost = {n: min(R.LINE_CAP, len(t.encode()) + 1) for n, t in lines.items()}
    row["score"] = R.score_case(regs, cost, case["truth"])
    return row


def _truth(c):
    t = R.bugreport_truth(c)
    return t, c["relocated"], c["lost"]


def load(want, tmp):
    sets = {}
    if "cidiff" in want:
        sets["cidiff"] = R.cidiff_cases(tmp)
    if "human" in want:
        cs = R.human_cases(tmp)
        with concurrent.futures.ThreadPoolExecutor(6) as ex:
            for c, t in zip(cs, ex.map(R.human_truth, cs)):
                c["truth"] = t
        sets["human"] = cs
    if "issues" in want:
        sets["issues"] = R.issue_cases(False)
    if "xplatform" in want:
        sets["xplatform"] = R.xplat_cases(tmp, True)
    if "bugreport" in want:
        for name, pkg in (("bugreport", False), ("bugreport_pkg", True)):
            cs = R.bugreport_cases(pkg)
            with concurrent.futures.ProcessPoolExecutor(6) as ex:
                for c, t in zip(cs, ex.map(_truth, cs)):
                    c["truth"], c["relocated"], c["lost"] = t
            sets[name] = cs
    if "dualphone" in want:
        for name, app in (("dualphone", False), ("dualphone_app", True)):
            cs = R.dualphone_cases(app, tmp)  # _app: the proxy reads the same app-only copy
            with concurrent.futures.ProcessPoolExecutor(6) as ex:
                for c, t in zip(cs, ex.map(_truth, cs)):
                    c["truth"], c["relocated"], c["lost"] = t
            for c in cs:
                c["group"] = c["groups"]["scenario_pairing"]
            sets[name] = cs
    return sets


def _init(bin_):
    R.BIN = bin_


KEY = f"K{R.K0}_B{R.B0}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=R.BIN)
    ap.add_argument("--datasets", default="cidiff,human,issues,xplatform,bugreport")
    ap.add_argument("--logveer", help="run_region_eval.py --source clues --out report")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--out")
    a = ap.parse_args()
    R.BIN = a.bin
    tmp = tempfile.mkdtemp(prefix="lv_proxy_")
    try:
        sets = load(a.datasets.split(","), tmp)
        rows = {}
        with concurrent.futures.ProcessPoolExecutor(a.jobs, initializer=_init, initargs=(R.BIN,)) as ex:
            for name, cs in sets.items():
                rows[name] = list(ex.map(proxy_case, cs))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    lv = json.load(open(a.logveer))["cases"] if a.logveer else {}
    report = {"key": KEY, "summary": {}, "split": {}}
    print(f"skill proxy vs Logveer clues, {KEY}, +-5 lines\n")
    print(f"{'dataset':16}{'n':>5}{'proxy':>8}{'logveer':>9}{'both':>6}{'proxy only':>12}{'logveer only':>14}{'neither':>9}"
          f"{'  logveer on grep-misses':>26}")
    for name, rs in rows.items():
        rs = [r for r in rs if "score" in r]
        report["summary"][name] = R.summarize(rs)
        lvs = {r["key"]: r for r in lv.get(name, []) if "score" in r}
        pairs = [(r["score"][KEY]["N5"], lvs[r["key"]]["score"][KEY]["N5"]) for r in rs if r["key"] in lvs]
        if not pairs:
            print(f"{name:16}{len(rs):5}{report['summary'][name][KEY]['N5']:8.1f}")
            continue
        n = len(pairs)
        both = sum(p and q for p, q in pairs)
        po = sum(p and not q for p, q in pairs)
        lo = sum(q and not p for p, q in pairs)
        nei = n - both - po - lo
        miss = lo + nei
        sp = {"n": n, "proxy": both + po, "logveer": both + lo, "both": both, "proxy_only": po,
              "logveer_only": lo, "neither": nei, "logveer_on_proxy_misses": f"{lo}/{miss}"}
        report["split"][name] = sp
        pct = lambda x: 100 * x / n  # noqa: E731
        print(f"{name:16}{n:5}{pct(both + po):8.1f}{pct(both + lo):9.1f}{both:6}{po:12}{lo:14}{nei:9}"
              f"{(f'{lo}/{miss} = {100 * lo / miss:.0f}%' if miss else '-'):>26}")
        groups = {}
        for r in rs:
            if r["key"] not in lvs:
                continue
            g = (r.get("groups") or {}).get("fault") or r.get("group")
            if name.startswith("dualphone"):
                g = r["groups"]["scenario_pairing"]
            if g:
                groups.setdefault(g, []).append((r["score"][KEY]["N5"], lvs[r["key"]]["score"][KEY]["N5"]))
        for g, ps in sorted(groups.items()):
            m = sum(not p for p, _ in ps)
            print(f"  {g[:30]:30} n={len(ps):3}  proxy {sum(p for p, _ in ps):3}  logveer {sum(q for _, q in ps):3}"
                  f"  logveer on grep-misses {sum(q and not p for p, q in ps)}/{m}")
            report["split"].setdefault(name + "/by", {})[g] = {"n": len(ps), "proxy": sum(p for p, _ in ps),
                                                                "logveer": sum(q for _, q in ps)}
    if a.out:
        report["cases"] = rows
        json.dump(report, open(a.out, "w"), indent=1, default=list)


if __name__ == "__main__":
    main()
