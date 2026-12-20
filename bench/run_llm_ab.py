#!/usr/bin/env python3
"""Real-model A/B: does Logveer help a coding agent find where two runs differ?

Arms (same model, same problem description, same answer format):
  agent        coding agent with a log-debugging skill (shell, grep, python on good.log / bad.log)
  agent_lv     the same agent and skill, plus the Logveer MCP server (`logveer mcp`, index kept
               in memory between calls) and the usage part of `skills/logveer/SKILL.md`
  agent_lv_cli the same agent and skill, plus the `logveer` CLI (clues / diff / view; the
               2026-12-11 and 2026-12-12 runs' `agent_lv`)
  pack         one model call, no tools: description + `logveer clues` Markdown only

Each answer is up to 5 line ranges of bad.log (each at most 40 lines) plus one sentence
of cause. A case is covered when a fault line lies within a range +-5 lines, the same
tolerance as `run_region_eval.py`. Tokens, cost, turns and wall time are recorded.

Cases: the dual-phone golden set, app-only input (`dualphone_app`; silent faults and
crash controls) and the hand-labelled issue pairs. Problem descriptions are what a
tester would report (symptom, not the fault line). `--sets realci` reads real Kubernetes CI
pairs built by `make_realci_pairs.py` from `--realci-labels` / `LOGVEER_REALCI_LABELS`
(kept outside the repo: third-party data).

  python3 -I bench/run_llm_ab.py --limit 2 --arms agent,agent_lv,pack --out x.json   # pilot
  python3 -I bench/run_llm_ab.py --budget-usd 60 --out bench/results/llm-ab-<date>.json

Each agent run is a fresh `claude -p` in its own scratch folder (no project or user
settings, no MCP servers, no session saved) and stops at --max-budget-usd per run.
Results keep keys, ranges, scores and usage only, never log text or model prose.
"""
import argparse
import concurrent.futures
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_region_eval as R  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LV_BIN = os.path.join(ROOT, "target", "release", "logveer")

SYMPTOM = {  # what a tester would write; deliberately avoids the app's own log words
    "missing": "After pulling to refresh, the new posts look downloaded but never appear in the list.",
    "order": "Right after launch the app sometimes behaves as if settings were not applied yet.",
    "slow": "The app feels sluggish for a few seconds after opening, more than before.",
    "retry": "Opening my profile page is slow and sometimes fails.",
    "noise": "After a while in the app I am asked to sign in again.",
    "degrade": "Scrolling is choppy and sending files is much slower than before.",
    "crash": "The app closes by itself shortly after opening.",
}
PKG_NOTE = " The app is dev.logveer.probe."
SKILL = """You are debugging with two logs of the same scenario: good.log (a run that worked) and
bad.log (a run with the problem). Problem report: {desc}

Method: understand what the program does in good.log, then find where bad.log departs from it.
Do not stop at the first error line: errors also present in good.log are noise. Look for lines that
are missing in bad.log, new lines, changed order, changed counts or rates, changed numbers, and
steps that took longer (timestamps). You may write and run shell or python scripts (normalise
numbers/ids, count templates, align by step, compare timings). Logs can be large: do not print
whole files.{tool}

Answer with ONLY this JSON as your final message, nothing else:
{{"regions": [[start_line, end_line], ...], "cause": "one sentence"}}
- regions: at most 5 line ranges of bad.log (1-based, each at most 40 lines), best first,
  where an engineer should look; if the problem is a line missing from bad.log, give the
  bad.log range where it should have appeared.
"""
LV_TOOL = """

You also have the `logveer` CLI (a log comparison tool) at {bin}:
  {bin} clues --good good.log --bad bad.log --hint "<problem report>" [--app <package>]   # ranked regions where bad.log differs, with context
  {bin} diff --good good.log --bad bad.log --top 20                      # ranked list of differences
  {bin} view bad.log --from N --limit M                                  # read lines N..N+M
Start with `clues`; its line numbers are bad.log line numbers. If good.zip / bad.zip exist
(Android bugreports), run logveer on the .zip files instead: it understands their structure and
reports the same line numbers as bad.log."""
LV_SKILL = os.path.join(ROOT, "skills", "logveer", "SKILL.md")
MID = os.path.join(ROOT, "bench", "results", "mid-ab-labels-2026-12-12.json")
HARD = os.path.join(ROOT, "bench", "results", "hard-ab-labels-2026-12-13.json")


def lv_mcp_tool(d):
    """The SKILL.md usage section plus this case's absolute paths."""
    body = open(LV_SKILL, encoding="utf-8").read()
    body = body.split("<!-- agent -->")[1].split("<!-- /agent -->")[0].strip()
    good, bad = os.path.join(d, "good.log"), os.path.join(d, "bad.log")
    if os.path.exists(os.path.join(d, "bad.zip")):
        good, bad = os.path.join(d, "good.zip"), os.path.join(d, "bad.zip")
        note = (" These are Android bugreports: give the tools the .zip files (same line numbers as"
                " bad.log).")
    else:
        note = ""
    return (f"\n\nYou also have the Logveer MCP tools (mcp__logveer__*). Use good_paths [\"{good}\"] and "
            f"bad_path \"{bad}\".{note}\n\n{body}")


PACK = """Problem report: {desc}

Below is a clue pack produced by a log comparison tool from good.log (a run that worked) and
bad.log (the run with the problem). Line numbers are bad.log line numbers.

{pack}

Answer with ONLY this JSON, nothing else:
{{"regions": [[start_line, end_line], ...], "cause": "one sentence"}}
- regions: at most 5 bad.log line ranges (each at most 40 lines), best first, where the problem is.
"""
MAX_SPAN, MAX_REGIONS = 40, 5


def dual_cases(tmp, per_scenario, app_only):
    cs = R.dualphone_cases(app_only, tmp)
    out = []
    rnd = random.Random(11)
    by = {}
    for c in cs:
        g = c["groups"]
        if g["scenario"] == "same":
            continue
        by.setdefault((g["scenario"], g["pairing"]), []).append(c)
    for (sc, pairing), lst in sorted(by.items()):
        k = 1 if sc == "crash" else per_scenario
        for c in rnd.sample(lst, min(k, len(lst))):
            c["truth"] = R.bugreport_truth(c)
            c["desc"] = SYMPTOM[sc] + PKG_NOTE
            c["set"] = "dualphone_app" if app_only else "dualphone"
            c["group"] = f"{sc}/{pairing}"
            out.append(c)
    return out


def bug_cases(n):
    """Large whole-device bugreports: one pair per distinct bad bugreport."""
    out, seen = [], set()
    for c in R.bugreport_cases(False):
        if c["bad"] in seen:
            continue
        seen.add(c["bad"])
        c["truth"] = R.bugreport_truth(c)
        ex = list(c.get("extra") or ())
        c["desc"] = ex[ex.index("--hint") + 1] if "--hint" in ex else ""
        c["set"] = "bugreport"
        c["group"] = c["groups"]["fault"]
        out.append(c)
    return out[:n]


LARGE = os.path.join(R.BENCH, "results", "large-ab-labels-2026-12-11.json")


def large_cases(labels=None):
    """Pairs from `make_large_pairs.py` (default: the 300 MB - 2 GB set): plain logcat."""
    d = json.load(open(labels or LARGE))
    root = os.path.expandvars(d["root"])
    out = []
    for p in d["pairs"]:
        out.append({"key": p["key"], "good": os.path.join(root, p["good"]["path"]),
                    "bad": os.path.join(root, p["bad"]["path"]), "truth": p["fault_lines"],
                    "desc": SYMPTOM[p["scenario"]] + (PKG_NOTE if p.get("pkg", True) else ""),
                    "set": "large", "group": p["group"] + ("" if p.get("pkg", True) else "/nopkg"),
                    "link": True})
    return out


def realci_cases(labels):
    """Real CI pairs from `make_realci_pairs.py`: labels live outside the repo (third-party data)."""
    if not labels or not os.path.exists(labels):
        sys.exit("--sets realci needs --realci-labels or LOGVEER_REALCI_LABELS (path to labels.json)")
    d = json.load(open(labels))
    root = os.path.expandvars(d["root"])
    return [{"key": p["key"], "good": os.path.join(root, p["good"]["path"]),
             "bad": os.path.join(root, p["bad"]["path"]), "truth": p["fault_lines"], "desc": p["desc"],
             "set": "realci", "group": p["group"], "link": True} for p in d["pairs"]]


def issue_desc(case):
    try:
        meta = json.load(open(os.path.join(case["dir"], "issue.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    body = re.sub(r"```.*?```", " ", meta.get("problem_description") or "", flags=re.S)
    body = re.sub(r"\s+", " ", body)[:600]
    return f"{meta.get('title', '')}. {body}"


def issue_cases():
    out = []
    for c in R.issue_cases(False):
        c["desc"] = issue_desc(c)
        c["set"] = "issues"
        c["group"] = c["group"]
        out.append(c)
    return out


def workdir(case, base):
    d = os.path.join(base, re.sub(r"[^\w.-]+", "_", case["key"])[:80])
    os.makedirs(d, exist_ok=True)
    for name, src in (("good.zip", case["good"]), ("bad.zip", case["bad"])):
        if src.endswith(".zip") and not os.path.exists(os.path.join(d, name)):
            os.symlink(src, os.path.join(d, name))
    for name, src in (("good.log", case["good"]), ("bad.log", case["bad"])):
        dst = os.path.join(d, name)
        if case.get("link"):
            if not os.path.lexists(dst):
                os.symlink(src, dst)
            continue
        if not os.path.exists(dst):
            # `logveer view` numbering = the numbering the truth uses (archives, CRLF)
            with open(dst, "w", encoding="utf-8") as o:
                for n, t in sorted(R.view(src, 1, 100000000).items()):
                    o.write(t + "\n")
    return d


def parse_answer(text):
    m = None
    for m in re.finditer(r"\{[^{}]*\"regions\"\s*:\s*\[.*?\]\s*(,[^{}]*)?\}", text or "", flags=re.S):
        pass
    if not m:
        return None
    try:
        v = json.loads(m.group(0))
    except ValueError:
        return None
    regs = []
    for r in v.get("regions") or []:
        if isinstance(r, list) and len(r) == 2 and all(isinstance(x, int) for x in r):
            s, e = sorted(r)
            regs.append((s, min(e, s + MAX_SPAN - 1)))
    return regs[:MAX_REGIONS]


def covered(regs, truth, tol):
    return any(s - tol <= t <= e + tol for s, e in regs for t in truth)


def claude(prompt, cwd, model, tools, budget, timeout, mcp=False):
    cmd = ["claude", "-p", prompt, "--model", model, "--output-format", "json",
           "--setting-sources", "", "--strict-mcp-config", "--no-session-persistence",
           "--max-budget-usd", str(budget), "--disallowedTools", "WebFetch,WebSearch,Task,Agent"]
    env = None
    if mcp:
        conf = os.path.join(cwd, ".mcp-logveer.json")
        json.dump({"mcpServers": {"logveer": {"command": LV_BIN, "args": ["mcp"]}}}, open(conf, "w"))
        cmd += ["--mcp-config", conf]
        env = {**os.environ, "MCP_TOOL_TIMEOUT": "1800000", "MCP_TIMEOUT": "60000"}
    if tools:
        allowed = "Bash,Read,Grep,Glob,Write,Edit" + (",mcp__logveer" if mcp else "")
        cmd += ["--allowedTools", allowed, "--permission-mode", "acceptEdits"]
    else:
        cmd += ["--tools", ""]
    cmd[2] = prompt.replace("\x00", "")  # NUL bytes from binary-ish logs cannot go on argv
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "wall_s": round(time.time() - t0, 1)}
    except (OSError, ValueError) as e:
        return {"error": str(e)[:200], "wall_s": round(time.time() - t0, 1)}
    try:
        v = json.loads(p.stdout)
    except ValueError:
        return {"error": (p.stderr or p.stdout)[-300:], "wall_s": round(time.time() - t0, 1)}
    u = v.get("usage") or {}
    return {"text": v.get("result") or "", "cost_usd": v.get("total_cost_usd"), "turns": v.get("num_turns"),
            "in_tokens": (u.get("input_tokens") or 0) + (u.get("cache_read_input_tokens") or 0)
            + (u.get("cache_creation_input_tokens") or 0),
            "out_tokens": u.get("output_tokens"), "wall_s": round(time.time() - t0, 1),
            "is_error": v.get("is_error")}


def run_arm(case, arm, base, a):
    d = workdir(case, base)
    good, bad = os.path.join(d, "good.log"), os.path.join(d, "bad.log")
    if arm == "pack":
        if os.path.exists(os.path.join(d, "bad.zip")):
            good, bad = os.path.join(d, "good.zip"), os.path.join(d, "bad.zip")
        p = subprocess.run([LV_BIN, "clues", "--good", good, "--bad", bad, "--hint", case["desc"][:300]],
                           capture_output=True, text=True, timeout=600)
        res = claude(PACK.format(desc=case["desc"], pack=p.stdout), d, a.model, False, a.per_run_usd, a.timeout)
    elif arm == "agent_lv":
        res = claude(SKILL.format(desc=case["desc"], tool=lv_mcp_tool(d)), d, a.model, True, a.per_run_usd,
                     a.timeout, mcp=True)
    else:
        tool = LV_TOOL.format(bin=LV_BIN) if arm == "agent_lv_cli" else ""
        res = claude(SKILL.format(desc=case["desc"], tool=tool), d, a.model, True, a.per_run_usd, a.timeout)
    regs = parse_answer(res.pop("text", ""))
    row = {"key": case["key"], "set": case["set"], "group": case["group"], "arm": arm, **res,
           "regions": regs, "parsed": regs is not None}
    for tol in (0, 5, 20):
        row[f"N{tol}"] = bool(regs) and covered(regs, case["truth"], tol)
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arms", default="agent,agent_lv,pack")
    ap.add_argument("--sets", default="dualphone,issues")
    ap.add_argument("--per-scenario", type=int, default=2, help="dual-phone pairs per scenario x pairing")
    ap.add_argument("--limit", type=int, default=0, help="first N cases only (pilot)")
    ap.add_argument("--groups", default="", help="comma list of groups to keep, e.g. missing/cross,comparable")
    ap.add_argument("--keys", default="", help="file with one case key per line: run only these")
    ap.add_argument("--round", default="", help="label stored in each row (e.g. skill version)")
    ap.add_argument("--bugreports", type=int, default=15)
    ap.add_argument("--model", default="sonnet")
    ap.add_argument("--per-run-usd", type=float, default=1.5)
    ap.add_argument("--budget-usd", type=float, default=0, help="stop starting runs past this total")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--realci-labels", default=os.environ.get("LOGVEER_REALCI_LABELS", ""),
                    help="labels.json from make_realci_pairs.py (for --sets realci)")
    ap.add_argument("--out")
    ap.add_argument("--resume", help="jsonl of finished rows: skipped here, appended as runs finish")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="lv_ab_")
    base = os.path.join(tmp, "work")
    try:
        cases = []
        if "dualphone_app" in a.sets.split(","):
            cases += dual_cases(tmp, a.per_scenario, True)
        if "dualphone" in a.sets.split(","):
            cases += dual_cases(tmp, a.per_scenario, False)
        if "bugreport" in a.sets.split(","):
            cases += bug_cases(a.bugreports)
        if "large" in a.sets.split(","):
            cases += large_cases()
        if "mid" in a.sets.split(","):
            cases += large_cases(MID)
        if "hard" in a.sets.split(","):
            cases += large_cases(HARD)
        if "realci" in a.sets.split(","):
            cases += realci_cases(a.realci_labels)
        if "issues" in a.sets.split(","):
            cases += issue_cases()
        cases = [c for c in cases if c["truth"]]
        if a.groups:
            keep, picked = a.groups.split(","), []
            for g in keep:  # one case per listed group, in that order
                picked += [c for c in cases if c["group"] == g][:1]
            cases = picked
        if a.keys:
            want = {l.strip() for l in open(a.keys) if l.strip()}
            cases = [c for c in cases if c["key"] in want]
        if a.limit:
            cases = cases[: a.limit]
        done = []
        if a.resume and os.path.exists(a.resume):
            done = [json.loads(l) for l in open(a.resume) if l.strip()]
        have = {(r["key"], r["arm"]) for r in done}
        jobs = [(c, arm) for c in cases for arm in a.arms.split(",") if (c["key"], arm) not in have]
        print(f"{len(cases)} cases x {len(a.arms.split(','))} arms = {len(jobs)} runs", flush=True)
        for c in {id(c): c for c, _ in jobs}.values():  # prepare folders before the arms race for them
            workdir(c, base)
        rows, spent = list(done), sum(r.get("cost_usd") or 0 for r in done)
        sink = open(a.resume, "a") if a.resume else None
        with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
            futs = []
            for c, arm in jobs:
                futs.append(ex.submit(run_arm, c, arm, base, a))
            for f in concurrent.futures.as_completed(futs):
                r = f.result()
                if a.round:
                    r["round"] = a.round
                rows.append(r)
                spent += r.get("cost_usd") or 0
                if sink:
                    sink.write(json.dumps(r) + "\n")
                    sink.flush()
                print(f"{r['arm']:9} {r['key'][:40]:40} N5={r['N5']!s:5} ${r.get('cost_usd') or 0:.3f} "
                      f"turns={r.get('turns')} {r.get('wall_s')}s {r.get('error', '')[:60]}", flush=True)
                if a.budget_usd and spent > a.budget_usd:
                    for g in futs:
                        g.cancel()
                    print(f"budget reached: ${spent:.2f}", flush=True)
                    break
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    summ = {}
    for r in rows:
        r.setdefault("parsed", True)
        for t in (0, 20):
            r.setdefault(f"N{t}", None)
    for arm in a.arms.split(","):
        for s in sorted({r["set"] for r in rows}) + ["all"]:
            rs = [r for r in rows if r["arm"] == arm and (s == "all" or r["set"] == s)]
            if not rs:
                continue
            summ[f"{arm}/{s}"] = {
                "n": len(rs), **{f"N{t}": sum(bool(r[f"N{t}"]) for r in rs) for t in (0, 5, 20)},
                "cost_usd": round(sum(r.get("cost_usd") or 0 for r in rs), 3),
                "median_wall_s": sorted(r.get("wall_s") or 0 for r in rs)[len(rs) // 2],
                "median_in_tokens": sorted(r.get("in_tokens") or 0 for r in rs)[len(rs) // 2],
                "unparsed": sum(not r["parsed"] for r in rs)}
    print(json.dumps(summ, indent=1))
    print(f"total ${sum(r.get('cost_usd') or 0 for r in rows):.2f}")
    if a.out:
        json.dump({"model": a.model, "summary": summ, "rows": rows}, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
