#!/usr/bin/env python3
"""Build 300 MB - 2 GB good/bad logcat pairs for the large-log A/B (`run_llm_ab.py --sets large`).

Semi-synthetic: every line is a real line from the two test phones, but the volume is not.
Each pair embeds one dual-phone recording (whole-device logcat around one run of the test
app, `dualphone` set) at a random point inside background logcat. The background is cut
from the other dual-phone recordings and the bugreports' SYSTEM/EVENT logs of the same
phone, in runs of 2,000 consecutive lines, test-app lines removed, shuffled and repeated
until the target size, and retimed so timestamps stay monotonic (original gaps kept,
capped at 2 s). Good and bad get independent background draws, as two real long runs would.

Writes <out>/<key>/{good,bad}.log and bench/results/large-ab-labels-<date>.json (paths,
sizes, fault line numbers; no log text).

  python3 -I bench/make_large_pairs.py --out /Volumes/Expansion/log/ab-large

Harder set (`--hard`): only cross-phone pairs (good from one phone, bad from the other),
and `--decoys` runs of background that hold another app's death or a low-memory kill go
into the bad log only (both sides' background has none), so the bad log has unrelated
new trouble besides the fault. The labels mark every other pair `"pkg": false`: its
problem report does not name the app. After the recording, background lines that carry
the app's pid get another pid: the recordings end with the app still running, so a real log
would not show its pid reused by another process (before the recording, reuse is kept).
"""
import argparse
import concurrent.futures
import datetime as dt
import glob
import json
import os
import random
import re
import shutil
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_region_eval as R  # noqa: E402

TS3 = re.compile(r"^(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\.(\d{3})\s+(\d+)\s+(\d+) ([VDIWEF]) (.*)$")
TSU = re.compile(r"^(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\.(\d{3})\s+\S+\s+(\d+)\s+(\d+) ([VDIWEF]) (.*)$")  # -v uid
DROP = re.compile(r"dev\.logveer\.probe| Pr[A-Z][a-z]+\s*:|am start -n ")
RUN = 2000
DEATH = re.compile(r"Process \S+ \(pid \d+\) has died|lowmemorykiller: Process \d+ was reaped")
OWN_CRASH = re.compile(r"FATAL EXCEPTION: app-flow")  # the test app's crash thread leaking into background
SIZES_MB = [300, 300, 300, 600, 600, 600, 1000, 1000, 2000, 2000]


def norm(line):
    """threadtime line (with or without a uid column) -> (datetime, 'pid tid L tag: msg') or None."""
    m = TS3.match(line) or TSU.match(line)
    if not m:
        return None
    mo, d, h, mi, s, ms = (int(x) for x in m.groups()[:6])
    try:
        t = dt.datetime(2026, mo, d, h, mi, s, ms * 1000)
    except ValueError:
        return None
    return t, f"{int(m.group(7)):5d} {int(m.group(8)):5d} {m.group(9)} {m.group(10)}"


def runs_from_lines(lines):
    out, cur = [], []
    for l in lines:
        if DROP.search(l):
            continue
        v = norm(l.rstrip("\r\n"))
        if not v:
            continue
        cur.append(v)
        if len(cur) == RUN:
            out.append(cur)
            cur = []
    if len(cur) > 200:
        out.append(cur)
    return out


def pool(vendor, root):
    runs = []
    for p in sorted(glob.glob(os.path.join(root, vendor, "*", "*.log"))):
        runs += runs_from_lines(open(p, encoding="utf-8", errors="replace"))
    for p in sorted(glob.glob(os.path.join(root, vendor, "*", "bugreport.zip"))):
        z = zipfile.ZipFile(p)
        for i in z.infolist():
            if re.match(r"(.*/)?bugreport-.*\.txt$", i.filename):
                with z.open(i) as f:
                    runs += runs_from_lines(x.decode("utf-8", "replace") for x in f)
    return runs


def fmt(t, body):
    return f"{t.month:02d}-{t.day:02d} {t.hour:02d}:{t.minute:02d}:{t.second:02d}.{t.microsecond // 1000:03d} {body}"


class Writer:
    def __init__(self, path, start):
        self.f = open(path, "w", encoding="utf-8", newline="\n")
        self.t, self.n, self.bytes = start, 0, 0
        self.live = set()  # pids of the recording's still-running app: background must not reuse them

    def emit_run(self, run):
        prev = None
        for t, body in run:
            if self.live:
                pid, tid, rest = body.split(None, 2)
                if pid in self.live or tid in self.live:
                    body = f"{int(pid) + 7 if pid in self.live else int(pid):5d} {int(tid) + 7 if tid in self.live else int(tid):5d} {rest}"
            gap = dt.timedelta(milliseconds=1) if prev is None else min(max(t - prev, dt.timedelta(0)), dt.timedelta(seconds=2))
            prev = t
            self.t += gap
            s = fmt(self.t, body) + "\n"
            self.f.write(s)
            self.n += 1
            self.bytes += len(s.encode("utf-8"))

    def fill(self, runs, rnd, target):
        while self.bytes < target:
            self.emit_run(rnd.choice(runs))
            self.t += dt.timedelta(milliseconds=rnd.randint(5, 400))

    def emit_session(self, path):
        """The recording as is, shifted in time; returns the line number of its first line."""
        first = self.n + 1
        rows = [norm(l.rstrip("\r\n")) for l in open(path, encoding="utf-8", errors="replace")]
        base = next(r[0] for r in rows if r)
        shift = self.t + dt.timedelta(seconds=1) - base
        self.app_pids = {m.group(1) for raw in open(path, encoding="utf-8", errors="replace")
                         for m in [re.search(r"Start proc (\d+):dev\.logveer\.probe", raw)] if m}
        for r, raw in zip(rows, open(path, encoding="utf-8", errors="replace")):
            if r:
                self.t = r[0] + shift
                s = fmt(self.t, r[1]) + "\n"
            else:
                s = raw.rstrip("\r\n") + "\n"
            self.f.write(s)
            self.n += 1
            self.bytes += len(s.encode("utf-8"))
        return first

    def close(self):
        self.f.close()


_POOLS = {}


def build(job):
    c, mb, i, seed, root, tmp, decoys = job
    rnd = random.Random(seed * 1000 + i)
    d = os.path.join(root, re.sub(r"[^\w.-]+", "_", c["key"]) + f"_{mb}MB")
    os.makedirs(d, exist_ok=True)
    files = {}
    for side in ("good", "bad"):
        vendor = os.path.relpath(c[side], os.path.join(tmp, "dualphone")).split(os.sep)[0]
        if vendor not in _POOLS:
            _POOLS[vendor] = pool(vendor, R.DUALPHONE_ROOT)
        runs = _POOLS[vendor]
        if decoys:
            bad_runs = [r for r in runs if any(DEATH.search(b) or OWN_CRASH.search(b) for _, b in r)]
            runs = [r for r in runs if r not in bad_runs]
            deaths = [r for r in bad_runs if not any(OWN_CRASH.search(b) for _, b in r)]
        target = mb * 2**20 * (1 if side == "bad" else rnd.uniform(0.9, 1.1))
        frac = rnd.uniform(0.3, 0.9)  # where the recording sits in the file
        w = Writer(os.path.join(d, f"{side}.log"), dt.datetime(2026, 12, 1, 8, 0, 0) + dt.timedelta(minutes=rnd.randint(0, 600)))
        stops = sorted(rnd.uniform(0.05, 0.95) for _ in range(decoys if side == "bad" else 0))
        session_done, first, decoy_lines = False, 0, []
        for at in stops + [None]:
            if not session_done and (at is None or at > frac):
                w.fill(runs, rnd, target * frac)
                first = w.emit_session(c[side])
                session_done = True
                if decoys:
                    w.live = w.app_pids
            if at is None:
                break
            w.fill(runs, rnd, target * at)
            decoy_lines.append(w.n + 1)
            w.emit_run(rnd.choice(deaths))
        w.fill(runs, rnd, target)
        w.close()
        files[side] = {"path": os.path.relpath(os.path.join(d, f"{side}.log"), root), "bytes": w.bytes,
                       "lines": w.n, "session_first_line": first}
        if decoy_lines:
            files[side]["decoy_first_lines"] = decoy_lines
    off = files["bad"]["session_first_line"] - 1
    print(c["key"], mb, "MB done", flush=True)
    return {"key": f"{c['key']}@{mb}MB", "group": f"{c['groups']['scenario']}/{c['groups']['pairing']}",
            "scenario": c["groups"]["scenario"], "size_mb": mb, **files,
            "fault_lines": [t + off for t in c["truth"]], "pkg": not (decoys and i % 2)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--labels", default=os.path.join(R.BENCH, "results", "large-ab-labels-2026-12-11.json"))
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--sizes", default=",".join(map(str, SIZES_MB)),
                    help="comma list of pair sizes in MB, one pair each (default: the 300 MB - 2 GB set)")
    ap.add_argument("--hard", action="store_true", help="cross-phone pairs only, decoys, half without the app name")
    ap.add_argument("--decoys", type=int, default=3, help="with --hard: unrelated death runs in each bad log")
    a = ap.parse_args()
    sizes = [int(x) for x in a.sizes.split(",")]
    rnd = random.Random(a.seed)
    tmp = tempfile.mkdtemp(prefix="lv_large_")
    cases = [c for c in R.dualphone_cases(False, tmp) if c["groups"]["class"] == "silent"
             and (not a.hard or c["groups"]["pairing"] == "cross")]
    by = {}
    for c in cases:
        by.setdefault(c["groups"]["scenario"], []).append(c)
    pick = [rnd.choice(v) for _, v in sorted(by.items())]
    rest = [c for c in cases if c not in pick]
    pick = pick[: len(sizes)]
    pick += rnd.sample(rest, max(0, len(sizes) - len(pick)))
    for c in pick:
        c["truth"] = R.bugreport_truth(c)
    with concurrent.futures.ProcessPoolExecutor(len(sizes)) as ex:
        decoys = a.decoys if a.hard else 0
        out = list(ex.map(build, [(c, mb, i, a.seed, a.out, tmp, decoys) for i, (c, mb) in enumerate(zip(pick, sizes))]))
    shutil.rmtree(tmp, ignore_errors=True)
    json.dump({"description": __doc__.strip().split("\n\n")[1], "root": a.out, "pairs": out},
              open(a.labels, "w"), indent=1)


if __name__ == "__main__":
    main()
