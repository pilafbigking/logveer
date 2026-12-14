#!/usr/bin/env python3
"""Real large-log pairs from public Kubernetes CI (prow) runs, with automatic fault labels.

Source: the public `kubernetes-ci-logs` GCS bucket (anonymous HTTPS, no account). Periodic
GCE e2e jobs dump each component's log per run (kube-controller-manager, kube-scheduler,
kube-apiserver, kubelet per node: 50-200 MB each). A pair is one component log of a run
where one e2e test failed (bad) and the same component's log from the job's last passing
run before it (good).

Labels: the failed test's junit failure message names the objects involved (random-suffixed
names, namespaces, UIDs). Fault lines are the lines of a component log that mention those
names, warning/error lines first; the component whose log has such lines becomes the bad
log. Pairs with no such line, or too many (> --max-truth), are dropped. The problem report
is generated from the test name and a symptom class, never the error text itself.

Steps (all output goes under --root, which must be outside the repository: the logs and
labels are third-party derived):

  python3 -I bench/make_realci_pairs.py scan  --root /Volumes/Expansion/log/real-ci --builds 150
  python3 -I bench/make_realci_pairs.py build --root /Volumes/Expansion/log/real-ci --pairs 15
  # -> <root>/pairs/<key>/{good,bad}.log and <root>/labels.json (read by
  #    `run_llm_ab.py --sets realci --realci-labels <root>/labels.json`)

Network use: a few thousand small JSON/XML reads for `scan`; `build` downloads candidate
component logs (deleted again when not used) and stops at --max-gb.
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

UA = {"User-Agent": "Mozilla/5.0 (compatible; log-research)"}
BUCKET = "kubernetes-ci-logs"
GCS = f"https://storage.googleapis.com/{BUCKET}/"
JOBS = [
    "ci-kubernetes-e2e-gci-gce",
    "ci-kubernetes-e2e-gce-cos-default-master",
    "ci-kubernetes-e2e-gce-cos-default-stable1",
    "ci-kubernetes-e2e-gce-cos-default-stable2",
    "ci-kubernetes-e2e-gce-cos-serial-master",
    "ci-kubernetes-e2e-gce-cos-serial-stable1",
    "ci-kubernetes-e2e-gce-cos-slow-master",
    "ci-kubernetes-e2e-gce-cos-slow-stable1",
    "ci-kubernetes-e2e-gci-gce-containerd",
    "ci-kubernetes-e2e-gci-gce-alpha-enabled-default",
    "ci-kubernetes-e2e-gci-gce-coredns",
    "ci-kubernetes-e2e-gci-gce-coredns-nodecache",
    "ci-kubernetes-e2e-gce-network-policies",
    "ci-kubernetes-e2e-gci-gce-autoscaling",
]
# Component logs worth labelling (path suffix under artifacts/<node>/).
COMPONENTS = ("kube-controller-manager.log", "kube-scheduler.log", "kubelet.log", "kube-apiserver.log")
MIN_BYTES = 40_000_000


def get(url, timeout=60, tries=4):
    for i in range(tries):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()
        except Exception:
            if i == tries - 1:
                raise
            time.sleep(2 * (i + 1))


def ls(prefix, delim=True):
    """(prefixes, objects) under a bucket prefix."""
    pre, obj, tok = [], [], None
    while True:
        q = {"prefix": prefix, "maxResults": "1000"}
        if delim:
            q["delimiter"] = "/"
        if tok:
            q["pageToken"] = tok
        d = json.loads(get(f"https://storage.googleapis.com/storage/v1/b/{BUCKET}/o?" + urllib.parse.urlencode(q)))
        pre += d.get("prefixes", [])
        obj += d.get("items", [])
        tok = d.get("nextPageToken")
        if not tok:
            return pre, obj


def finished(build):
    try:
        return json.loads(get(GCS + build + "finished.json"))
    except Exception:
        return {}


# ---- junit failures -------------------------------------------------------------------

SKIP_TEST = re.compile(r"BeforeSuite|AfterSuite|ReportAfterSuite|^\s*$|DumpClusterLogs|Up$|Down$|Test$")


def failures(xml_bytes):
    out = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return out
    for tc in root.iter("testcase"):
        f = tc.find("failure")
        if f is None:
            continue
        name = tc.get("name") or ""
        if SKIP_TEST.search(name):
            continue
        msg = (f.get("message") or "") + "\n" + (f.text or "")
        so = "".join((tc.find(t).text or "") for t in ("system-out", "system-err") if tc.find(t) is not None)
        out.append({"name": name, "message": msg[:20000], "out": so[:2000000]})
    return out


# Words that look like ids but are not specific to one run.
STOP = set("""kubernetes default kube-system garbage-collector controller namespace container
containers e2e-framework framework condition""".split())
ID_RX = re.compile(r"\b[a-z][a-z0-9]*(?:[-.][a-z0-9]+)*\b")
UUID_RX = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
NS_RX = re.compile(r"(?:in namespace|namespace:?)\s*[\"']?([a-z][a-z0-9-]*-\d{2,6})\b")


def run_ids(text):
    """Tokens of a failure message that name objects of this run only: random suffixes,
    numbered namespaces, UIDs."""
    ids = set(UUID_RX.findall(text))
    for t in ID_RX.findall(text):
        if t in STOP or t.endswith(".go") or len(t) < 7 or "." in t and not re.search(r"\d", t):
            continue
        last = re.split(r"[-.]", t)[-1]
        if re.fullmatch(r"\d{2,6}", last) and "-" in t:  # namespace-1234, pod-12
            ids.add(t)
        elif re.fullmatch(r"[a-z0-9]{5}", last) and re.search(r"\d", last) and "-" in t:  # name-x8z2k
            ids.add(t)
        elif re.fullmatch(r"[a-z]+[a-z0-9]{5}", t) and re.search(r"\d", t[-5:]) and re.search(r"[a-z]", t[-5:]):
            ids.add(t)  # dependentx8mqm
    # drop versions and generic numbered names (volume1, testpod4) shared by many tests
    return {i for i in ids if not re.fullmatch(r"v\d+(?:[.-]\w+)*|\d[\d.-]*|[a-z]+\d{1,3}", i)}


def namespaces(test):
    return set(NS_RX.findall(test["out"])) | set(NS_RX.findall(test["message"]))


# ---- scan -----------------------------------------------------------------------------


def scan_job(job, n):
    pre, _ = ls(f"logs/{job}/")
    builds = [p for p in pre if p.rstrip("/").split("/")[-1].isdigit()][-n:]
    with cf.ThreadPoolExecutor(16) as ex:
        fins = list(ex.map(finished, builds))
    rows = [{"job": job, "build": b, "result": f.get("result"), "ts": f.get("timestamp")} for b, f in zip(builds, fins)]
    for r in rows:
        if r["result"] != "FAILURE":
            continue
        _, objs = ls(r["build"] + "artifacts/", False)
        r["files"] = {o["name"].split("/artifacts/", 1)[1]: int(o["size"]) for o in objs}
        tests = []
        for name in r["files"]:
            if re.fullmatch(r"junit[^/]*\.xml", name):
                tests += failures(get(GCS + r["build"] + "artifacts/" + name))
        r["failed"] = [{"name": t["name"], "message": t["message"][:4000], "ids": sorted(run_ids(t["message"])),
                        "ns": sorted(namespaces(t))} for t in tests]
    return rows


def cmd_scan(a):
    os.makedirs(a.root, exist_ok=True)
    out = os.path.join(a.root, "scan.json")
    rows = []
    with cf.ThreadPoolExecutor(3) as ex:
        for job_rows in ex.map(lambda j: scan_job(j, a.builds), a.jobs.split(",")):
            rows += job_rows
            f = [r for r in job_rows if r["result"] == "FAILURE"]
            print(f"{job_rows[0]['job'] if job_rows else '?'}: {len(job_rows)} builds, {len(f)} failed, "
                  f"{sum(1 <= len(r['failed']) <= 3 for r in f)} with 1-3 failed tests", flush=True)
    json.dump(rows, open(out, "w"), indent=0)
    print("wrote", out)


# ---- build ----------------------------------------------------------------------------

LEVEL = re.compile(r"(?:^|\]: )[EW]\d{4} \d\d:\d\d:\d\d\.\d+ +\d+ ")


# klog header, at line start or after a journald prefix ("Dec 11 ... kubelet[2527]: I1211 ...")
KLOG_TS = re.compile(r"(?:^|\]: )[IWEF](\d{2})(\d{2}) (\d{2}):(\d{2}):(\d{2})\.\d+ +\d+ ")
FAIL_TS = re.compile(r"@ (\d{2})/(\d{2})/\d{2} (\d{2}):(\d{2}):(\d{2})")


def stamp(m):
    mo, d, h, mi, s = map(int, m.groups())
    return (((mo * 31 + d) * 24 + h) * 60 + mi) * 60 + s


WINDOW = 600  # fault lines must be within 10 minutes before the failure
VERB = re.compile(r"(?i)delet|fail|error|evict|kill|timed out|i/o timeout|deadline exceeded|denied|refused|unhealthy")
# Namespace teardown noise: the node may no longer read a deleted test pod.
TEARDOWN = re.compile(r"Failed to get status for pod.*is forbidden|Failed to update status for pod.*forbidden")


def stream_label(url, dst, ids, until=0):
    """Download url to dst while collecting the lines (1-based) that name any id as a whole
    word, skipping HTTP access-log lines and lines after `until` (the failure time: cleanup
    after a failed test is not the fault)."""
    hits = []
    pat = (re.compile(r"(?<![\w-])(" + "|".join(re.escape(i) for i in sorted(ids, key=len, reverse=True))
                      + r")(?![\w-])") if ids else None)
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=120) as r, open(dst, "wb") as o:
        n, buf = 0, b""
        while True:
            chunk = r.read(1 << 22)
            if not chunk:
                break
            o.write(chunk)
            buf += chunk
            lines = buf.split(b"\n")
            buf = lines.pop()
            for ln in lines:
                n += 1
                if pat:
                    s = ln.decode("utf-8", "replace")
                    m = pat.search(s)
                    t = KLOG_TS.search(s)
                    if m and "httplog.go" not in s and not TEARDOWN.search(s) and t and until - WINDOW <= stamp(t) <= until + 2:
                        hits.append((n, m.group(1), bool(LEVEL.search(s)), bool(VERB.search(s.split(".go:", 1)[-1]))))  # message only, not the file name
        if buf:
            n += 1
    return hits, n


def pick_truth(hits, strong, max_truth):
    """Fault lines (all within WINDOW before the failure): warning/error lines that name a
    failure-message object, else info lines naming one with a failure verb (delete, fail, ...),
    else warning/error lines naming the test namespace."""
    s_lv = [n for n, i, lv, vb in hits if i in strong and lv]
    s_vb = [n for n, i, lv, vb in hits if i in strong and vb]
    ns_lv = [n for n, i, lv, vb in hits if i not in strong and lv]
    for cand, kind, cap in ((s_lv, "id+level", max_truth), (s_vb, "id+verb", 10), (ns_lv, "ns+level", max_truth)):
        if 1 <= len(cand) <= cap:
            return cand, kind
    return [], ""


def components(files):
    return [p for p, s in files.items() if p.endswith(COMPONENTS) and "/" in p and s >= MIN_BYTES
            and not p.endswith("-audit.log")]


SYMPTOM = [
    (r"timed out|timeout|Timed out|deadline exceeded|context deadline", "it timed out waiting for things to get ready"),
    (r"not found|NotFound", "an object the test expected to still exist was gone"),
    (r"already exists|AlreadyExists", "creating an object failed because it was already there"),
    (r"forbidden|Forbidden|Unauthorized", "the API refused a request"),
    (r"refused|reset by peer|EOF|unreachable|no route", "a connection failed"),
    (r"[Ee]xpected|to equal|to be", "a check on the result did not hold"),
]


COMPONENT_NAME = {"kubelet.log": "kubelet log of the node that ran the test",
                  "kube-controller-manager.log": "kube-controller-manager log",
                  "kube-scheduler.log": "kube-scheduler log", "kube-apiserver.log": "kube-apiserver log"}


def describe(job, test, component):
    name = re.sub(r"\[(It|sig-[^\]]+|Feature:[^\]]+|Serial|Slow|Disruptive|Conformance|NodeConformance|"
                  r"Flaky|Feature[^\]]*|Skipped[^\]]*|"
                  r"Environment:[^\]]+|LinuxOnly|NodeFeature:[^\]]+)\]\s*", "", test["name"]).strip()
    why = ""
    for rx, text in SYMPTOM:
        if re.search(rx, test["message"]):
            why = text
            break
    return (f"The periodic Kubernetes e2e job {job} went red on this run: the test \"{name}\" failed{', ' + why if why else ''}. "
            f"The previous run of the same job passed. Here is the {component} from the failed run and the "
            f"same log from the passing run; where in the failed run's log does it go wrong?")


def full_message(build, name):
    for f in build["files"]:
        if re.fullmatch(r"junit[^/]*\.xml", f):
            for t in failures(get(GCS + build["build"] + "artifacts/" + f)):
                if t["name"] == name:
                    return t["message"]
    return ""


def cmd_build(a):
    rows = json.load(open(os.path.join(a.root, "scan.json")))
    by_job = {}
    for r in rows:
        by_job.setdefault(r["job"], []).append(r)
    cands = []
    for r in rows:
        if r["result"] != "FAILURE" or not (1 <= len(r.get("failed") or []) <= 3):
            continue
        prev = [g for g in by_job[r["job"]] if g["result"] == "SUCCESS" and g["build"] < r["build"]]
        if not prev or not components(r["files"]):
            continue
        cands.append((r, prev[-1]))
    # biggest logs first, one pair per failed test name
    cands.sort(key=lambda c: -max(c[0]["files"][p] for p in components(c[0]["files"])))
    labels_path = os.path.join(a.root, "labels.json")
    lab = json.load(open(labels_path)) if os.path.exists(labels_path) else {"root": a.root, "pairs": []}
    seen = {p["test"] for p in lab["pairs"]}  # each failing test once
    seen_builds = {p["bad_build"] for p in lab["pairs"]}
    used = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(os.path.join(a.root, "pairs"))
               for f in fs) if os.path.isdir(os.path.join(a.root, "pairs")) else 0
    tried = set(json.load(open(os.path.join(a.root, "tried.json")))) if os.path.exists(
        os.path.join(a.root, "tried.json")) else set()
    for bad, good in cands:
        if len(lab["pairs"]) >= a.pairs or used > a.max_gb * 1e9:
            break
        if bad["build"] in seen_builds or bad["build"] in tried:
            continue
        tried.add(bad["build"])
        json.dump(sorted(tried), open(os.path.join(a.root, "tried.json"), "w"))
        test = next((t for t in bad["failed"] if t["name"] not in seen and (t["ids"] or t["ns"])), None)
        if not test:
            continue
        full = full_message(bad, test["name"])  # scan.json keeps 4 KB; the failure time is at the end
        ft = FAIL_TS.search(full)
        if not ft:
            print(f"   {test['name'][:80]}: no failure time, skipped")
            continue
        strong = set(run_ids(test["message"]))
        ids = strong | set(test["ns"])
        if not ids:
            continue
        bid = bad["build"].rstrip("/").split("/")[-1]
        key = f"{bad['job'].replace('ci-kubernetes-e2e-', '')}/{bid}"
        d = os.path.join(a.root, "pairs", key.replace("/", "_"))
        os.makedirs(d, exist_ok=True)
        best = None
        comps = sorted(components(bad["files"]), key=lambda p: -bad["files"][p])
        print(f"{key}: {test['name'][:90]} ids={sorted(ids)[:6]} ({len(comps)} logs)", flush=True)
        def fetch(i_comp):
            i, comp = i_comp
            tmp = os.path.join(d, f"cand{i}.log")
            try:
                return comp, tmp, stream_label(GCS + bad["build"] + "artifacts/" + comp, tmp, ids, stamp(ft))
            except Exception as e:
                print("   download failed", comp, str(e)[:80])
                return comp, tmp, None

        with cf.ThreadPoolExecutor(len(comps) or 1) as ex:
            got = list(ex.map(fetch, enumerate(comps)))
        for comp, tmp, res in got:
            if res is None:
                if os.path.exists(tmp):
                    os.remove(tmp)
                continue
            hits, nlines = res
            truth, kind = pick_truth(hits, strong, a.max_truth)
            rank = ({"id+level": 3, "id+verb": 2, "ns+level": 1}.get(kind, 0), bad["files"][comp])
            print(f"   {comp}: {bad['files'][comp] / 1e6:.0f} MB, {len(hits)} id lines -> {len(truth)} {kind}", flush=True)
            if truth and (best is None or rank > best[0]):
                os.replace(tmp, os.path.join(d, "bad.log"))
                best = (rank, comp, truth, kind, nlines)
            else:
                os.remove(tmp)
        if not best:
            os.rmdir(d) if not os.listdir(d) else None
            continue
        _, comp, truth, kind, nlines = best
        node, base = comp.rsplit("/", 1)
        gfiles = {o["name"].split("/artifacts/", 1)[1]: int(o["size"]) for o in ls(good["build"] + "artifacts/", False)[1]}
        same = [p for p in gfiles if p.endswith("/" + base) and ("master" in p) == ("master" in node)]
        if not same:
            print("   no matching good log")
            continue
        gcomp = min(same, key=lambda p: abs(gfiles[p] - bad["files"][comp]))
        get_to = os.path.join(d, "good.log")
        stream_label(GCS + good["build"] + "artifacts/" + gcomp, get_to, set())
        used += os.path.getsize(get_to) + os.path.getsize(os.path.join(d, "bad.log"))
        p = {"key": key, "job": bad["job"], "test": test["name"], "bad_build": bad["build"], "good_build": good["build"],
             "component": base, "bad_file": comp, "good_file": gcomp, "label_kind": kind,
             "good": {"path": os.path.relpath(get_to, a.root), "bytes": os.path.getsize(get_to)},
             "bad": {"path": os.path.relpath(os.path.join(d, "bad.log"), a.root),
                     "bytes": os.path.getsize(os.path.join(d, "bad.log")), "lines": nlines},
             "fault_lines": truth, "ids": sorted(ids), "desc": describe(bad["job"], test, COMPONENT_NAME.get(base, base)),
             "message": test["message"][:2000], "group": f"{base.replace('.log', '')}/{kind}"}
        lab["pairs"].append(p)
        seen.add(test["name"])
        seen_builds.add(bad["build"])
        json.dump(lab, open(labels_path, "w"), indent=1)
        print(f"   PAIR {len(lab['pairs'])}: {base} {kind} {len(truth)} lines; used {used / 1e9:.1f} GB", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["scan", "build"])
    ap.add_argument("--root", required=True, help="output folder outside the repository")
    ap.add_argument("--jobs", default=",".join(JOBS))
    ap.add_argument("--builds", type=int, default=150, help="latest N builds per job to scan")
    ap.add_argument("--pairs", type=int, default=15)
    ap.add_argument("--max-truth", type=int, default=25, help="drop pairs with more fault lines than this")
    ap.add_argument("--max-gb", type=float, default=40)
    a = ap.parse_args()
    if os.path.realpath(a.root).startswith(os.path.dirname(os.path.dirname(os.path.realpath(__file__)))):
        sys.exit("--root must be outside the repository (third-party logs and labels)")
    {"scan": cmd_scan, "build": cmd_build}[a.cmd](a)


if __name__ == "__main__":
    main()
