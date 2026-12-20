#!/usr/bin/env python3
"""Which chip platform does each Android bugreport / device log in the corpus
come from? Looks for `[ro.board.platform]`, `[ro.hardware]`,
`[ro.soc.manufacturer]`, `[ro.soc.model]`, `Hardware :` (cpuinfo) and
`androidboot.hardware=` in the first MAX_BYTES of every text member of
zip / tar archives (and plain text files) whose name looks like a bugreport,
dumpstate, logcat, getprop or kernel log. Prints counts per vendor and the
issues holding logs from two different vendors (candidate cross-platform
pairs). Only vendor/platform names and file names are written, no log text.

    python3 -I bench/scan_android_platforms.py --out bench/results/android-platforms-2026-12-10.json
"""

import argparse
import concurrent.futures
import gzip
import json
import os
import re
import tarfile
import zipfile

DATA_ROOT = os.environ.get("LOGVEER_DATA_ROOT", "")
CLEAN_INDEX = os.environ.get("LOGVEER_CLEAN_INDEX") or (
    os.path.join(DATA_ROOT, "issue-benchmarks", "clean_benchmark_index.jsonl") if DATA_ROOT else ""
)
LOCAL = os.environ.get("LOGVEER_BR_DIR") or (os.path.join(DATA_ROOT, "android-bugreports") if DATA_ROOT else "")
NAME = re.compile(r"bugreport|dumpstate|logcat|getprop|dmesg|kmsg|build\.prop|cpuinfo", re.I)
MAX_BYTES = 64 << 20
PROPS = re.compile(rb"\[(ro\.board\.platform|ro\.hardware|ro\.soc\.manufacturer|ro\.soc\.model|ro\.product\.board|ro\.hardware\.chipname)\]: \[([^\]\n]{1,40})\]"
                   rb"|^Hardware\s*:\s*([^\n]{1,60})|androidboot\.hardware=(\S{1,40})", re.M)
VENDORS = [  # (vendor, regex over the platform strings)
    ("qualcomm", re.compile(r"qcom|qualcomm|^(msm|sdm|sm|apq|kona|lahaina|taro|kalama|pineapple|sun|lito|bengal|holi|trinket|atoll|sdm\d+|msmnile|parrot|crow)\d*\b", re.I)),
    ("mediatek", re.compile(r"mediatek|^mt\d+|mt6\d{3}|^k\d{2}v\d", re.I)),
    ("exynos", re.compile(r"exynos|^s5e\d+|samsungexynos|^universal\d+", re.I)),
    ("unisoc", re.compile(r"unisoc|spreadtrum|^(sp|ums|sc|ud|t)\d{3,}|^s9863", re.I)),
    ("tensor", re.compile(r"^(gs\d{3}|zuma|zumapro|tensor|google)\b|gs101|gs201", re.I)),
    ("hisilicon", re.compile(r"kirin|hisi|^hi\d{4}", re.I)),
    ("x86", re.compile(r"x86|intel|ranchu|goldfish|waydroid|cutf", re.I)),
]


def vendor(values):
    for v in values:
        for name, rx in VENDORS:
            if rx.search(v):
                return name
    return None


def scan_bytes(data, found):
    for m in PROPS.finditer(data):
        if m.group(1):
            found.setdefault(m.group(1).decode(), m.group(2).decode(errors="replace").strip())
        elif m.group(3):
            found.setdefault("Hardware", m.group(3).decode(errors="replace").strip())
        elif m.group(4):
            found.setdefault("androidboot.hardware", m.group(4).decode(errors="replace").strip())


def scan_file(path):
    found = {}
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    if info.is_dir() or info.file_size == 0:
                        continue
                    n = info.filename.lower()
                    if n.endswith((".txt", ".log", ".prop")) or "bugreport" in n or "getprop" in n:
                        with z.open(info) as f:
                            scan_bytes(f.read(MAX_BYTES), found)
                    if "ro.board.platform" in found:
                        break
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                for m in t:
                    if m.isfile() and m.size and not m.name.lower().endswith((".png", ".jpg", ".so", ".apk")):
                        f = t.extractfile(m)
                        if f:
                            scan_bytes(f.read(MAX_BYTES), found)
                    if "ro.board.platform" in found:
                        break
        elif path.endswith(".gz"):
            with gzip.open(path) as f:
                scan_bytes(f.read(MAX_BYTES), found)
        else:
            with open(path, "rb") as f:
                scan_bytes(f.read(MAX_BYTES), found)
    except Exception as e:  # corrupt archives are common in the corpus
        return {"error": type(e).__name__}
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", default=CLEAN_INDEX, help="clean_benchmark_index.jsonl (or set LOGVEER_CLEAN_INDEX / LOGVEER_DATA_ROOT)")
    ap.add_argument("--local", default=LOCAL, help="local android bugreports dir (or set LOGVEER_BR_DIR / LOGVEER_DATA_ROOT)")
    ap.add_argument("--out")
    a = ap.parse_args()
    if not a.index or not os.path.exists(a.index):
        raise SystemExit(f"missing index file: {a.index!r} (pass --index or set LOGVEER_CLEAN_INDEX / LOGVEER_DATA_ROOT)")
    jobs = []
    if a.local and os.path.isdir(a.local):
        for f in sorted(os.listdir(a.local)):
            p = os.path.join(a.local, f)
            if os.path.isfile(p):
                jobs.append(("local", f, p))
    for line in open(a.index, encoding="utf-8"):
        r = json.loads(line)
        if r["domain"] not in ("mobile_android", "modem_4g5g", "comparative_global"):
            continue
        for vf in r["valid_files"]:
            if NAME.search(vf["name"]):
                jobs.append((f"{r['repo']}#{r['number']}", vf["name"], os.path.join(r["dir"], vf["name"])))
    seen, uniq = set(), []
    for j in jobs:
        if j[2] not in seen:
            seen.add(j[2])
            uniq.append(j)
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda j: scan_file(j[2]), uniq))
    rows, per_vendor, per_issue = [], {}, {}
    for (issue, name, _), found in zip(uniq, res):
        v = vendor([found.get(k, "") for k in ("ro.board.platform", "ro.soc.manufacturer", "ro.hardware",
                                               "ro.hardware.chipname", "Hardware", "androidboot.hardware")])
        rows.append({"issue": issue, "file": name, "vendor": v,
                     **{k: found[k] for k in ("ro.board.platform", "ro.hardware", "ro.soc.manufacturer", "Hardware") if k in found},
                     **({"error": found["error"]} if "error" in found else {})})
        per_vendor[v or "unknown"] = per_vendor.get(v or "unknown", 0) + 1
        if v:
            per_issue.setdefault(issue, set()).add(v)
    cross = {i: sorted(vs) for i, vs in per_issue.items() if len(vs) >= 2}
    print("files", len(rows), "per vendor", per_vendor)
    print("issues with two vendors", len(cross), cross)
    if a.out:
        json.dump({"_note": "Chip platform per Android log file in the corpus (vendor/platform names and file names only).",
                   "per_vendor": per_vendor, "cross_vendor_issues": cross, "files": rows},
                  open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
