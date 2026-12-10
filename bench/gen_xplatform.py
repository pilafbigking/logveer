#!/usr/bin/env python3
"""Synthetic cross-platform Android log packages with a known fault.

The real corpus has no issue carrying device logs from two chip vendors (see
bench/scan_android_platforms.py), so this generator builds the product
scenario: the same app session recorded on two phones with different chips,
a passing run on platform A and a failing run on platform B. The two packages
differ the way real ones do:

  * directory layout: Qualcomm-style `bugreport-*/FS/data/log/...`, MediaTek
    `mtklog/mobilelog/APLog_*/{main_log,sys_log,kernel_log}`, Exynos
    `dumpstate/{logcat,kmsg,radio}.txt`, Unisoc `ylog/{android,kernel,modem}/`;
  * vendor tags and chatter (QC-time-services / AEE_AED / SemWifi / SPRDRIL ...);
  * timestamp and kernel line formats (logcat threadtime, MTK kernel
    `[ t](cpu)[pid:comm]`, Samsung `<6>[ t] [cpu: comm: pid]`, ylog prefix);
  * different pids, start times, noise rates and run lengths.
The app's own lines (tags, messages) are the same on both, as in reality.

One fault per pair, injected only into the bad package; its lines are found
again through `logveer view` so labels use Logveer's own line numbering of the
directory. `--scale` multiplies the noise (default 10 gives ~6 MB per pair, 1700 ~1 GB).

    python3 -I bench/gen_xplatform.py --out /tmp/xp --labels bench/results/xplatform-labels-2026-12-10.json
    python3 -I bench/gen_xplatform.py --out /tmp/xp --check bench/results/xplatform-labels-2026-12-10.json
"""

import argparse
import json
import os
import random
import re
import subprocess
import sys
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "logveer")
SEED = 20261210
APP = "com.example.shop"

PLATFORMS = {
    "qualcomm": {
        "board": "kalama", "tags": ["QC-time-services", "vendor.qti.hardware.radio", "QCNEJ", "ANDR-PERF-MPCTL",
                                    "RILQ", "qti_sensors_hal", "CNSS-DAEMON", "QSEECOMAPI"],
        "kmsgs": ["msm_vidc: %d session opened", "icnss: wlan fw ready %d", "qcom,qpnp-smb5: charger temp %d",
                  "subsys-restart: adsp powerup %d"],
        "msgs": ["perf lock acquired handle=%d dur=%d", "QMI indication 0x%d len=%d", "time_services: genoff update %d ms",
                 "sensor 0x%d batch rate=%d"],
        "errs": ["QSEECOMAPI: Error::Failed to open /dev/qseecom device err=%d", "CNSS-DAEMON: wlfw_send_qdss_trace failed %d",
                 "vendor.qti.hardware.radio: RIL_REQUEST_GET_ACTIVITY_INFO failed err=%d", "ANDR-PERF-MPCTL: Invalid profile no. %d"],
    },
    "mediatek": {
        "board": "mt6893", "tags": ["AEE_AED", "MtkCam/Utils", "mtkpower@impl", "RILD", "ccci_fsd", "MTK_FG",
                                    "wifi_fwlog", "MDM_LOG"],
        "kmsgs": ["[ccci1/mcd]md state %d", "mtk-msdc: cmd%d done", "[MALI] gpu freq %d", "charger: vbat %d mV"],
        "msgs": ["[pq] set gamma idx=%d mode=%d", "ccci md%d status=%d", "fg: soc=%d temp=%d", "mtkcam pipeline frame=%d req=%d"],
        "errs": ["AEE_AED: [process_ee_request] open fd failed %d", "ccci_fsd: fs_open fail ret=-%d",
                 "MtkCam/Utils: [getProperty] no property id=%d", "mtkpower@impl: invalid cmd %d"],
    },
    "exynos": {
        "board": "s5e9925", "tags": ["SemWifi", "ExynosCamera", "RILD2", "SLSI", "SDHMS", "SamsungAlarmManager",
                                    "SecHardwareInterface", "AudioHAL_proxy"],
        "kmsgs": ["exynos-pcie: link up %d", "s2mpu: domain %d ready", "[SLSI] dwhc %d", "mfc: inst %d open"],
        "msgs": ["SemWifi: rssi=-%d linkspeed=%d", "SDHMS: thermal level %d step %d", "SamsungAlarmManager: set %d type=%d",
                 "SLSI: rx_pkts=%d tx_pkts=%d"],
        "errs": ["SecHardwareInterface: failed to open sysfs node %d", "RILD2: [E] GetCellInfo: radio not available %d",
                 "ExynosCamera: [ERR] setParameters: invalid value %d", "AudioHAL_proxy: proxy_open: pcm error %d"],
    },
    "unisoc": {
        "board": "ums9230", "tags": ["SPRDRIL", "ylog", "sprd-power", "SprdCamera", "WCN_ENG", "sprd_hwc",
                                    "SPRD_AGPS", "UNISOC_PQ"],
        "kmsgs": ["sprd-wcn: cp2 alive %d", "sprd_hwc: fps %d", "sc27xx-fgu: cap %d", "sprd-dmc: freq %d"],
        "msgs": ["SPRDRIL: AT< +CSQ: %d,%d", "ylog: buffer flush %d bytes seq %d", "sprd-power: scene %d level %d",
                 "WCN_ENG: bt state %d wifi %d"],
        "errs": ["SPRDRIL: AT> +CEREG? -> ERROR %d", "SprdCamera: open sensor id %d failed, retry",
                 "SPRD_AGPS: supl connect fail %d", "UNISOC_PQ: load tune param error %d"],
    },
}

COMMON_TAGS = ["ActivityManager", "WindowManager", "PackageManager", "ConnectivityService", "wpa_supplicant",
               "SurfaceFlinger", "audioserver", "chatty", "GnssLocationProvider", "BatteryService"]
COMMON_MSGS = ["Displayed %s/.Main: +%dms", "Start proc %d:%s/u0a%d for activity", "notify state %d",
               "updateConfig seq=%d", "onNetworkCapabilitiesChanged %d", "set screen brightness %d",
               "gc freed %dKB", "Choreographer skipped %d frames"]

APP_STEPS = [  # (tag, message) of one app session, repeated per round
    ("ShopApp", "onCreate savedState=null"), ("NetClient", "GET /api/home -> 200 in %dms"),
    ("ImageLoader", "decoded banner %dx480"), ("ShopApp", "home rendered items=%d"),
    ("NetClient", "GET /api/cart -> 200 in %dms"), ("Player", "prepare video id=%d"),
    ("Player", "first frame after %dms"), ("Payment", "token refresh ok ttl=%d"),
    ("ShopApp", "onPause"), ("ShopApp", "onResume"),
]

FAULTS = {  # name -> (hint, lines: [(level, tag, msg)])
    "crash_npe": ("app crashes when opening the cart", [
        ("E", "AndroidRuntime", "FATAL EXCEPTION: main"),
        ("E", "AndroidRuntime", f"Process: {APP}, PID: {{pid}}"),
        ("E", "AndroidRuntime", "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.util.List.size()' on a null object reference"),
        ("E", "AndroidRuntime", "\tat com.example.shop.cart.CartAdapter.getItemCount(CartAdapter.java:57)"),
        ("I", "ActivityManager", f"Process {APP} (pid {{pid}}) has died: fg TOP")]),
    "anr": ("app freezes on the home screen", [
        ("E", "ActivityManager", f"ANR in {APP} (com.example.shop/.Main)"),
        ("E", "ActivityManager", "Reason: Input dispatching timed out (Waiting to send key event because the focused window has not finished processing all of the input events)"),
        ("W", "InputDispatcher", "Window 3a1f u0 com.example.shop/.Main is not responding. Waited 5003ms"),
        ("E", "ShopApp", "main thread blocked in DiskCache.flush 15012ms")]),
    "net_timeout": ("home page never loads", [
        ("E", "NetClient", "GET /api/home failed: java.net.SocketTimeoutException: timeout after 15000ms"),
        ("W", "NetClient", "retry 1/3 GET /api/home"),
        ("E", "NetClient", "GET /api/home failed: java.net.SocketTimeoutException: timeout after 15000ms"),
        ("E", "ShopApp", "home load failed, showing error page")]),
    "dns": ("cannot connect, says no internet", [
        ("E", "NetClient", "GET /api/home failed: java.net.UnknownHostException: Unable to resolve host \"api.example.com\": No address associated with hostname"),
        ("W", "DnsResolver", "resolv: res_nsend timeout for api.example.com"),
        ("E", "ShopApp", "offline banner shown")]),
    "camera": ("scanning a barcode shows a black screen", [
        ("E", "CameraService", "connectHelper: Camera \"0\" disconnect: device busy (-16)"),
        ("E", "Scanner", "openCamera failed: android.hardware.camera2.CameraAccessException: CAMERA_IN_USE (4)"),
        ("W", "Scanner", "preview surface never received a frame")]),
    "oom": ("app restarts while scrolling images", [
        ("E", "ImageLoader", "java.lang.OutOfMemoryError: Failed to allocate a 50331660 byte allocation with 16777216 free bytes"),
        ("I", "lowmemorykiller", f"Kill '{APP}' ({{pid}}), uid 10234, oom_score_adj 0 to free 512000kB"),
        ("I", "ActivityManager", f"Process {APP} (pid {{pid}}) has died: fg TOP")]),
    "permission": ("location never shows on the map", [
        ("W", "LocationManager", f"uid 10234 ({APP}) denied ACCESS_FINE_LOCATION"),
        ("E", "MapView", "java.lang.SecurityException: uid 10234 does not have android.permission.ACCESS_FINE_LOCATION"),
        ("W", "MapView", "falling back to last known city")]),
    "video_decoder": ("video playback stutters then stops", [
        ("E", "MediaCodec", "Codec reported err 0xfffffff4/ERROR_MALFORMED, actionCode 0"),
        ("E", "Player", "decoder c2.android.avc.decoder error -12, releasing"),
        ("E", "Player", "playback failed: ExoPlaybackException: MediaCodecVideoRenderer error, index=0")]),
    "payment_ssl": ("payment fails with a network error", [
        ("E", "Payment", "javax.net.ssl.SSLHandshakeException: java.security.cert.CertPathValidatorException: Trust anchor for certification path not found."),
        ("E", "Payment", "token refresh failed, user logged out"),
        ("W", "ShopApp", "redirect to login")]),
    "disk_full": ("saving the order fails", [
        ("E", "SQLiteLog", "(13) statement aborts at 14: [INSERT INTO orders] database or disk is full"),
        ("E", "OrderStore", "android.database.sqlite.SQLiteFullException: database or disk is full (code 13 SQLITE_FULL)"),
        ("W", "StorageManager", "low storage: 12MB free on /data")]),
    "wifi_drop": ("connection drops in the middle of checkout", [
        ("I", "wpa_supplicant", "wlan0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=4 locally_generated=1"),
        ("W", "ConnectivityService", "NetworkAgentInfo [WIFI () - 101] lost"),
        ("E", "NetClient", "POST /api/checkout failed: java.net.SocketException: Software caused connection abort")]),
    "binder_deadlock": ("app hangs after login", [
        ("W", "Binder", "Outgoing transactions from this process must be FLAG_ONEWAY"),
        ("E", "Watchdog", "*** WATCHDOG KILLING SYSTEM PROCESS: Blocked in handler on ActivityManager (ActivityManager)"),
        ("E", "ShopApp", "login callback never delivered after 30000ms")]),
}


class Clock:
    def __init__(self, start):
        self.t = start

    def tick(self, rng, lo=1, hi=40):
        self.t += timedelta(milliseconds=rng.randint(lo, hi))
        return self.t


def logcat(t, pid, tid, lvl, tag, msg):
    return f"{t:%m-%d %H:%M:%S}.{t.microsecond // 1000:03d} {pid:5d} {tid:5d} {lvl} {tag}: {msg}"


def kernel_line(style, secs, cpu, pid, comm, msg):
    if style == "mediatek":
        return f"[{secs:12.6f}] ({cpu})[{pid}:{comm}]{msg}"
    if style == "exynos":
        return f"<6>[{secs:12.6f}] [{cpu}: {comm:>14}:{pid:5d}] {msg}"
    if style == "unisoc":
        return f"[{secs:12.6f}] c{cpu} {pid:5d} {comm}: {msg}"
    return f"[{secs:12.6f}] {msg}"


def layout(plat, dev, stamp):
    """file roles -> relative path inside the package."""
    if plat == "qualcomm":
        b = f"bugreport-{dev}-{stamp:%Y-%m-%d-%H-%M-%S}"
        return {"main": f"{b}/FS/data/log/logcat.txt", "kernel": f"{b}/FS/data/log/dmesg.txt",
                "radio": f"{b}/FS/data/vendor/radio/radio_log.txt", "props": f"{b}/props.txt"}
    if plat == "mediatek":
        b = f"mtklog/mobilelog/APLog_{stamp:%Y_%m%d_%H%M%S}__1"
        return {"main": f"{b}/main_log_1__{stamp:%Y_%m%d_%H%M%S}", "sys": f"{b}/sys_log_1__{stamp:%Y_%m%d_%H%M%S}",
                "kernel": f"{b}/kernel_log_1__{stamp:%Y_%m%d_%H%M%S}", "radio": f"{b}/radio_log_1__{stamp:%Y_%m%d_%H%M%S}",
                "props": "mtklog/aee_exp/properties"}
    if plat == "exynos":
        return {"main": "dumpstate/logcat.txt", "kernel": "dumpstate/kmsg.txt", "radio": "dumpstate/radio.txt",
                "props": "dumpstate/getprop.txt"}
    return {"main": f"ylog/android/{stamp:%Y%m%d-%H%M%S}.ylog", "kernel": "ylog/kernel/kernel.log",
            "radio": "ylog/modem/modem.log", "props": "ylog/ylog_props.txt"}


def make_package(out, plat, dev, rng, rounds, scale, fault=None):
    """Writes one package; returns the fault's lines (text) if any."""
    p = PLATFORMS[plat]
    stamp = datetime(2026, 11, rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59))
    files = layout(plat, dev, stamp)
    clock, ksecs = Clock(stamp), rng.uniform(5, 300)
    app_pid, sys_pid = rng.randint(3000, 32000), rng.randint(900, 1800)
    buf = {role: [] for role in files}
    fault_at = rng.randint(rounds // 3, rounds - 2) if fault else None
    fault_text = []
    noise = int(rng.uniform(4, 12) * scale)
    sys_role = "sys" if "sys" in files else "main"
    buf[sys_role].append(logcat(clock.tick(rng), sys_pid, sys_pid, "I", "ActivityManager",
                                f"Start proc {app_pid}:{APP}/u0a234 for activity {{{APP}/{APP}.Main}}"))
    for r in range(rounds):
        for tag, msg in APP_STEPS:
            for _ in range(noise):
                role = rng.choice(["main", "main", sys_role, "kernel", "radio"])
                if role == "kernel":
                    ksecs += rng.uniform(0.001, 0.05)
                    buf["kernel"].append(kernel_line(plat, ksecs, rng.randint(0, 7), rng.randint(1, 4000),
                                                     rng.choice(["kworker/u16:2", "swapper/0", "irq/120", "system_server"]),
                                                     rng.choice(p["kmsgs"]) % rng.randint(1, 9999)))
                elif role == "radio":
                    buf["radio"].append(logcat(clock.tick(rng), 1400, 1400 + rng.randint(1, 30), "D",
                                               rng.choice(p["tags"][:5]), f"vendor event {rng.randint(1, 99999)}"))
                elif rng.random() < 0.02:  # vendor error chatter, in passing runs too
                    vtag, vmsg = rng.choice(p["errs"]).split(": ", 1)
                    buf[role].append(logcat(clock.tick(rng), rng.randint(500, 9000), rng.randint(500, 9000),
                                            "E", vtag, vmsg % rng.randint(1, 99)))
                elif rng.random() < 0.5:
                    vtag = rng.choice(p["tags"])
                    vmsg = rng.choice(p["msgs"] + ["state=%d seq=%d"]).split(": ", 1)[-1]
                    buf[role].append(logcat(clock.tick(rng), rng.randint(500, 9000), rng.randint(500, 9000),
                                            rng.choice("DIIW"), vtag, vmsg % tuple(rng.randint(0, 999) for _ in range(vmsg.count("%d")))))
                else:
                    m = rng.choice(COMMON_MSGS)
                    args = tuple(rng.randint(1, 999) if s == "%d" else APP for s in re.findall(r"%[ds]", m))
                    buf[role].append(logcat(clock.tick(rng), sys_pid, sys_pid + rng.randint(1, 80), "I",
                                            rng.choice(COMMON_TAGS), m % args))
            m = msg % rng.randint(20, 900) if "%d" in msg else msg
            buf["main"].append(logcat(clock.tick(rng, 20, 400), app_pid, app_pid, "I", tag, m))
        if r == fault_at:
            for lvl, tag, msg in FAULTS[fault][1]:
                line = logcat(clock.tick(rng, 1, 30), app_pid if tag not in ("ActivityManager", "InputDispatcher", "lowmemorykiller", "CameraService", "Watchdog", "wpa_supplicant", "ConnectivityService", "StorageManager", "LocationManager") else sys_pid,
                              app_pid, lvl, tag, msg.format(pid=app_pid))
                role = "main" if tag not in ("ActivityManager", "InputDispatcher", "lowmemorykiller", "Watchdog") else sys_role
                buf[role].append(line)
                fault_text.append(line)
            if fault in ("crash_npe", "oom"):  # the app restarts
                app_pid = rng.randint(3000, 32000)
                buf[sys_role].append(logcat(clock.tick(rng), sys_pid, sys_pid, "I", "ActivityManager",
                                            f"Start proc {app_pid}:{APP}/u0a234 for activity {{{APP}/{APP}.Main}}"))
    buf["props"] = [f"[ro.board.platform]: [{p['board']}]", f"[ro.product.device]: [{dev}]",
                    f"[ro.build.fingerprint]: [example/{dev}/{dev}:15/AP3A.{rng.randint(240000, 241231)}/1:user/release-keys]"]
    if plat == "unisoc":
        buf["main"].insert(0, f"ylog: start {stamp:%Y-%m-%d %H:%M:%S} buffer=main,system,crash,kernel")
    for role, rel in files.items():
        path = os.path.join(out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("\n".join(buf[role]) + "\n")
    return fault_text


def locate(path, texts, binary):
    """Logveer line numbers of the fault lines inside a package."""
    out = subprocess.run([binary, "view", path, "--limit", "100000000"], capture_output=True, text=True,
                         errors="replace").stdout
    want, found = set(texts), []
    for ln in out.splitlines():
        m = re.match(r"^\s*(\d+)  (.*)$", ln)
        if m and m.group(2) in want:
            found.append(int(m.group(1)))
    return sorted(found)


def to_ranges(lines):
    out = []
    for n in lines:
        if out and n <= out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def build(out, scale, binary):
    rng = random.Random(SEED)
    plats = list(PLATFORMS)
    pairs = []
    combos = [(a, b) for a in plats for b in plats if a != b]  # 12 ordered vendor pairs
    faults = list(FAULTS)
    for i in range(24):
        ga, ba = combos[i % len(combos)]
        fault = faults[i % len(faults)]
        key = f"synth-{i:02d}-{ga}-vs-{ba}-{fault}"
        base = os.path.join(out, key)
        rounds = rng.randint(30, 60)
        make_package(os.path.join(base, "good"), ga, f"{ga[:4]}dev{i}", random.Random(rng.random()), rounds, scale)
        texts = make_package(os.path.join(base, "bad"), ba, f"{ba[:4]}dev{i}", random.Random(rng.random()),
                             rounds + rng.randint(-5, 5), scale, fault)
        lines = locate(os.path.join(base, "bad"), texts, binary)
        pairs.append({"key": key, "synthetic": True, "good_platform": ga, "bad_platform": ba, "fault": fault,
                      "good": f"{key}/good", "bad": f"{key}/bad", "args": ["--hint", FAULTS[fault][0]],
                      "fault_lines": to_ranges(lines), "expected_fault_lines": len(texts)})
    return pairs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--scale", type=float, default=10.0, help="noise multiplier (10 -> ~6 MB per pair, 1700 -> ~1 GB)")
    ap.add_argument("--bin", default=BIN)
    ap.add_argument("--labels", help="write labels (synthetic pairs replace earlier synthetic ones)")
    ap.add_argument("--check", help="regenerate and verify fault lines against this labels file")
    a = ap.parse_args()
    pairs = build(a.out, a.scale, a.bin)
    bad = [p["key"] for p in pairs if sum(e - s + 1 for s, e in p["fault_lines"]) != p["expected_fault_lines"]]
    if bad:
        sys.exit(f"fault lines not found exactly once: {bad}")
    if a.check and a.scale == 10.0:
        old = {p["key"]: p for p in json.load(open(a.check))["pairs"] if p.get("synthetic")}
        diff = [p["key"] for p in pairs if old.get(p["key"], {}).get("fault_lines") != p["fault_lines"]]
        if diff:
            sys.exit(f"generator output differs from labels: {diff}")
    if a.labels:
        lab = json.load(open(a.labels)) if os.path.exists(a.labels) else {"pairs": []}
        lab["pairs"] = [p for p in lab["pairs"] if not p.get("synthetic")] + pairs
        lab["_note"] = ("Cross-platform Android pairs (good on chip vendor A, bad on vendor B). synthetic = made by "
                        "bench/gen_xplatform.py (seeded; regenerated at evaluation time); real = corpus files, root + "
                        "relative paths. fault_lines = bad-package line ranges in Logveer's numbering. No log text.")
        json.dump(lab, open(a.labels, "w"), indent=1)
    print(f"{len(pairs)} pairs in {a.out}")


if __name__ == "__main__":
    main()
