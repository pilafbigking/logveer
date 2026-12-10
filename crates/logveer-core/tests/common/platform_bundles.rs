//! Synthetic Android log bundles in two chipset vendors' styles, with one
//! injected fault, for the bundle pairing tests and GB-scale measurements.
//!
//! - Good: a Qualcomm-style tree (`qcom_logs/android/logcat_main_<date>_NN.txt`,
//!   `logcat_radio_*`, `logcat_system_*`, `kernel/dmesg_*.txt`) plus a
//!   collection script, a README and a screenshot (not logs).
//! - Bad: a MediaTek-style tree (`mtklog/mobilelog/APLog_<date>__1/main_log_N__<date>`
//!   without extension, `radio_log_*`, `sys_log_*`, `kernel_log_*`), an AEE
//!   crash report that has no counterpart on the good side, a binary modem
//!   log and a config file (not logs).
//!
//! Both sides share the app / framework messages; each adds its own vendor
//! noise (perf HAL, thermal driver, ...). The fault: from 70% of the main
//! log on, the app's sync fails with `ETIMEDOUT` and retries, and the AEE
//! report records the resulting crash.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// Lines that carry the fault (substring match).
pub const FAULT_MAIN: &str = "failed: ETIMEDOUT";
pub const FAULT_CRASH: &str = "retry budget exhausted";

/// Builds the path of shard `n` (1-based).
type ShardPath = Box<dyn Fn(usize) -> PathBuf>;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Vendor {
    Qcom,
    Mtk,
}

/// Writes logcat lines into numbered shards of at most `shard_bytes`.
struct Sharded {
    paths: Vec<PathBuf>,
    make: ShardPath,
    w: Option<BufWriter<File>>,
    written: u64,
    shard_bytes: u64,
}

impl Sharded {
    fn new(shard_bytes: u64, make: ShardPath) -> Self {
        Self {
            paths: Vec::new(),
            make,
            w: None,
            written: 0,
            shard_bytes,
        }
    }
    fn line(&mut self, s: &str) {
        if self.w.is_none() || self.written >= self.shard_bytes {
            let p = (self.make)(self.paths.len() + 1);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            self.w = Some(BufWriter::with_capacity(1 << 20, File::create(&p).unwrap()));
            self.paths.push(p);
            self.written = 0;
        }
        let w = self.w.as_mut().unwrap();
        w.write_all(s.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
        self.written += s.len() as u64 + 1;
    }
}

fn ts(ms: u64) -> String {
    let s = ms / 1000;
    format!(
        "12-10 {:02}:{:02}:{:02}.{:03}",
        (12 + s / 3600) % 24,
        (s / 60) % 60,
        s % 60,
        ms % 1000
    )
}

fn logcat(ms: u64, pid: u32, tid: u32, lvl: char, tag: &str, msg: &str) -> String {
    format!("{}  {pid:5} {tid:5} {lvl} {tag}: {msg}", ts(ms))
}

/// Main-buffer lines (app + framework + vendor noise).
fn main_line(r: &mut Rng, v: Vendor, ms: u64, i: u64, faulty: bool) -> String {
    let app = 4321;
    if faulty && r.below(5) == 0 {
        return if r.below(2) == 0 {
            logcat(
                ms,
                app,
                app + 7,
                'E',
                "NetSync",
                &format!(
                    "connect to api.example.com:443 {FAULT_MAIN} (attempt {})",
                    r.below(9) + 1
                ),
            )
        } else {
            logcat(
                ms,
                app,
                app + 7,
                'W',
                "NetSync",
                &format!("retry in {} ms", 500 + r.below(4) * 500),
            )
        };
    }
    match r.below(10) {
        0 => logcat(
            ms,
            app,
            app + 7,
            'I',
            "NetSync",
            &format!("sync start id={i}"),
        ),
        1 => logcat(
            ms,
            app,
            app + 7,
            'I',
            "NetSync",
            &format!("fetched {} items in {} ms", r.below(80), 20 + r.below(60)),
        ),
        2 => logcat(
            ms,
            app,
            app + 7,
            'I',
            "NetSync",
            &format!("sync done id={i}"),
        ),
        3 => logcat(
            ms,
            1000,
            1100,
            'I',
            "ActivityManager",
            &format!(
                "Displayed com.example.app/.MainActivity: +{}ms",
                300 + r.below(200)
            ),
        ),
        4 => logcat(
            ms,
            app,
            app,
            'D',
            "RecyclerView",
            &format!(
                "bind position={} view=0x{:x}",
                r.below(50),
                r.next() & 0xffff
            ),
        ),
        5 => logcat(
            ms,
            1000,
            1200,
            'I',
            "ConnectivityService",
            &format!(
                "NetworkAgentInfo [WIFI () - {}] validation passed",
                100 + r.below(5)
            ),
        ),
        _ => match v {
            Vendor::Qcom => match r.below(3) {
                0 => logcat(
                    ms,
                    900,
                    910,
                    'I',
                    "ANDR-PERF-MPCTL",
                    &format!(
                        "perf lock acquire handle={} duration={}",
                        r.below(4000),
                        r.below(3000)
                    ),
                ),
                1 => logcat(
                    ms,
                    905,
                    915,
                    'D',
                    "vendor.qti.hardware.servicetracker",
                    &format!("bind client {} to service {}", r.below(90), r.below(20)),
                ),
                _ => logcat(
                    ms,
                    880,
                    881,
                    'I',
                    "QC-time-services",
                    &format!("time update offset={}", r.below(100000)),
                ),
            },
            Vendor::Mtk => match r.below(3) {
                0 => logcat(
                    ms,
                    700,
                    710,
                    'I',
                    "MtkPowerHal",
                    &format!("boost hint {} dur={}", r.below(30), r.below(3000)),
                ),
                1 => logcat(
                    ms,
                    705,
                    720,
                    'D',
                    "AEE_AED",
                    &format!("heartbeat seq={}", r.below(1_000_000)),
                ),
                _ => logcat(
                    ms,
                    690,
                    691,
                    'I',
                    "MtkSystemServer",
                    &format!("boot prof stage={} t={}", r.below(12), r.below(90000)),
                ),
            },
        },
    }
}

fn radio_line(r: &mut Rng, v: Vendor, ms: u64) -> String {
    match (r.below(4), v) {
        (0, _) => logcat(
            ms,
            1500,
            1520,
            'D',
            "RILJ",
            &format!("[{}]< SIGNAL_STRENGTH rssi={}", r.below(9999), r.below(31)),
        ),
        (1, _) => logcat(
            ms,
            1500,
            1520,
            'D',
            "RILJ",
            &format!("[{}]> DATA_REGISTRATION_STATE", r.below(9999)),
        ),
        (2, Vendor::Qcom) => logcat(
            ms,
            800,
            801,
            'I',
            "qcrilNrd",
            &format!("qmi indication 0x{:x}", r.below(255)),
        ),
        (2, Vendor::Mtk) => logcat(
            ms,
            600,
            601,
            'I',
            "mtkfusionrild",
            &format!("URC +ECSQ: {},{}", r.below(31), r.below(99)),
        ),
        _ => logcat(
            ms,
            1500,
            1521,
            'I',
            "ServiceState",
            &format!("voice=IN_SERVICE data=IN_SERVICE rat={}", 13 + r.below(7)),
        ),
    }
}

fn system_line(r: &mut Rng, ms: u64) -> String {
    match r.below(3) {
        0 => logcat(
            ms,
            1000,
            1300,
            'I',
            "PackageManager",
            &format!("scan package com.vendor.app{}", r.below(40)),
        ),
        1 => logcat(
            ms,
            1000,
            1310,
            'W',
            "BatteryService",
            &format!("level={} temp={}", r.below(100), 250 + r.below(100)),
        ),
        _ => logcat(
            ms,
            1000,
            1320,
            'I',
            "WindowManager",
            &format!("relayout window token={}", r.below(500)),
        ),
    }
}

fn kernel_line(r: &mut Rng, v: Vendor, ms: u64) -> String {
    let t = format!(
        "[{:5}.{:06}]",
        ms / 1000,
        (ms % 1000) * 1000 + r.below(1000)
    );
    match (r.below(3), v) {
        (0, _) => format!(
            "{t} wlan: rx packets={} drops={}",
            r.below(99999),
            r.below(9)
        ),
        (1, Vendor::Qcom) => format!(
            "{t} msm_thermal: cpu{} temp {}",
            r.below(8),
            40 + r.below(30)
        ),
        (1, Vendor::Mtk) => format!(
            "{t} [mtk_thermal] cpu{} temp {}",
            r.below(8),
            40 + r.below(30)
        ),
        _ => format!(
            "{t} healthd: battery l={} v={}",
            r.below(100),
            3700 + r.below(500)
        ),
    }
}

/// Paths written for one side.
pub struct Bundle {
    pub root: PathBuf,
    pub log_files: usize,
    pub bytes: u64,
}

fn dir_bytes(p: &Path) -> u64 {
    let mut n = 0;
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        n += if m.is_dir() {
            dir_bytes(&e.path())
        } else {
            m.len()
        };
    }
    n
}

/// Write one side under `root`. `total_bytes` is the approximate size of
/// all logs; `shard_bytes` the size of each rotated shard.
fn write_side(root: &Path, v: Vendor, total_bytes: u64, shard_bytes: u64, seed: u64) -> Bundle {
    let mut r = Rng(seed | 1);
    let faulty = v == Vendor::Mtk;
    let (main_mk, radio_mk, sys_mk, kern_mk): (ShardPath, ShardPath, ShardPath, ShardPath) = match v
    {
        Vendor::Qcom => {
            let a = root.join("qcom_logs/android");
            let k = root.join("qcom_logs/kernel");
            let (a1, a2, a3) = (a.clone(), a.clone(), a);
            (
                Box::new(move |n| a1.join(format!("logcat_main_20261210_120000_{n:02}.txt"))),
                Box::new(move |n| a2.join(format!("logcat_radio_20261210_120000_{n:02}.txt"))),
                Box::new(move |n| a3.join(format!("logcat_system_20261210_120000_{n:02}.txt"))),
                Box::new(move |n| k.join(format!("dmesg_20261210_{n:02}.txt"))),
            )
        }
        Vendor::Mtk => {
            let m = root.join("mtklog/mobilelog/APLog_2026_1210_120500__1");
            let (m1, m2, m3, m4) = (m.clone(), m.clone(), m.clone(), m);
            (
                Box::new(move |n| m1.join(format!("main_log_{n}__2026_1210_120500"))),
                Box::new(move |n| m2.join(format!("radio_log_{n}__2026_1210_120500"))),
                Box::new(move |n| m3.join(format!("sys_log_{n}__2026_1210_120500"))),
                Box::new(move |n| m4.join(format!("kernel_log_{n}__2026_1210_120500"))),
            )
        }
    };
    let mut main = Sharded::new(shard_bytes, main_mk);
    let mut radio = Sharded::new(shard_bytes, radio_mk);
    let mut sys = Sharded::new(shard_bytes, sys_mk);
    let mut kern = Sharded::new(shard_bytes, kern_mk);
    // ~110 bytes per line; main 60%, radio 15%, system 15%, kernel 10%.
    let lines = (total_bytes / 110).max(400);
    let main_n = lines * 6 / 10;
    let fault_from = main_n * 7 / 10;
    let mut ms = 0u64;
    for i in 0..main_n {
        ms += 1 + r.below(20);
        main.line(&main_line(&mut r, v, ms, i, faulty && i >= fault_from));
        if i % 4 == 0 {
            radio.line(&radio_line(&mut r, v, ms));
            sys.line(&system_line(&mut r, ms));
        }
        if i % 6 == 0 {
            kern.line(&kernel_line(&mut r, v, ms));
        }
    }
    let log_files = main.paths.len() + radio.paths.len() + sys.paths.len() + kern.paths.len();
    drop((main, radio, sys, kern));

    // Not logs.
    match v {
        Vendor::Qcom => {
            let t = root.join("qcom_logs/tools");
            fs::create_dir_all(&t).unwrap();
            fs::write(
                t.join("pull_logs.py"),
                "#!/usr/bin/env python3\nimport subprocess\n\ndef pull(dev):\n    \
                 subprocess.run(['adb', '-s', dev, 'pull', '/data/vendor/logs'])\n\n\
                 if __name__ == '__main__':\n    pull('emulator-5554')\n",
            )
            .unwrap();
            fs::write(
                root.join("qcom_logs/README.md"),
                "# Log capture\n\n- device: reference phone\n- build: userdebug\n- steps: open app, sync\n",
            )
            .unwrap();
            let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
            png.extend((0..4096u32).map(|x| (x * 7 % 251) as u8));
            fs::write(root.join("qcom_logs/screen.png"), png).unwrap();
        }
        Vendor::Mtk => {
            let aee = root.join("mtklog/aee_exp/db.01.JE");
            fs::create_dir_all(&aee).unwrap();
            fs::write(
                aee.join("__exp_main.txt"),
                format!(
                    "Exception Class: Java (JE)\nException Type: data_app_crash\n\n\
                     Current Executing Process:\ncom.example.app\n\n\
                     Backtrace:\nProcess: com.example.app, PID: 4321\n\
                     java.lang.IllegalStateException: {FAULT_CRASH}\n\
                     \tat com.example.app.NetSync.run(NetSync.java:88)\n\
                     \tat java.lang.Thread.run(Thread.java:1012)\n"
                ),
            )
            .unwrap();
            let md = root.join("mtklog/mdlog1");
            fs::create_dir_all(&md).unwrap();
            let blob: Vec<u8> = (0..65536u32)
                .map(|x| (x.wrapping_mul(2654435761) >> 13) as u8)
                .collect();
            fs::write(md.join("MDLog1_2026_1210_120500.muxz"), blob).unwrap();
            fs::write(
                root.join("mtklog/mtklog-config.prop"),
                "com.mediatek.log.mobile.enabled = true\ncom.mediatek.log.modem.enabled = true\n\
                 com.mediatek.log.net.enabled = false\npersist.vendor.logmuch = false\n\
                 com.mediatek.log.mobile.maxsize = 300\n",
            )
            .unwrap();
        }
    }
    Bundle {
        root: root.to_path_buf(),
        log_files,
        bytes: dir_bytes(root),
    }
}

/// Qualcomm-style good bundle under `dir/good`, MediaTek-style bad bundle
/// with the fault under `dir/bad`.
pub fn write_pair(dir: &Path, total_bytes: u64, shard_bytes: u64) -> (Bundle, Bundle) {
    let g = write_side(
        &dir.join("good"),
        Vendor::Qcom,
        total_bytes,
        shard_bytes,
        0x9e37_79b9,
    );
    let b = write_side(
        &dir.join("bad"),
        Vendor::Mtk,
        total_bytes,
        shard_bytes,
        0x7f4a_7c15,
    );
    (g, b)
}
