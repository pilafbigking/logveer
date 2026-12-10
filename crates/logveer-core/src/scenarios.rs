//! The three built-in sample scenarios shown on the desktop welcome page
//! (SPEC §4): each is two good runs and one bad run of the same system, with
//! one known fault in the bad run. Unlike [`crate::synth`] (one generic
//! Android log for tests and benchmarks), each scenario has its own log
//! format and a fault story an engineer would recognise:
//!
//! - [`Scenario::MobileReconnect`]: Android logcat. Wi-Fi weakens, a push
//!   heartbeat times out, then the client reconnects in a tight loop because
//!   its backoff stays at 0 ms; frames are skipped on the main thread.
//! - [`Scenario::ServerCascade`]: a Java service log (ISO-8601). A downstream
//!   service slows down, calls start to time out, retries exhaust the
//!   connection pool, requests fail with 503 and a circuit breaker opens.
//! - [`Scenario::EmbeddedBoot`]: an embedded Linux device's syslog (RFC 5424).
//!   An I²C sensor probe times out during boot; the sensor daemon then waits
//!   for its device forever and the application never reports ready.
//! - [`Scenario::CrossPlatformWifi`]: Android logcat from two phones on
//!   different chips: the good runs on a Qualcomm phone, the bad run on a
//!   MediaTek phone, so each side carries its own vendor tags and driver
//!   lines (`vendor.qti.*`, `kgsl`, `cnss-daemon` vs `mtkpower@impl`,
//!   `[mtk charger]`, `ccci_fsd`). Wi-Fi drops in every run; in the bad run
//!   the app's sync client retries in a storm with no backoff instead of
//!   waiting for the network. The vendor-only lines must not hide it.
//!
//! Deterministic for a given seed. [`ScenarioTruth`] says where the fault is.

use serde::Serialize;
use std::io::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    MobileReconnect,
    ServerCascade,
    EmbeddedBoot,
    CrossPlatformWifi,
}

impl Scenario {
    pub const ALL: [Scenario; 4] = [
        Scenario::MobileReconnect,
        Scenario::ServerCascade,
        Scenario::EmbeddedBoot,
        Scenario::CrossPlatformWifi,
    ];

    /// Short id used in file and folder names.
    pub fn id(self) -> &'static str {
        match self {
            Scenario::MobileReconnect => "mobile-reconnect",
            Scenario::ServerCascade => "server-cascade",
            Scenario::EmbeddedBoot => "embedded-boot",
            Scenario::CrossPlatformWifi => "xplat-wifi-retry",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }

    /// Size of each generated file, in bytes (the boot log is naturally short).
    pub fn default_bytes(self) -> usize {
        match self {
            Scenario::MobileReconnect => 3 << 20,
            Scenario::ServerCascade => 3 << 20,
            Scenario::EmbeddedBoot => 600 << 10,
            Scenario::CrossPlatformWifi => 3 << 20,
        }
    }
}

/// Where the fault ended up in a bad run (1-based raw line numbers).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScenarioTruth {
    pub lines: usize,
    pub bytes: usize,
    /// First line of the fault itself (timeout, failed probe ...).
    pub fault_line: Option<usize>,
    /// First line of the early warning that precedes it, if the story has
    /// one (weakening Wi-Fi, a slowing dependency).
    pub warning_line: Option<usize>,
}

/// Two good runs and one bad run: the seeds used by the desktop app.
pub const SAMPLE_SEEDS: [(u64, bool); 3] = [(11, false), (22, false), (33, true)];

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.range(0, 99) < percent
    }
}

struct Out<'a, O: Write> {
    out: &'a mut O,
    truth: ScenarioTruth,
}

impl<O: Write> Out<'_, O> {
    fn put(&mut self, s: &str) -> io::Result<usize> {
        self.out.write_all(s.as_bytes())?;
        self.out.write_all(b"\n")?;
        self.truth.lines += 1;
        self.truth.bytes += s.len() + 1;
        Ok(self.truth.lines)
    }
    fn mark_fault(&mut self, line: usize) {
        self.truth.fault_line.get_or_insert(line);
    }
    fn mark_warning(&mut self, line: usize) {
        self.truth.warning_line.get_or_insert(line);
    }
}

/// Write one run of `scenario` to `out`. `bad`: inject the fault.
pub fn generate(
    scenario: Scenario,
    seed: u64,
    bad: bool,
    target_bytes: usize,
    out: &mut impl Write,
) -> io::Result<ScenarioTruth> {
    let mut o = Out {
        out,
        truth: ScenarioTruth::default(),
    };
    let mut rng = Rng::new(seed ^ ((scenario as u64 + 1) * 0x5151));
    match scenario {
        Scenario::MobileReconnect => mobile(&mut o, &mut rng, bad, target_bytes)?,
        Scenario::ServerCascade => server(&mut o, &mut rng, bad, target_bytes)?,
        Scenario::EmbeddedBoot => boot(&mut o, &mut rng, bad, target_bytes)?,
        Scenario::CrossPlatformWifi => xplat(&mut o, &mut rng, bad, target_bytes)?,
    }
    Ok(o.truth)
}

// ---------- mobile: logcat threadtime ----------

/// `MM-DD HH:MM:SS.mmm  pid  tid L Tag     : msg`
fn logcat(t: i64, pid: u32, tid: u32, level: char, tag: &str, msg: &str) -> String {
    let ms = t.rem_euclid(86_400_000);
    format!(
        "12-06 {:02}:{:02}:{:02}.{:03} {:5} {:5} {} {:<8}: {}",
        ms / 3_600_000,
        (ms / 60_000) % 60,
        (ms / 1000) % 60,
        ms % 1000,
        pid,
        tid,
        level,
        tag,
        msg
    )
}

fn mobile<O: Write>(o: &mut Out<O>, rng: &mut Rng, bad: bool, target: usize) -> io::Result<()> {
    let pid = 4000 + rng.range(0, 900) as u32;
    let (ui, push, gc, wifi) = (pid, pid + 17, pid + 6, 1400);
    let mut t: i64 = 9 * 3_600_000 + rng.range(0, 3_000_000) as i64;
    let warn_at = target * 35 / 100;
    let fault_at = target * 50 / 100;
    let mut seq = 1u64;
    let mut looping = false;

    o.put(&logcat(
        t,
        1000,
        1200,
        'I',
        "ActivityManager",
        &format!("Start proc {pid}:com.example.chat/u0a201 for activity"),
    ))?;
    t += 300;
    o.put(&logcat(
        t,
        pid,
        push,
        'I',
        "PushClient",
        "connected to push.example.com:443 in 212ms",
    ))?;

    while o.truth.bytes < target {
        let pos = o.truth.bytes;
        let weak = bad && pos >= warn_at;
        // Background: frames, GC, Wi-Fi scans.
        for _ in 0..rng.range(2, 5) {
            t += rng.range(3, 40) as i64;
            match rng.range(0, 9) {
                0..=4 => {
                    let ms = rng.range(6, 15);
                    o.put(&logcat(
                        t,
                        pid,
                        ui,
                        'D',
                        "Choreographer",
                        &format!("frame rendered in {ms}ms"),
                    ))?;
                }
                5 | 6 => {
                    let (k, ms, p) = (rng.range(200, 6000), rng.range(1, 25), rng.range(25, 70));
                    o.put(&logcat(
                        t,
                        pid,
                        gc,
                        'I',
                        "art",
                        &format!(
                            "Background concurrent copying GC freed {k}KB, {p}% free, paused {ms}ms"
                        ),
                    ))?;
                }
                _ => {
                    let rssi = if weak {
                        rng.range(84, 92)
                    } else {
                        rng.range(48, 60)
                    };
                    let l = o.put(&logcat(
                        t,
                        1000,
                        wifi,
                        'D',
                        "WifiStateMachine",
                        &format!(
                            "RSSI changed rssi=-{rssi} linkSpeed={}Mbps",
                            if weak {
                                rng.range(6, 24)
                            } else {
                                rng.range(390, 866)
                            }
                        ),
                    ))?;
                    if weak {
                        o.mark_warning(l);
                    }
                }
            }
        }

        if bad && pos >= fault_at && !looping {
            // Heartbeat goes unanswered: the start of the fault.
            t += 5000;
            let l = o.put(&logcat(
                t,
                pid,
                push,
                'W',
                "PushClient",
                &format!("heartbeat timeout seq={seq} after 5000ms, closing socket"),
            ))?;
            o.mark_fault(l);
            looping = true;
        }

        if looping {
            // The bug: backoff never grows, so the client spins.
            for attempt in 1..=rng.range(25, 40) {
                t += rng.range(2, 6) as i64;
                o.put(&logcat(
                    t,
                    pid,
                    push,
                    'I',
                    "PushClient",
                    &format!("reconnect attempt={attempt} backoff=0ms"),
                ))?;
                t += rng.range(20, 60) as i64;
                o.put(&logcat(t, pid, push, 'E', "PushClient", "connect failed: java.net.SocketTimeoutException: failed to connect to push.example.com/203.0.113.7 (port 443) after 30ms"))?;
            }
            t += 2;
            o.put(&logcat(t, pid, ui, 'I', "Choreographer", &format!("Skipped {} frames!  The application may be doing too much work on its main thread.", rng.range(40, 160))))?;
            continue;
        }

        // Normal push traffic: heartbeat and ack, now and then a message.
        t += rng.range(400, 900) as i64;
        o.put(&logcat(
            t,
            pid,
            push,
            'D',
            "PushClient",
            &format!("heartbeat sent seq={seq}"),
        ))?;
        let rtt = if weak {
            rng.range(600, 2400)
        } else {
            rng.range(35, 140)
        };
        t += rtt as i64;
        o.put(&logcat(
            t,
            pid,
            push,
            'D',
            "PushClient",
            &format!("heartbeat ack seq={seq} rtt={rtt}ms"),
        ))?;
        seq += 1;
        if rng.chance(30) {
            t += rng.range(5, 50) as i64;
            o.put(&logcat(
                t,
                pid,
                push,
                'I',
                "MessageStore",
                &format!(
                    "received message id=m{} from conversation c{} size={}B",
                    rng.range(10_000, 99_999),
                    rng.range(1, 40),
                    rng.range(80, 4000)
                ),
            ))?;
        }
        // Good runs also reconnect now and then, with a growing backoff.
        if rng.chance(1) {
            t += rng.range(10, 30) as i64;
            o.put(&logcat(
                t,
                pid,
                push,
                'I',
                "PushClient",
                "connection closed by server code=1001 going away",
            ))?;
            t += 1000;
            o.put(&logcat(
                t,
                pid,
                push,
                'I',
                "PushClient",
                "reconnect attempt=1 backoff=1000ms",
            ))?;
            t += rng.range(150, 400) as i64;
            o.put(&logcat(
                t,
                pid,
                push,
                'I',
                "PushClient",
                &format!(
                    "connected to push.example.com:443 in {}ms",
                    rng.range(150, 400)
                ),
            ))?;
        }
    }
    Ok(())
}

// ---------- cross-platform: Qualcomm good runs, MediaTek bad run ----------

/// One line of chip-vendor background (perf HAL, charger, modem, GPU,
/// thermal). Good runs (`bad == false`) are on a Qualcomm phone, the bad run
/// on a MediaTek phone; none of these lines is about the fault.
fn vendor_line(rng: &mut Rng, t: i64, bad: bool) -> String {
    let n = |rng: &mut Rng, lo, hi| rng.range(lo, hi);
    if bad {
        match rng.range(0, 6) {
            0 => {
                let (h, d) = (n(rng, 1, 40), n(rng, 50, 3000));
                logcat(
                    t,
                    812,
                    845,
                    'I',
                    "mtkpower@impl",
                    &format!("[mtkPowerMsgHdl] power_hint={h} duration={d}"),
                )
            }
            1 => {
                let (v, i, c) = (n(rng, 3800, 4350), n(rng, 100, 2400), n(rng, 25, 41));
                logcat(
                    t,
                    0,
                    0,
                    'I',
                    "kernel",
                    &format!("[mtk charger] vbat={v} ibat={i} temp={c}"),
                )
            }
            2 => {
                let b = n(rng, 16, 4096);
                logcat(
                    t,
                    655,
                    671,
                    'D',
                    "ccci_fsd",
                    &format!("md1 fsd read {b} bytes from nvram"),
                )
            }
            3 => {
                let c = n(rng, 0, 7);
                logcat(
                    t,
                    812,
                    850,
                    'I',
                    "PowerHalWrapper",
                    &format!("boost cpu{c} freq={}MHz", n(rng, 600, 2600)),
                )
            }
            4 => logcat(
                t,
                905,
                905,
                'D',
                "thermal_repeater",
                &format!("sensor=soc_max temp={}", n(rng, 30_000, 48_000)),
            ),
            5 => logcat(
                t,
                655,
                680,
                'E',
                "ccci_mdinit",
                &format!("md1 status poll failed (ret=-{}), will retry", n(rng, 1, 3)),
            ),
            _ => {
                let r = n(rng, 40, 70);
                logcat(
                    t,
                    0,
                    0,
                    'D',
                    "kernel",
                    &format!("wlan: [mtk_wifi] rssi=-{r} tx_rate={}", n(rng, 6, 866)),
                )
            }
        }
    } else {
        match rng.range(0, 5) {
            0 => {
                let (h, d) = (n(rng, 1, 40), n(rng, 50, 3000));
                logcat(
                    t,
                    790,
                    801,
                    'I',
                    "ANDR-PERF-MPCTL",
                    &format!("Perflock acquired handle={h} duration={d}ms"),
                )
            }
            1 => logcat(
                t,
                790,
                803,
                'D',
                "vendor.qti.hardware.perf@2.2-service",
                &format!(
                    "perf hint 0x{:x} dur={}",
                    n(rng, 0x1000, 0x10ff),
                    n(rng, 10, 2000)
                ),
            ),
            2 => logcat(
                t,
                0,
                0,
                'I',
                "kernel",
                &format!("msm_thermal: cpu{} temp={}", n(rng, 0, 7), n(rng, 30, 48)),
            ),
            3 => logcat(
                t,
                1012,
                1030,
                'D',
                "cnss-daemon",
                &format!("wlfw: QMI ind: fw_mem_ready len={}", n(rng, 64, 4096)),
            ),
            4 => logcat(
                t,
                0,
                0,
                'D',
                "kgsl",
                &format!("kgsl-3d0: gpu busy {}%", n(rng, 1, 99)),
            ),
            _ => logcat(
                t,
                1100,
                1100,
                'W',
                "qcrild",
                &format!("[qmi] voice ind client={} ignored", n(rng, 1, 9)),
            ),
        }
    }
}

fn xplat<O: Write>(o: &mut Out<O>, rng: &mut Rng, bad: bool, target: usize) -> io::Result<()> {
    let pid = 5000 + rng.range(0, 900) as u32;
    let (ui, sync, wifi) = (pid, pid + 23, 1400);
    let mut t: i64 = 10 * 3_600_000 + rng.range(0, 3_000_000) as i64;
    let drop_at = target * 50 / 100;
    let mut dropped = false;
    let mut storming = false;
    let mut seq = 1u64;

    // Boot-time vendor init, once per run.
    let init: &[(&str, &str)] = if bad {
        &[
            (
                "mtkpower@impl",
                "mtkpower HAL service started, config /vendor/etc/power_app_cfg.xml",
            ),
            ("ccci_mdinit", "md1 boot ready, ccci state=READY"),
            ("kernel", "[mtk charger] charger type=STANDARD_HOST"),
        ]
    } else {
        &[
            (
                "vendor.qti.hardware.perf@2.2-service",
                "perf HAL service registered",
            ),
            ("cnss-daemon", "wlfw: QMI server connected"),
            ("kernel", "msm_thermal: thermal core init done"),
        ]
    };
    for (tag, msg) in init {
        t += rng.range(5, 40) as i64;
        o.put(&logcat(t, 700, 700, 'I', tag, msg))?;
    }
    t += 200;
    o.put(&logcat(
        t,
        1000,
        1200,
        'I',
        "ActivityManager",
        &format!("Start proc {pid}:com.example.notes/u0a188 for activity"),
    ))?;

    while o.truth.bytes < target {
        let pos = o.truth.bytes;
        for _ in 0..rng.range(2, 5) {
            t += rng.range(3, 40) as i64;
            match rng.range(0, 9) {
                0..=3 => {
                    let l = vendor_line(rng, t, bad);
                    o.put(&l)?;
                }
                4..=6 => {
                    let ms = rng.range(6, 15);
                    o.put(&logcat(
                        t,
                        pid,
                        ui,
                        'D',
                        "Choreographer",
                        &format!("frame rendered in {ms}ms"),
                    ))?;
                }
                7 => {
                    let (k, p) = (rng.range(200, 6000), rng.range(25, 70));
                    o.put(&logcat(
                        t,
                        pid,
                        pid + 6,
                        'I',
                        "art",
                        &format!(
                            "Background concurrent copying GC freed {k}KB, {p}% free, paused {}ms",
                            rng.range(1, 25)
                        ),
                    ))?;
                }
                _ => {
                    o.put(&logcat(
                        t,
                        1000,
                        wifi,
                        'D',
                        "WifiClientModeImpl",
                        &format!(
                            "RSSI changed rssi=-{} linkSpeed={}Mbps",
                            rng.range(45, 62),
                            rng.range(300, 866)
                        ),
                    ))?;
                }
            }
        }

        if pos >= drop_at && !dropped {
            // Wi-Fi drops in every run: the trigger, not the fault.
            dropped = true;
            t += rng.range(100, 400) as i64;
            let l = o.put(&logcat(t, 1000, wifi, 'I', "wpa_supplicant", "wlan0: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:00:11:22 reason=4 locally_generated=0"))?;
            if bad {
                o.mark_warning(l);
            }
            t += rng.range(5, 30) as i64;
            o.put(&logcat(
                t,
                1000,
                1500,
                'D',
                "ConnectivityService",
                "NetworkAgentInfo [WIFI () - 100] lost",
            ))?;
            if bad {
                // The bug: the sync client never waits for the network.
                t += rng.range(2, 10) as i64;
                let l = o.put(&logcat(t, pid, sync, 'E', "SyncClient", "upload failed: java.net.UnknownHostException: Unable to resolve host \"sync.example.com\": No address associated with hostname"))?;
                o.mark_fault(l);
                storming = true;
            } else {
                t += rng.range(2, 10) as i64;
                o.put(&logcat(
                    t,
                    pid,
                    sync,
                    'I',
                    "SyncClient",
                    "network lost, pausing sync until a network is available",
                ))?;
                t += rng.range(2000, 6000) as i64;
                o.put(&logcat(t, 1000, wifi, 'I', "wpa_supplicant", "wlan0: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:00:11:22 completed [id=0 id_str=]"))?;
                t += rng.range(50, 200) as i64;
                o.put(&logcat(
                    t,
                    pid,
                    sync,
                    'I',
                    "SyncClient",
                    "network available, resuming sync",
                ))?;
            }
            continue;
        }

        if storming {
            for attempt in 1..=rng.range(20, 35) {
                t += rng.range(1, 4) as i64;
                o.put(&logcat(
                    t,
                    pid,
                    sync,
                    'I',
                    "SyncClient",
                    &format!("retry upload attempt={attempt} backoff=0ms"),
                ))?;
                t += rng.range(3, 12) as i64;
                o.put(&logcat(t, pid, sync, 'E', "SyncClient", "upload failed: java.net.UnknownHostException: Unable to resolve host \"sync.example.com\": No address associated with hostname"))?;
            }
            t += 2;
            o.put(&logcat(t, pid, ui, 'I', "Choreographer", &format!("Skipped {} frames!  The application may be doing too much work on its main thread.", rng.range(40, 160))))?;
            continue;
        }

        // Normal sync traffic.
        t += rng.range(300, 900) as i64;
        o.put(&logcat(
            t,
            pid,
            sync,
            'D',
            "SyncClient",
            &format!(
                "upload batch={seq} notes={} ok in {}ms",
                rng.range(1, 12),
                rng.range(40, 300)
            ),
        ))?;
        seq += 1;
    }
    Ok(())
}

// ---------- server: ISO-8601 service log ----------

fn iso(t: i64) -> String {
    let ms = t.rem_euclid(86_400_000);
    format!(
        "2026-12-06T{:02}:{:02}:{:02}.{:03}Z",
        ms / 3_600_000,
        (ms / 60_000) % 60,
        (ms / 1000) % 60,
        ms % 1000
    )
}

fn svc(t: i64, level: &str, component: &str, msg: &str) -> String {
    format!("{} {:<5} [{}] {}", iso(t), level, component, msg)
}

fn server<O: Write>(o: &mut Out<O>, rng: &mut Rng, bad: bool, target: usize) -> io::Result<()> {
    let mut t: i64 = 14 * 3_600_000 + rng.range(0, 3_000_000) as i64;
    let warn_at = target * 40 / 100;
    let fault_at = target * 52 / 100;
    let mut req = 1u64;
    let mut active = 3u64;
    let mut breaker_open = false;
    let mut failures = 0u32;

    o.put(&svc(
        t,
        "INFO",
        "main",
        "order-service 3.14.2 started on port 8080 in 4.312s",
    ))?;
    while o.truth.bytes < target {
        let pos = o.truth.bytes;
        let slow = bad && pos >= warn_at;
        let failing = bad && pos >= fault_at;
        t += rng.range(2, 25) as i64;
        let id = format!("req-{req:06}");
        let order = rng.range(100_000, 999_999);
        let sku = rng.range(1000, 9999);
        o.put(&svc(
            t,
            "INFO",
            "http",
            &format!("GET /api/orders/{order} id={id}"),
        ))?;

        if breaker_open {
            t += 1;
            o.put(&svc(t, "WARN", "http", &format!("503 GET /api/orders/{order} in 1ms id={id} CallNotPermittedException: CircuitBreaker 'inventory' is OPEN")))?;
        } else if failing {
            // Each call times out; three attempts per request hold a pooled connection.
            for attempt in 1..=3 {
                t += 1000;
                let l = o.put(&svc(t, "ERROR", "inventory-client", &format!("Read timed out after 1000ms calling inventory-svc GET /stock/{sku} (attempt {attempt}/3) id={id}")))?;
                o.mark_fault(l);
            }
            active = (active + 2).min(20);
            if active >= 20 {
                t += rng.range(1, 5) as i64;
                o.put(&svc(t, "ERROR", "db-pool", &format!("HikariPool-1 - Connection is not available, request timed out after 30000ms (total=20, active=20, idle=0, waiting={})", rng.range(5, 60))))?;
            }
            t += rng.range(1, 4) as i64;
            o.put(&svc(
                t,
                "WARN",
                "http",
                &format!(
                    "503 GET /api/orders/{order} in {}ms id={id}",
                    3000 + rng.range(5, 40)
                ),
            ))?;
            failures += 1;
            if failures == 25 {
                t += 1;
                o.put(&svc(t, "WARN", "circuit-breaker", "CircuitBreaker 'inventory' changed state from CLOSED to OPEN (failure rate 100.0% over 25 calls)"))?;
                breaker_open = true;
            }
        } else {
            let ms = if slow {
                rng.range(320, 950)
            } else {
                rng.range(9, 32)
            };
            t += ms as i64;
            let l = o.put(&svc(
                t,
                "DEBUG",
                "inventory-client",
                &format!("call inventory-svc GET /stock/{sku} ok in {ms}ms id={id}"),
            ))?;
            if slow {
                o.mark_warning(l);
            }
            t += rng.range(3, 15) as i64;
            o.put(&svc(
                t,
                "DEBUG",
                "db",
                &format!(
                    "select order {order} with 3 items in {}ms id={id}",
                    rng.range(1, 9)
                ),
            ))?;
            let total = ms + rng.range(15, 40);
            t += rng.range(1, 6) as i64;
            o.put(&svc(
                t,
                "INFO",
                "http",
                &format!("200 GET /api/orders/{order} in {total}ms id={id}"),
            ))?;
            active = if slow {
                (active + 1).min(14)
            } else {
                rng.range(2, 6)
            };
        }

        if req.is_multiple_of(20) {
            let waiting = if active >= 20 { rng.range(5, 60) } else { 0 };
            o.put(&svc(t, "DEBUG", "db-pool", &format!("HikariPool-1 - Pool stats (total=20, active={active}, idle={}, waiting={waiting})", 20 - active)))?;
        }
        if req.is_multiple_of(150) {
            o.put(&svc(
                t,
                "INFO",
                "scheduler",
                &format!(
                    "price cache refreshed, {} entries in {}ms",
                    rng.range(9000, 9900),
                    rng.range(80, 200)
                ),
            ))?;
        }
        if req.is_multiple_of(400) {
            o.put(&svc(
                t,
                "INFO",
                "metrics",
                &format!(
                    "jvm heap used={}MB max=2048MB threads={}",
                    rng.range(600, 900),
                    rng.range(80, 120)
                ),
            ))?;
        }
        req += 1;
    }
    Ok(())
}

// ---------- embedded: RFC 5424 syslog ----------

fn sys(t: i64, prio: u8, app: &str, procid: &str, msg: &str) -> String {
    format!("<{prio}>1 {} gw-01 {app} {procid} - - {msg}", iso(t))
}

fn boot<O: Write>(o: &mut Out<O>, rng: &mut Rng, bad: bool, target: usize) -> io::Result<()> {
    let mut t: i64 = 8 * 3_600_000 + rng.range(0, 3_000_000) as i64;
    let k = |o: &mut Out<O>, t: i64, m: &str| o.put(&sys(t, 6, "kernel", "-", m));

    // Kernel: the same driver probes every boot, in the same order.
    k(o, t, "Booting Linux on physical CPU 0x0")?;
    k(
        o,
        t,
        "Linux version 6.1.55-gw (builder@ci) (arm-linux-gnueabihf-gcc 12.3.0) #1 SMP PREEMPT",
    )?;
    let drivers = [
        "clocksource: arch_sys_counter: mask: 0xffffffffffffff max_cycles: 0x588fe9dc0",
        "Memory: 492340K/524288K available",
        "random: crng init done",
        "gpio-mxc 209c000.gpio: registered",
        "imx-sdma 20ec000.sdma: loaded firmware 3.6",
        "fec 2188000.ethernet eth0: registered PHC device 0",
        "mmc0: new high speed SDHC card at address aaaa",
        "mmcblk0: mmc0:aaaa SC16G 14.8 GiB",
        "EXT4-fs (mmcblk0p2): mounted filesystem with ordered data mode",
        "usbcore: registered new interface driver usbserial_generic",
    ];
    for d in drivers {
        t += rng.range(20, 140) as i64;
        k(o, t, d)?;
    }
    t += rng.range(30, 80) as i64;
    k(o, t, "i2c i2c-1: IMX I2C adapter registered")?;
    if bad {
        // The sensor never answers on the bus.
        t += 1000;
        let l = k(o, t, "i2c i2c-1: timeout waiting for bus ready")?;
        o.mark_fault(l);
        t += 1000;
        k(
            o,
            t,
            "bmp280 1-0076: probe with driver bmp280 failed with error -110",
        )?;
    } else {
        t += rng.range(8, 20) as i64;
        k(o, t, "bmp280 1-0076: registered as iio:device0")?;
    }
    for d in [
        "rtc-pcf8563 1-0051: registered as rtc0",
        "imx2-wdt 20bc000.wdog: timeout 60 sec (nowayout=0)",
        "Freeing unused kernel memory: 1024K",
        "Run /sbin/init as init process",
    ] {
        t += rng.range(10, 90) as i64;
        k(o, t, d)?;
    }

    // Userspace services.
    for (app, pid, msg) in [
        ("init", "1", "starting system services"),
        ("netd", "180", "eth0: link up, 100Mbps full duplex"),
        ("netd", "180", "eth0: dhcp lease 10.20.0.41/24 gw 10.20.0.1"),
        ("chronyd", "196", "System clock wrong by 0.034 seconds"),
        ("mosquitto", "205", "mosquitto version 2.0.18 starting"),
    ] {
        t += rng.range(40, 300) as i64;
        o.put(&sys(t, 6, app, pid, msg))?;
    }
    t += rng.range(20, 60) as i64;
    o.put(&sys(t, 6, "sensord", "214", "opening /dev/iio:device0"))?;

    if bad {
        // sensord blocks waiting for the device; nothing after it starts.
        let mut attempt = 1;
        while o.truth.bytes < target {
            t += 1000;
            o.put(&sys(
                t,
                4,
                "sensord",
                "214",
                &format!(
                    "waiting for /dev/iio:device0 (attempt {attempt}): No such file or directory"
                ),
            ))?;
            if attempt % 30 == 0 {
                t += rng.range(1, 20) as i64;
                o.put(&sys(
                    t,
                    3,
                    "kernel",
                    "-",
                    &format!(
                        "INFO: task sensord:214 blocked for more than {} seconds.",
                        attempt
                    ),
                ))?;
            }
            if attempt % 7 == 0 {
                t += rng.range(1, 30) as i64;
                o.put(&sys(
                    t,
                    6,
                    "mosquitto",
                    "205",
                    &format!(
                        "client gw-cloud-bridge keepalive, {} messages queued",
                        rng.range(0, 3)
                    ),
                ))?;
            }
            attempt += 1;
        }
        return Ok(());
    }

    t += rng.range(10, 30) as i64;
    o.put(&sys(
        t,
        6,
        "sensord",
        "214",
        "sensor bmp280 ready, sampling every 1000ms",
    ))?;
    t += rng.range(100, 400) as i64;
    o.put(&sys(
        t,
        6,
        "gwapp",
        "230",
        "gateway application 2.7.0 started",
    ))?;
    t += rng.range(50, 200) as i64;
    o.put(&sys(
        t,
        6,
        "gwapp",
        "230",
        "system ready, publishing to mqtt://broker.local:1883",
    ))?;

    // Steady state: one sample per second, published upstream.
    let mut n = 1u64;
    while o.truth.bytes < target {
        t += 1000 + rng.range(0, 6) as i64;
        let temp = 21.0 + rng.range(0, 40) as f64 / 10.0;
        let hpa = 1008.0 + rng.range(0, 90) as f64 / 10.0;
        o.put(&sys(
            t,
            7,
            "sensord",
            "214",
            &format!("sample temp={temp:.1}C pressure={hpa:.1}hPa"),
        ))?;
        t += rng.range(2, 12) as i64;
        o.put(&sys(
            t,
            7,
            "gwapp",
            "230",
            &format!(
                "published reading #{n} to sensors/gw-01 in {}ms",
                rng.range(2, 12)
            ),
        ))?;
        if n.is_multiple_of(7) {
            t += rng.range(1, 30) as i64;
            o.put(&sys(
                t,
                6,
                "mosquitto",
                "205",
                &format!(
                    "client gw-cloud-bridge keepalive, {} messages queued",
                    rng.range(0, 3)
                ),
            ))?;
        }
        n += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timestamp::parse_line_prefix;

    fn run(s: Scenario, seed: u64, bad: bool, bytes: usize) -> (String, ScenarioTruth) {
        let mut v = Vec::new();
        let t = generate(s, seed, bad, bytes, &mut v).unwrap();
        (String::from_utf8(v).unwrap(), t)
    }

    #[test]
    fn deterministic_and_parsed() {
        for s in Scenario::ALL {
            let (a, ta) = run(s, 5, true, 120_000);
            let (b, _) = run(s, 5, true, 120_000);
            assert_eq!(a, b, "{s:?}");
            assert_eq!(a.lines().count(), ta.lines);
            for line in a.lines().take(200) {
                let p = parse_line_prefix(line);
                assert!(p.ts_ms.is_some() && p.module.is_some(), "{s:?}: {line}");
            }
            assert_eq!(Scenario::from_id(s.id()), Some(s));
        }
    }

    #[test]
    fn truth_points_at_the_fault() {
        let want = [
            (
                Scenario::MobileReconnect,
                "heartbeat timeout",
                Some("rssi=-8"),
            ),
            (Scenario::ServerCascade, "Read timed out", Some("ok in")),
            (
                Scenario::EmbeddedBoot,
                "timeout waiting for bus ready",
                None,
            ),
            (
                Scenario::CrossPlatformWifi,
                "UnknownHostException",
                Some("CTRL-EVENT-DISCONNECTED"),
            ),
        ];
        for (s, fault, warn) in want {
            let (text, t) = run(s, 9, true, 300_000);
            let line = |n: usize| text.lines().nth(n - 1).unwrap().to_owned();
            assert!(line(t.fault_line.unwrap()).contains(fault), "{s:?}");
            if let Some(w) = warn {
                let l = t.warning_line.unwrap();
                assert!(l < t.fault_line.unwrap(), "{s:?}: warning comes first");
                assert!(
                    line(l).contains(w) || line(l).contains("rssi=-9"),
                    "{s:?}: {}",
                    line(l)
                );
            }
            let (good, tg) = run(s, 9, false, 300_000);
            assert!(tg.fault_line.is_none() && tg.warning_line.is_none());
            assert!(!good.contains(fault), "{s:?}");
        }
    }
}
