//! Synthetic Android-style logs with known, injected faults. Used by the
//! end-to-end tests, the `logfork sample` command and the benchmark: the
//! ground truth (where each fault is) is returned alongside the log.
//!
//! Shape: logcat `threadtime` lines from several interleaved threads
//! (network flow, Wi-Fi scans, UI frames, GC). A bad log can carry:
//! - an **error burst**: a TLS failure with a Java stack trace, a run of
//!   retries and a reconnect line, none of which appear in good logs;
//! - **numeric drift**: Wi-Fi RSSI drops from about -50 to about -88 dBm;
//! - a **stall**: one DNS lookup takes ~4 s instead of ~15 ms.
//!
//! Everything is deterministic for a given seed.

use serde::Serialize;
use std::io::{self, Write};

#[derive(Debug, Clone)]
pub struct SynthSpec {
    pub seed: u64,
    /// Stop after at least this many bytes.
    pub target_bytes: usize,
    /// Start time, ms since 2000-01-01 (logcat has no year).
    pub start_ms: i64,
    pub pid: u32,
    /// Inject the error burst at this fraction of the file (0..1).
    pub error_at: Option<f64>,
    /// From this fraction on, RSSI drifts.
    pub drift_from: Option<f64>,
    /// Inject a DNS stall at this fraction.
    pub stall_at: Option<f64>,
}

impl SynthSpec {
    pub fn good(seed: u64, target_bytes: usize) -> Self {
        Self {
            seed,
            target_bytes,
            start_ms: 29_000_000_000 + (seed as i64 % 1000) * 3_600_000,
            pid: 1000 + (seed % 9000) as u32,
            error_at: None,
            drift_from: None,
            stall_at: None,
        }
    }

    pub fn bad(seed: u64, target_bytes: usize) -> Self {
        Self {
            error_at: Some(0.6),
            drift_from: Some(0.3),
            stall_at: Some(0.45),
            ..Self::good(seed, target_bytes)
        }
    }
}

/// Where the injected faults ended up (1-based raw line numbers).
#[derive(Debug, Clone, Default, Serialize)]
pub struct SynthTruth {
    pub lines: usize,
    pub bytes: usize,
    /// First line of the error burst (`tls handshake failed ...`).
    pub error_line: Option<usize>,
    /// Line of the stalled `dns resolved` entry.
    pub stall_line: Option<usize>,
    /// First line with drifted RSSI.
    pub drift_line: Option<usize>,
}

struct Rng(u64);

impl Rng {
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
}

struct W<'a, O: Write> {
    out: &'a mut O,
    t: i64,
    pid: u32,
    truth: SynthTruth,
}

impl<O: Write> W<'_, O> {
    fn line(&mut self, tid: u32, level: char, tag: &str, msg: &str) -> io::Result<usize> {
        let ms = self.t.rem_euclid(86_400_000);
        let day = self.t.div_euclid(86_400_000);
        // Rough month/day from day number; only needs to be monotonic.
        let month = 1 + (day / 28) % 12;
        let dom = 1 + day % 28;
        let s = format!(
            "{:02}-{:02} {:02}:{:02}:{:02}.{:03} {:5} {:5} {} {:<8}: {}\n",
            month,
            dom,
            ms / 3_600_000,
            (ms / 60_000) % 60,
            (ms / 1000) % 60,
            ms % 1000,
            self.pid,
            tid,
            level,
            tag,
            msg
        );
        self.out.write_all(s.as_bytes())?;
        self.truth.lines += 1;
        self.truth.bytes += s.len();
        Ok(self.truth.lines)
    }

    fn raw(&mut self, s: &str) -> io::Result<()> {
        self.out.write_all(s.as_bytes())?;
        self.out.write_all(b"\n")?;
        self.truth.lines += 1;
        self.truth.bytes += s.len() + 1;
        Ok(())
    }
}

/// Write one synthetic log to `out` and return where the faults are.
pub fn generate(spec: &SynthSpec, out: &mut impl Write) -> io::Result<SynthTruth> {
    let mut rng = Rng(spec.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut w = W {
        out,
        t: spec.start_ms,
        pid: spec.pid,
        truth: SynthTruth::default(),
    };
    let (net, wifi, ui, gc) = (spec.pid + 21, spec.pid + 34, spec.pid, spec.pid + 7);
    let frac_line = |f: Option<f64>| f.map(|f| (f * spec.target_bytes as f64) as usize);
    let error_byte = frac_line(spec.error_at);
    let drift_byte = frac_line(spec.drift_from);
    let stall_byte = frac_line(spec.stall_at);
    let mut req: u64 = 1;

    w.line(
        ui,
        'I',
        "ActivityManager",
        "Start proc com.example.app for activity",
    )?;
    while w.truth.bytes < spec.target_bytes {
        let pos = w.truth.bytes;
        // Background noise from other threads, interleaved.
        for _ in 0..rng.range(1, 4) {
            w.t += rng.range(1, 6) as i64;
            match rng.range(0, 9) {
                0..=5 => {
                    let f = rng.range(1, 99_999);
                    let ms = rng.range(8, 16);
                    w.line(
                        ui,
                        'D',
                        "Choreographer",
                        &format!("frame {f} rendered in {ms}ms"),
                    )?;
                }
                6 | 7 => {
                    let k = rng.range(100, 9000);
                    let ms = rng.range(1, 30);
                    let p = rng.range(20, 80);
                    w.line(
                        gc,
                        'I',
                        "art",
                        &format!("GC freed {k}KB in {ms}ms heap {p}% used"),
                    )?;
                }
                _ => {
                    let drifted = drift_byte.is_some_and(|d| pos >= d);
                    let rssi = if drifted {
                        rng.range(84, 92)
                    } else {
                        rng.range(45, 55)
                    };
                    let speed = rng.range(300, 866);
                    let l = w.line(
                        wifi,
                        'I',
                        "WifiScan",
                        &format!("scan result rssi=-{rssi} link_speed={speed}Mbps ch=36"),
                    )?;
                    if drifted && w.truth.drift_line.is_none() {
                        w.truth.drift_line = Some(l);
                    }
                }
            }
        }

        // One network request cycle on the net thread.
        w.t += rng.range(5, 20) as i64;
        w.line(
            net,
            'I',
            "OkHttp",
            &format!("connect to api.example.com:443 req={req}"),
        )?;
        let stall = stall_byte.is_some_and(|s| pos >= s) && w.truth.stall_line.is_none();
        w.t += if stall {
            4_000
        } else {
            rng.range(8, 20) as i64
        };
        let l = w.line(
            net,
            'D',
            "OkHttp",
            &format!("dns resolved in {}ms", rng.range(8, 20)),
        )?;
        if stall {
            w.truth.stall_line = Some(l);
        }

        let error = error_byte.is_some_and(|e| pos >= e) && w.truth.error_line.is_none();
        if error {
            w.t += rng.range(30, 60) as i64;
            let l = w.line(
                net,
                'E',
                "OkHttp",
                "tls handshake failed: javax.net.ssl.SSLHandshakeException: certificate expired",
            )?;
            w.truth.error_line = Some(l);
            w.raw("\tat com.android.org.conscrypt.ConscryptEngine.convertException(ConscryptEngine.java:1131)")?;
            w.raw(
                "\tat okhttp3.internal.connection.RealConnection.connectTls(RealConnection.kt:379)",
            )?;
            w.raw(
                "\tat okhttp3.internal.connection.RealConnection.connect(RealConnection.kt:198)",
            )?;
            for attempt in 2..=40 {
                w.t += 50;
                w.line(
                    net,
                    'W',
                    "OkHttp",
                    &format!("retry connect attempt={attempt}"),
                )?;
            }
            w.t += 10;
            w.line(
                net,
                'W',
                "SyncManager",
                "reconnect scheduled in 2000ms backoff",
            )?;
        } else {
            w.t += rng.range(30, 60) as i64;
            w.line(
                net,
                'D',
                "OkHttp",
                &format!("tls handshake done in {}ms", rng.range(30, 60)),
            )?;
            w.t += 2;
            w.line(net, 'I', "OkHttp", &format!("GET /v1/feed req={req}"))?;
            w.t += rng.range(80, 150) as i64;
            w.line(
                net,
                'I',
                "OkHttp",
                &format!(
                    "response 200 bytes={} latency={}ms",
                    rng.range(1000, 90_000),
                    rng.range(80, 150)
                ),
            )?;
        }
        req += 1;
    }
    Ok(w.truth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_truth_points_at_faults() {
        let mut a = Vec::new();
        let mut b = Vec::new();
        let ta = generate(&SynthSpec::bad(7, 200_000), &mut a).unwrap();
        generate(&SynthSpec::bad(7, 200_000), &mut b).unwrap();
        assert_eq!(a, b);
        let text = String::from_utf8(a).unwrap();
        let line = |n: usize| text.lines().nth(n - 1).unwrap().to_owned();
        assert!(line(ta.error_line.unwrap()).contains("tls handshake failed"));
        assert!(line(ta.stall_line.unwrap()).contains("dns resolved"));
        assert!(
            line(ta.drift_line.unwrap()).contains("rssi=-8")
                || line(ta.drift_line.unwrap()).contains("rssi=-9")
        );
        assert_eq!(text.lines().count(), ta.lines);
        assert!(ta.bytes >= 200_000);
    }

    #[test]
    fn good_has_no_faults() {
        let mut a = Vec::new();
        let t = generate(&SynthSpec::good(1, 50_000), &mut a).unwrap();
        assert!(t.error_line.is_none() && t.stall_line.is_none() && t.drift_line.is_none());
        assert!(!String::from_utf8(a).unwrap().contains("failed"));
    }
}
