//! End-to-end redaction over a realistic mixed Android + server log.
//! All values are synthetic (RFC 5737 / RFC 3849 documentation ranges,
//! example.* domains, made-up keys, Luhn-constructed IMEIs).

use std::time::Instant;

use logfork_core::redactor::{RedactKind, Redactor, RedactorConfig};

const IMEI: &str = "860123004567896"; // Luhn-valid, synthetic
const IMEI2: &str = "990012345678905"; // Luhn-valid, synthetic
const IMSI: &str = "460001234567891"; // MCC 460, synthetic
const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTAwMSIsImV4cCI6MH0.ZmFrZV9zaWduYXR1cmVfZm9yX3Rlc3Rz";

/// (log text, every sensitive value that must disappear).
fn mixed_log() -> (String, Vec<&'static str>) {
    let log = format!(
        r#"12-05 10:20:30.101  1234  1290 I ActivityManager: Start proc 4321:com.example.app/u0a123 for activity
12-05 10:20:30.205  4321  4350 D NetworkClient: GET https://api.example.com/v2/profile?access_token=atk_FAKE0001&lang=zh
12-05 10:20:30.206  4321  4350 D NetworkClient: Authorization: Bearer {JWT}
12-05 10:20:30.310  4321  4351 I WifiService: connected bssid=02:1a:2b:3c:4d:5e ip=192.0.2.44 gw=192.0.2.1 v6=2001:db8:abcd::17
12-05 10:20:30.311  4321  4351 I TelephonyMgr: imei={IMEI} imsi={IMSI} slot=0
12-05 10:20:30.312  4321  4351 W TelephonyMgr: secondary device id {IMEI2} not provisioned
12-05 10:20:30.400  4321  4360 E AuthRepo: login failed for user tester.one@example.org password="Fake Pass 01" retry=1
12-05 10:20:30.401  4321  4360 E AuthRepo: java.io.IOException: refresh failed
12-05 10:20:30.401  4321  4360 E AuthRepo:     at com.example.app.AuthRepo.refresh(AuthRepo.kt:88)
12-05 10:20:30.500  4321  4370 I AppInfo: versionName=10.4.2.1 build v3.2.1.0 hash=3f786850e387550fdab836ed7e6dc881de23001b
12-05 10:20:30.501  4321  4370 I Uptime: elapsed_ms=1733390000123 seq=000042
2026-12-05T10:20:31.002Z INFO  [gateway] req=7f3a peer=[2001:db8::42]:51544 xff=198.51.100.23 ua=okhttp/4.12
2026-12-05T10:20:31.003Z INFO  [gateway] upstream=http://svc_admin:FakeDbPass9@10.20.30.40:5432/app
2026-12-05T10:20:31.004Z DEBUG [gateway] headers={{"X-Api-Key":"FAKEkey-00112233","Cookie":"sid=FAKESID01"}}
2026-12-05T10:20:31.005Z WARN  [billing] stripe key sk_test_FAKE0123456789abcdef rejected, aws AKIAFAKE0123456789XY
2026-12-05T10:20:31.006Z ERROR [worker] config load /home/svcrunner/conf/app.yaml failed; dump at C:\Users\FakeUser\AppData\Local\Temp\crash.dmp
2026-12-05T10:20:31.007Z ERROR [worker] local copy /Users/devfake/Projects/app/log.txt; gh token ghp_FAKE0123456789abcdefghijklmnopqrs
2026-12-05T10:20:31.008Z INFO  [worker] notify ops-team@example.net, slack xoxb-0000-FAKE-0000-abcdef
"#
    );
    let secrets = vec![
        "atk_FAKE0001",
        JWT,
        "02:1a:2b:3c:4d:5e",
        "192.0.2.44",
        "192.0.2.1",
        "2001:db8:abcd::17",
        IMEI,
        IMSI,
        IMEI2,
        "tester.one@example.org",
        "Fake Pass 01",
        "2001:db8::42",
        "198.51.100.23",
        "svc_admin:FakeDbPass9",
        "FakeDbPass9",
        "10.20.30.40",
        "FAKEkey-00112233",
        "FAKESID01",
        "sk_test_FAKE0123456789abcdef",
        "AKIAFAKE0123456789XY",
        "svcrunner",
        "FakeUser",
        "devfake",
        "ghp_FAKE0123456789abcdefghijklmnopqrs",
        "ops-team@example.net",
        "xoxb-0000-FAKE-0000-abcdef",
    ];
    (log, secrets)
}

#[test]
fn mixed_log_has_no_secrets_left() {
    let (log, secrets) = mixed_log();
    let mut rd = Redactor::new(RedactorConfig::default()).unwrap();
    let out = rd.redact(&log);
    for s in &secrets {
        assert!(!out.contains(s), "secret {s:?} leaked:\n{out}");
    }
    // Diagnostic content survives.
    for kept in [
        "12-05 10:20:30.101",
        "2026-12-05T10:20:31.002Z",
        "versionName=10.4.2.1",
        "v3.2.1.0",
        "3f786850e387550fdab836ed7e6dc881de23001b",
        "elapsed_ms=1733390000123",
        "AuthRepo.kt:88",
        "java.io.IOException: refresh failed",
        "Start proc 4321:com.example.app/u0a123",
    ] {
        assert!(out.contains(kept), "{kept:?} lost:\n{out}");
    }
    // Every kind except Custom is exercised.
    let mut kinds: Vec<RedactKind> = rd.mappings().into_iter().map(|m| m.0).collect();
    kinds.dedup();
    assert_eq!(
        kinds,
        vec![
            RedactKind::Ipv4,
            RedactKind::Ipv6,
            RedactKind::Email,
            RedactKind::Token,
            RedactKind::Imei,
            RedactKind::Imsi,
            RedactKind::Mac,
            RedactKind::UserPath,
        ]
    );
    // Round trip and idempotence.
    assert_eq!(rd.restore(&out), log);
    assert_eq!(rd.redact(&out), out);
}

#[test]
fn ai_answer_maps_back() {
    let (log, _) = mixed_log();
    let mut rd = Redactor::new(RedactorConfig::default()).unwrap();
    rd.redact(&log);
    let ip = rd
        .mappings()
        .into_iter()
        .find(|m| m.2 == "192.0.2.44")
        .unwrap()
        .1;
    let answer = format!("The device at {ip} lost its gateway.");
    assert_eq!(
        rd.restore(&answer),
        "The device at 192.0.2.44 lost its gateway."
    );
}

fn big_text(target: usize) -> String {
    let (log, _) = mixed_log();
    // Mostly benign lines with a sensitive line every so often, like real logs.
    let benign = "12-05 10:20:30.500  4321  4370 I Choreographer: Skipped 3 frames! The application may be doing too much work on its main thread. t=10:20:30.512 v1.2.3.4\n";
    let mut out = String::with_capacity(target + log.len());
    let mut i = 0u64;
    while out.len() < target {
        if i.is_multiple_of(20) {
            out.push_str(&log);
        } else {
            out.push_str(benign);
        }
        out.push_str(&format!("seq {i} peer 192.0.2.{} \n", i % 250));
        i += 1;
    }
    out
}

/// `cargo test -p logfork-core --release --test redactor_e2e -- --ignored --nocapture`
#[test]
#[ignore]
fn throughput_10mb() {
    let text = big_text(10 * 1024 * 1024);
    let mut rd = Redactor::new(RedactorConfig::default()).unwrap();
    let t = Instant::now();
    let out = rd.redact(&text);
    let dt = t.elapsed();
    let mb = text.len() as f64 / (1024.0 * 1024.0);
    println!(
        "redact {mb:.1} MiB in {:.1} ms = {:.1} MiB/s, {} mappings",
        dt.as_secs_f64() * 1e3,
        mb / dt.as_secs_f64(),
        rd.mappings().len()
    );
    assert!(!out.contains("192.0.2.44"));

    // AI context size: 2-3 KB, fresh redactor each time (worst case).
    let (log, _) = mixed_log();
    let ctx: String = log.chars().take(2600).collect();
    let n = 1000;
    let t = Instant::now();
    for _ in 0..n {
        let mut rd = Redactor::new(RedactorConfig::default()).unwrap();
        std::hint::black_box(rd.redact(&ctx));
    }
    let per = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
    println!("redact {} B context: {per:.1} us/call", ctx.len());
}
