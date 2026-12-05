//! End-to-end redaction over a realistic mixed Android + server log.
//! All values below are made up.

use logfork_core::redactor::{RedactKind, Redactor, RedactorConfig};
use std::time::Instant;

const SECRETS: &[&str] = &[
    "192.168.31.77",
    "203.0.113.45",
    "2001:db8:85a3::8a2e:370:7334",
    "fe80::1ff:fe23:4567:890a",
    "dev.user+qa@example.com",
    "ops@example.org",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    "sk-test-4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c",
    "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
    "AKIAIOSFODNN7EXAMPLE",
    "hunter2pass",
    "490154203237518",
    "440101234567890",
    "3c:22:fb:01:9a:7e",
    "alice",
    "bob",
];

const LOG: &str = r#"12-05 10:00:00.100  1234  1250 I WifiStateMachine: connected ip=192.168.31.77 gw=192.168.31.1 bssid=3c:22:fb:01:9a:7e
12-05 10:00:00.120  1234  1251 I RIL     : imei=490154203237518 imsi=440101234567890
12-05 10:00:00.300  1234  1251 D NetworkMonitor: probe https://api.example.com from fe80::1ff:fe23:4567:890a
12-05 10:00:01.000  1234  1260 E Auth    : 401 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk
2024-12-05T01:00:01.200Z ERROR api user=dev.user+qa@example.com remote=203.0.113.45 v6=2001:db8:85a3::8a2e:370:7334
2024-12-05T01:00:01.300Z WARN  cfg loaded OPENAI_KEY=sk-test-4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c token="ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
2024-12-05T01:00:01.400Z DEBUG s3 aws_access_key_id=AKIAIOSFODNN7EXAMPLE password=hunter2pass notify=ops@example.org
2024-12-05T01:00:01.500Z INFO  read /Users/alice/Library/Logs/app.log and /home/bob/.config/app.toml
2024-12-05T01:00:01.600Z INFO  build v1.2.3.4 started in 1234 ms, sha=9f86d081884c7d659a2feaa0c55ad015
"#;

#[test]
fn no_secret_survives_and_roundtrip_is_exact() {
    let mut r = Redactor::new(RedactorConfig::default()).unwrap();
    let out = r.redact(LOG);
    for s in SECRETS {
        assert!(!out.contains(s), "leaked {s}\n{out}");
    }
    // Non-sensitive context stays readable.
    for keep in [
        "WifiStateMachine",
        "v1.2.3.4",
        "1234 ms",
        "api.example.com",
        "Library/Logs",
    ] {
        assert!(out.contains(keep), "over-redacted {keep}\n{out}");
    }
    assert_eq!(r.restore(&out), LOG);
    // Second pass is a no-op: placeholders are not redacted again.
    assert_eq!(r.redact(&out), out);
    let kinds: Vec<RedactKind> = r.mappings().iter().map(|m| m.0).collect();
    for k in [
        RedactKind::Ipv4,
        RedactKind::Ipv6,
        RedactKind::Email,
        RedactKind::Token,
        RedactKind::Imei,
        RedactKind::Imsi,
        RedactKind::Mac,
        RedactKind::UserPath,
    ] {
        assert!(kinds.contains(&k), "no {k:?} mapping");
    }
}

/// `cargo test --release -p logfork-core --test redactor_mixed_log -- --ignored --nocapture`
#[test]
#[ignore]
fn perf_redact_throughput() {
    let mut big = String::new();
    while big.len() < 10 * 1024 * 1024 {
        big.push_str(LOG);
    }
    let mut r = Redactor::new(RedactorConfig::default()).unwrap();
    let t = Instant::now();
    let out = r.redact(&big);
    let el = t.elapsed();
    let ctx = &LOG[..LOG.len().min(2500)];
    let mut r2 = Redactor::new(RedactorConfig::default()).unwrap();
    let t2 = Instant::now();
    for _ in 0..100 {
        std::hint::black_box(r2.redact(ctx));
    }
    println!(
        "10 MB: {:.2?} ({:.1} MB/s), out={} bytes; 2.5 KB context: {:.3} ms/call",
        el,
        big.len() as f64 / 1048576.0 / el.as_secs_f64(),
        out.len(),
        t2.elapsed().as_secs_f64() * 1000.0 / 100.0
    );
}
