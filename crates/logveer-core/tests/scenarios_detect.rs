//! The built-in sample scenarios must show off the product: the injected
//! fault has to be among the first few differences, and the first
//! divergence must not come after it.

use logveer_core::analysis::{Analysis, AnalysisOptions, Input};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::scenarios::{SAMPLE_SEEDS, Scenario, generate};

fn bytes(s: Scenario, seed: u64, bad: bool, size: usize) -> (Vec<u8>, Option<usize>) {
    let mut v = Vec::new();
    let t = generate(s, seed, bad, size, &mut v).unwrap();
    (v, t.fault_line)
}

fn check(s: Scenario, size: usize) {
    let mut good = Vec::new();
    let mut fault = None;
    let mut bad = None;
    for (seed, is_bad) in SAMPLE_SEEDS {
        let (b, f) = bytes(s, seed, is_bad, size);
        if is_bad {
            fault = f;
            bad = Some(Input::Bytes {
                name: "bad.log".into(),
                bytes: b,
            });
        } else {
            good.push(Input::Bytes {
                name: format!("good-{seed}.log"),
                bytes: b,
            });
        }
    }
    let fault = fault.expect("bad run has a fault");
    let a = Analysis::open(good, bad.unwrap(), &AnalysisOptions::default()).unwrap();
    let d = a.diff(&DiffConfig::default());
    let bad_file = a.bad();
    let lines: Vec<Option<usize>> = d
        .items
        .iter()
        .map(|it| it.template.first_bad_entry.map(|e| bad_file.line_no(e)))
        .collect();
    let rank = lines.iter().position(|&l| l == Some(fault));
    let top: Vec<String> = d
        .items
        .iter()
        .take(8)
        .map(|it| {
            format!(
                "{:?} {} {:.2}",
                it.category, it.template.pattern, it.severity_score
            )
        })
        .collect();
    assert!(
        rank.is_some_and(|r| r < 5),
        "{s:?}: fault line {fault} ranked {rank:?}; top: {top:#?}"
    );
    let first = d.first_divergence_bad_entry.map(|e| bad_file.line_no(e));
    assert!(
        first.is_some_and(|f| f <= fault),
        "{s:?}: first divergence {first:?} after fault {fault}"
    );
    eprintln!(
        "{s:?}: fault rank {} of {}, first divergence {first:?}, fault {fault}",
        rank.unwrap() + 1,
        d.items.len()
    );
    for t in &top {
        eprintln!("  {t}");
    }
    for t in &d.timing_anomalies {
        eprintln!("  timing {t:?}");
    }
}

#[test]
fn mobile_reconnect_fault_is_found() {
    check(Scenario::MobileReconnect, 600 << 10);
}

#[test]
fn server_cascade_fault_is_found() {
    check(Scenario::ServerCascade, 600 << 10);
}

#[test]
fn embedded_boot_fault_is_found() {
    check(
        Scenario::EmbeddedBoot,
        Scenario::EmbeddedBoot.default_bytes(),
    );
}
