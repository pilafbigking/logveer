//! The clue pack of each built-in sample must show the injected fault line
//! inside one of its regions and stay within its size budget, in every
//! language and with a tight budget too.

use logveer_core::analysis::{Analysis, AnalysisOptions, Input};
use logveer_core::clues::{self, ClueOptions, Lang};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::scenarios::{SAMPLE_SEEDS, Scenario, generate};

fn open(s: Scenario, size: usize) -> (Analysis, usize) {
    let mut good = Vec::new();
    let mut bad = None;
    let mut fault = None;
    for (seed, is_bad) in SAMPLE_SEEDS {
        let mut v = Vec::new();
        let t = generate(s, seed, is_bad, size, &mut v).unwrap();
        let input = Input::Bytes {
            name: format!("{}-{seed}.log", if is_bad { "bad" } else { "good" }),
            bytes: v,
        };
        if is_bad {
            fault = t.fault_line;
            bad = Some(input);
        } else {
            good.push(input);
        }
    }
    let a = Analysis::open(good, bad.unwrap(), &AnalysisOptions::default()).unwrap();
    (a, fault.expect("bad run has a fault"))
}

fn check(s: Scenario, size: usize) {
    let (a, fault) = open(s, size);
    let d = a.diff(&DiffConfig::default());
    for (budget, lang) in [
        (4096, Lang::En),
        (4096, Lang::Zh),
        (4096, Lang::Ja),
        (2048, Lang::En),
    ] {
        let opts = ClueOptions {
            budget_bytes: budget,
            lang,
            ..ClueOptions::default()
        };
        let p = clues::build(&a, &d, &opts).unwrap();
        assert!(
            p.markdown_bytes <= budget,
            "{s:?} {lang:?}: {} bytes > {budget}",
            p.markdown_bytes
        );
        assert!(p.regions.len() <= opts.max_regions);
        let hit = p.regions.iter().position(|r| {
            r.shown_ranges
                .iter()
                .any(|&(lo, hi)| lo <= fault && fault <= hi)
        });
        assert!(
            hit.is_some(),
            "{s:?} {lang:?} budget {budget}: fault line {fault} not shown\n{}",
            p.markdown
        );
        eprintln!(
            "{s:?} {lang:?} {budget}: fault in region {} of {}, {} bytes, {} ms",
            hit.unwrap() + 1,
            p.regions.len(),
            p.markdown_bytes,
            p.elapsed_ms
        );
    }
}

#[test]
fn mobile_reconnect_fault_is_in_a_region() {
    check(Scenario::MobileReconnect, 600 << 10);
}

#[test]
fn server_cascade_fault_is_in_a_region() {
    check(Scenario::ServerCascade, 600 << 10);
}

#[test]
fn embedded_boot_fault_is_in_a_region() {
    check(
        Scenario::EmbeddedBoot,
        Scenario::EmbeddedBoot.default_bytes(),
    );
}
