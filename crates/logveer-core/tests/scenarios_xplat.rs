//! Cross-platform sample: good runs on a Qualcomm phone, the bad run on a
//! MediaTek phone. The app's retry storm must rank in the top 5 and none of
//! the vendor-only background lines (perf HAL, charger, modem, GPU, thermal)
//! may take a top-5 place.

use logveer_core::analysis::{Analysis, AnalysisOptions, Input};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::scenarios::{SAMPLE_SEEDS, Scenario, generate};

/// Tags that only one platform prints in this scenario.
const VENDOR_TAGS: &[&str] = &[
    "mtkpower@impl",
    "ccci_fsd",
    "ccci_mdinit",
    "PowerHalWrapper",
    "thermal_repeater",
    "ANDR-PERF-MPCTL",
    "vendor.qti.hardware.perf@2.2-service",
    "cnss-daemon",
    "kgsl",
    "qcrild",
];
/// Vendor driver words inside shared tags (`kernel`).
const VENDOR_WORDS: &[&str] = &["mtk", "msm_", "kgsl", "cnss", "qti"];

#[test]
fn cross_platform_fault_ranks_and_vendor_noise_stays_out() {
    let s = Scenario::CrossPlatformWifi;
    let size = s.default_bytes();
    let mut good = Vec::new();
    let mut bad = None;
    let mut fault = None;
    for (seed, is_bad) in SAMPLE_SEEDS {
        let mut v = Vec::new();
        let t = generate(s, seed, is_bad, size, &mut v).unwrap();
        if is_bad {
            fault = t.fault_line;
            bad = Some(Input::Bytes {
                name: "bad.log".into(),
                bytes: v,
            });
        } else {
            good.push(Input::Bytes {
                name: format!("good-{seed}.log"),
                bytes: v,
            });
        }
    }
    let fault = fault.expect("bad run has a fault");
    let a = Analysis::open(good, bad.unwrap(), &AnalysisOptions::default()).unwrap();
    let d = a.diff(&DiffConfig::default());
    let bad_file = a.bad();
    let goods = a.good();

    let describe = |i: usize| {
        let it = &d.items[i];
        let tag = match (it.template.first_bad_entry, it.template.first_good_entry) {
            (Some(e), _) => bad_file.entry_modules.get(e).map(str::to_owned),
            (None, Some((f, e))) => goods[f].entry_modules.get(e).map(str::to_owned),
            _ => None,
        };
        (
            tag,
            it.template.pattern.clone(),
            it.category.clone(),
            it.severity_score,
        )
    };
    let top: Vec<_> = (0..d.items.len().min(8)).map(describe).collect();
    for t in &top {
        eprintln!("  {t:?}");
    }

    let rank = d
        .items
        .iter()
        .position(|it| it.template.first_bad_entry.map(|e| bad_file.line_no(e)) == Some(fault));
    assert!(
        rank.is_some_and(|r| r < 5),
        "fault line {fault} ranked {rank:?}; top: {top:#?}"
    );
    eprintln!("fault rank {} of {}", rank.unwrap() + 1, d.items.len());

    for (tag, pattern, ..) in top.iter().take(5) {
        let vendor_tag = tag.as_deref().is_some_and(|t| VENDOR_TAGS.contains(&t));
        let low = pattern.to_ascii_lowercase();
        let vendor_word = VENDOR_WORDS.iter().any(|w| low.contains(w));
        assert!(
            !vendor_tag && !vendor_word,
            "vendor-only line in top 5: {tag:?} {pattern}; top: {top:#?}"
        );
    }

    let first = d.first_divergence_bad_entry.map(|e| bad_file.line_no(e));
    assert!(
        first.is_some_and(|f| f >= fault.saturating_sub(5) && f <= fault),
        "first divergence {first:?} should be at the fault {fault}, not at vendor lines"
    );
}
