//! End to end on synthetic logs with known faults: index → diff → segment
//! match → local diff, checked against the generator's ground truth.

use logfork_core::analysis::{Analysis, AnalysisOptions, FileRef};
use logfork_core::diff_engine::DiffConfig;
use logfork_core::models::{DiffCategory, DiffSummary};
use logfork_core::synth::{SynthSpec, SynthTruth, generate};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn write(dir: &Path, name: &str, spec: &SynthSpec) -> (PathBuf, SynthTruth) {
    let p = dir.join(name);
    let mut f = std::io::BufWriter::new(std::fs::File::create(&p).unwrap());
    let t = generate(spec, &mut f).unwrap();
    (p, t)
}

struct Run {
    a: Analysis,
    s: DiffSummary,
    truth: SynthTruth,
}

fn run(good_bytes: usize, bad_bytes: usize) -> Run {
    let dir = tempfile::tempdir().unwrap().keep();
    let (g0, _) = write(&dir, "good0.log", &SynthSpec::good(11, good_bytes));
    let (g1, _) = write(&dir, "good1.log", &SynthSpec::good(22, good_bytes));
    let (b, truth) = write(&dir, "bad.log", &SynthSpec::bad(33, bad_bytes));
    let t = Instant::now();
    let a = Analysis::open_paths(&[g0, g1], &b, &AnalysisOptions::default()).unwrap();
    let s = a.diff(&DiffConfig::default());
    println!(
        "good {}+{} MB, bad {} MB: index {} ms, total {:.0?}, templates {}, items {}, timing {}",
        good_bytes >> 20,
        good_bytes >> 20,
        bad_bytes >> 20,
        a.index_ms(),
        t.elapsed(),
        s.total_templates,
        s.items.len(),
        s.timing_anomalies.len()
    );
    Run { a, s, truth }
}

fn check(r: &Run) {
    let bad = r.a.bad();
    let line_of = |e: usize| bad.entry_raw_line_no[e];

    // 1. First divergence is the injected error.
    let div = r.s.first_divergence_bad_entry.expect("divergence");
    assert_eq!(Some(line_of(div)), r.truth.error_line, "first divergence");

    // 2. The error is in the top 3, and the retry storm / reconnect are listed.
    let top: Vec<&str> =
        r.s.items
            .iter()
            .take(3)
            .map(|i| i.template.pattern.as_str())
            .collect();
    assert!(
        top.iter().any(|p| p.contains("handshake failed")),
        "top3 = {top:#?}"
    );
    for p in ["retry connect", "reconnect scheduled"] {
        let it =
            r.s.items
                .iter()
                .find(|i| i.template.pattern.contains(p))
                .unwrap_or_else(|| panic!("{p} missing"));
        assert_eq!(it.category, DiffCategory::OnlyInBad, "{p}");
    }

    // 3. RSSI drift found on the right slot.
    let drift =
        r.s.items
            .iter()
            .find(|i| i.template.pattern.contains("rssi"))
            .expect("rssi item");
    assert_eq!(drift.category, DiffCategory::NumericDrift);
    // Drift starts 30% in, so the whole-file mean sits between -50 and -88.
    let nd = &drift.template.numeric_drifts[0];
    assert!(nd.good_mean > -56.0 && nd.bad_mean < -70.0, "{nd:?}");

    // 4. DNS stall found as a timing anomaly ending at the stalled line.
    let stall =
        r.s.timing_anomalies
            .iter()
            .find(|t| t.to_pattern.starts_with("dns resolved"))
            .expect("dns stall");
    assert_eq!(Some(line_of(stall.bad_entry_pair.1)), r.truth.stall_line);
    assert!(stall.bad_delta_ms >= 4_000);

    // 5. No false alarms beyond the injected faults: every reported item is
    //    one of the faults (OkHttp failure flow, drift).
    for it in &r.s.items {
        let p = &it.template.pattern;
        let explained = [
            "handshake",
            "retry",
            "reconnect",
            "rssi",
            "GET",
            "response",
            "ConscryptEngine",
            "connect to",
        ]
        .iter()
        .any(|k| p.contains(k));
        assert!(explained, "unexpected item {:?} {}", it.category, p);
    }

    // 6. Selecting the requests just before the error finds the same flow in a
    //    good baseline; local diff of the error region shows the failure.
    let sel = (div.saturating_sub(30), div);
    let m = r.a.find_similar(FileRef::Bad, sel, 3, false).unwrap();
    assert!(!m.is_empty());
    assert!(m.iter().any(|x| x.target_file_idx < r.a.n_good()), "{m:#?}");
    let g = m.iter().find(|x| x.target_file_idx < r.a.n_good()).unwrap();
    let local =
        r.a.diff_segments(
            g.target_file_idx,
            (g.target_start_entry, g.target_end_entry + 60),
            (div - 30, div + 60),
            &DiffConfig::default(),
        )
        .unwrap();
    assert!(
        local
            .items
            .iter()
            .any(|i| i.template.pattern.contains("handshake failed"))
    );

    // 7. Lines page around the divergence carries the stack trace.
    let page = r.a.lines_page(FileRef::Bad, div, 1, None).unwrap();
    assert!(page[0].is_multiline && page[0].text.contains("ConscryptEngine"));
}

#[test]
fn e2e_small() {
    check(&run(2 << 20, 3 << 20));
}

#[test]
fn good_vs_good_is_quiet() {
    let dir = tempfile::tempdir().unwrap().keep();
    let (g0, _) = write(&dir, "g0.log", &SynthSpec::good(1, 2 << 20));
    let (g1, _) = write(&dir, "g1.log", &SynthSpec::good(2, 2 << 20));
    let (b, _) = write(&dir, "g2.log", &SynthSpec::good(3, 2 << 20));
    let a = Analysis::open_paths(&[g0, g1], &b, &AnalysisOptions::default()).unwrap();
    let s = a.diff(&DiffConfig::default());
    assert!(
        s.items.is_empty(),
        "{:#?}",
        s.items
            .iter()
            .map(|i| (&i.category, &i.template.pattern))
            .collect::<Vec<_>>()
    );
    assert!(s.timing_anomalies.is_empty(), "{:#?}", s.timing_anomalies);
    assert_eq!(s.first_divergence_bad_entry, None);
}

/// SPEC phase-1 sizes: 2 × 10 MB good + 15 MB bad.
/// `cargo test --release -p logfork-core --test e2e_synth -- --ignored --nocapture`
#[test]
#[ignore]
fn e2e_spec_sizes() {
    let r = run(10 << 20, 15 << 20);
    check(&r);
    let t = Instant::now();
    let div = r.s.first_divergence_bad_entry.unwrap();
    let m =
        r.a.find_similar(FileRef::Bad, (div - 30, div), 5, false)
            .unwrap();
    println!(
        "segment match (first call, incl. index build) {:.2?}, {} results",
        t.elapsed(),
        m.len()
    );
    let t = Instant::now();
    r.a.find_similar(FileRef::Bad, (div - 30, div), 5, false)
        .unwrap();
    println!("segment match (warm) {:.2?}", t.elapsed());
}
