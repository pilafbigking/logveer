//! Regression tests for all 6 discovered functional boundaries,
//! cross-platform mixed-container bundles, and user problem hints.

use flate2::Compression;
use flate2::write::GzEncoder;
use logveer_core::analysis::{Analysis, AnalysisOptions, FileRef, Input};
use logveer_core::bundle::prepare_path_with_threshold;
use logveer_core::diff_engine::{DiffConfig, diff};
use logveer_core::drain::{Drain, DrainConfig};
use logveer_core::hint::ProblemHint;
use logveer_core::indexer::{IndexOptions, index_prepared, read_entry_text};
use logveer_core::line_index::LineIndex;
use logveer_core::models::{DiffCategory, LogSource};
use logveer_core::redactor::{Redactor, RedactorConfig};
use logveer_core::testutil::mock_file;
use std::io::Write;

#[test]
fn boundary_1_high_cardinality_self_diff_has_zero_false_positives() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("high_card.log");
    {
        let mut f = std::io::BufWriter::new(std::fs::File::create(&p).unwrap());
        for i in 0..20_000usize {
            let prefix = i % 1100;
            writeln!(
                f,
                "2026-12-07 10:00:{:02}.{:03} INFO [worker] svc_{prefix} handled item={} ok",
                (i / 1000) % 60,
                i % 1000,
                i
            )
            .unwrap();
        }
    }
    let a =
        Analysis::open_paths(std::slice::from_ref(&p), &p, &AnalysisOptions::default()).unwrap();
    let s = a.diff(&DiffConfig::default());
    assert!(
        s.items.is_empty(),
        "identical high-cardinality self-diff must have 0 items, got: {:#?}",
        s.items.iter().take(5).collect::<Vec<_>>()
    );
}

#[test]
fn boundary_2_single_numeric_error_code_and_http_status_flips_are_caught() {
    let mut d = Drain::new(DrainConfig::default());
    let g_rows: Vec<(Option<i64>, Option<&str>, String)> = (0..49)
        .map(|i| {
            (
                Some(i * 100),
                Some("api"),
                format!("request id={i} rc=0 http=200"),
            )
        })
        .collect();
    let mut b_rows = g_rows.clone();
    b_rows.push((
        Some(4900),
        Some("api"),
        "request id=49 rc=1 http=200".into(),
    ));
    b_rows.push((
        Some(5000),
        Some("api"),
        "request id=50 rc=0 http=500".into(),
    ));

    let g_ref: Vec<_> = g_rows
        .iter()
        .map(|(t, m, s)| (*t, *m, s.as_str()))
        .collect();
    let b_ref: Vec<_> = b_rows
        .iter()
        .map(|(t, m, s)| (*t, *m, s.as_str()))
        .collect();
    let g = mock_file("g.log", 0, &g_ref, &mut d);
    let b = mock_file("b.log", 1, &b_ref, &mut d);

    let s = diff(&[g], &b, &d, &DiffConfig::default());
    let only_bad: Vec<_> = s
        .items
        .iter()
        .filter(|i| i.category == DiffCategory::OnlyInBad)
        .map(|i| i.template.pattern.as_str())
        .collect();
    assert_eq!(only_bad.len(), 2, "{only_bad:?}");
    assert!(only_bad.iter().any(|p| p.contains("rc=1")));
    assert!(only_bad.iter().any(|p| p.contains("http=500")));
}

#[test]
fn boundary_3_nginx_clf_and_unix_epoch_timestamps_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let g_nginx = dir.path().join("nginx_good.log");
    let b_nginx = dir.path().join("nginx_bad.log");
    {
        let mut fg = std::fs::File::create(&g_nginx).unwrap();
        let mut fb = std::fs::File::create(&b_nginx).unwrap();
        for i in 0..49 {
            writeln!(
                fg,
                "10.0.0.1 - - [07/Dec/2026:10:00:{:02} +0900] \"GET /api/items/{i} HTTP/1.1\" 200 512",
                i % 60
            )
            .unwrap();
            writeln!(
                fg,
                "10.0.0.1 - - [07/Dec/2026:10:00:{:02} +0900] \"POST /api/commit HTTP/1.1\" 200 64",
                i % 60
            )
            .unwrap();
            writeln!(
                fb,
                "10.0.0.1 - - [07/Dec/2026:10:00:{:02} +0900] \"GET /api/items/{i} HTTP/1.1\" 200 512",
                i % 60
            )
            .unwrap();
            writeln!(
                fb,
                "10.0.0.1 - - [07/Dec/2026:10:00:{:02} +0900] \"POST /api/commit HTTP/1.1\" 200 64",
                i % 60
            )
            .unwrap();
        }
        writeln!(
            fb,
            "10.0.0.1 - - [07/Dec/2026:10:01:30 +0900] \"GET /api/fail HTTP/1.1\" 502 128"
        )
        .unwrap();
    }
    let a = Analysis::open_paths(&[g_nginx], &b_nginx, &AnalysisOptions::default()).unwrap();
    assert!(a.bad().meta.start_timestamp_ms.is_some());
    let s = a.diff(&DiffConfig::default());
    assert!(
        s.items
            .iter()
            .any(|i| i.category == DiffCategory::OnlyInBad && i.template.pattern.contains("502")),
        "{:#?}",
        s.items
    );

    // Unix epoch timestamps (10-digit seconds with sub-second fraction).
    let g_epoch = dir.path().join("epoch_good.log");
    let b_epoch = dir.path().join("epoch_bad.log");
    std::fs::write(
        &g_epoch,
        "1765069200.000 INFO [db] begin tx=1\n1765069200.010 INFO [db] commit tx=1\n",
    )
    .unwrap();
    std::fs::write(
        &b_epoch,
        "1765069200.000 INFO [db] begin tx=9\n1765069205.000 INFO [db] commit tx=9\n",
    )
    .unwrap();
    let ae = Analysis::open_paths(&[g_epoch], &b_epoch, &AnalysisOptions::default()).unwrap();
    let se = ae.diff(&DiffConfig::default());
    assert_eq!(se.timing_anomalies.len(), 1);
    assert_eq!(se.timing_anomalies[0].bad_delta_ms, 5000);
}

#[test]
fn boundary_4_order_inversion_detected() {
    let mut d = Drain::new(DrainConfig::default());
    let g = mock_file(
        "g.log",
        0,
        &[
            (None, Some("boot"), "acquire mutex lock"),
            (None, Some("boot"), "load config file"),
            (None, Some("boot"), "start worker thread"),
        ],
        &mut d,
    );
    let b = mock_file(
        "b.log",
        1,
        &[
            (None, Some("boot"), "acquire mutex lock"),
            (None, Some("boot"), "start worker thread"),
            (None, Some("boot"), "load config file"),
        ],
        &mut d,
    );
    let s = diff(&[g], &b, &d, &DiffConfig::default());
    assert!(s.items.is_empty());
    assert_eq!(s.order_anomalies.len(), 1);
    assert_eq!(s.order_anomalies[0].from_pattern, "start worker thread");
    assert_eq!(s.order_anomalies[0].to_pattern, "load config file");
    assert_eq!(s.first_divergence_bad_entry, Some(1));
}

#[test]
fn boundary_5_large_gzip_spills_to_auto_cleaned_spool() {
    let dir = tempfile::tempdir().unwrap();
    let gz_path = dir.path().join("big.log.gz");
    {
        let f = std::fs::File::create(&gz_path).unwrap();
        let mut gz = GzEncoder::new(f, Compression::fast());
        for i in 0..400 {
            writeln!(
                gz,
                "2026-12-07 10:00:00.{:03} INFO [net] packet seq={i}",
                i % 1000
            )
            .unwrap();
        }
        gz.finish().unwrap();
    }

    let prep = prepare_path_with_threshold(&gz_path, 4096).unwrap();
    assert_eq!(prep.container_kind, "gzip");
    let spool_path = match &prep.source {
        LogSource::Spool(sp) => sp.path().to_path_buf(),
        other => panic!("expected spool source, got {other:?}"),
    };
    assert!(spool_path.exists());

    let lix = LineIndex::from_prepared(&prep).unwrap();
    assert_eq!(lix.line_count(), 400);
    assert_eq!(
        lix.read_lines(1, 1).unwrap()[0],
        "2026-12-07 10:00:00.000 INFO [net] packet seq=0"
    );

    let mut d = Drain::new(DrainConfig::default());
    let indexed = index_prepared(prep, &IndexOptions::default(), &mut d).unwrap();
    assert_eq!(indexed.meta.total_entries, 400);
    assert!(read_entry_text(&indexed, 399).unwrap().contains("seq=399"));

    drop(lix);
    drop(indexed);
    assert!(
        !spool_path.exists(),
        "spool temp file must be removed on drop"
    );
}

#[test]
fn boundary_6_redactor_masks_chinese_mobile_and_preserves_epoch_and_version() {
    let mut r = Redactor::new(RedactorConfig::default()).unwrap();
    let line = "versionName=10.4.2.1 ts=1765069200 ms=1765069200123 phone=13812345678 alt=+86-139-8765-4321 ip=10.0.0.1";
    let red = r.redact(line);
    assert!(red.contains("versionName=10.4.2.1"), "{red}");
    assert!(red.contains("ts=1765069200"), "{red}");
    assert!(red.contains("ms=1765069200123"), "{red}");
    assert!(!red.contains("13812345678"), "{red}");
    assert!(!red.contains("139-8765-4321"), "{red}");
    assert!(
        red.contains("<PHONE_1>") && red.contains("<PHONE_2>"),
        "{red}"
    );
    assert_eq!(r.restore(&red), line);
}

#[test]
fn cross_platform_folder_vs_tar_gz_and_zip_vs_tar_with_different_subpaths() {
    let dir = tempfile::tempdir().unwrap();

    // Good: directory with Android-style subpaths, nested .gz rotation, and binary noise.
    let good_dir = dir.path().join("android_dump");
    std::fs::create_dir_all(good_dir.join("logs/net")).unwrap();
    std::fs::create_dir_all(good_dir.join("logs/core")).unwrap();
    std::fs::create_dir_all(good_dir.join("meta")).unwrap();
    std::fs::write(
        good_dir.join("logs/net/http_20261206.log"),
        "2026-12-07 10:00:00.100 INFO [http] GET /v1/pay status=200\n",
    )
    .unwrap();
    {
        let mut gz = GzEncoder::new(
            std::fs::File::create(good_dir.join("logs/core/app.log.1.gz")).unwrap(),
            Compression::fast(),
        );
        writeln!(gz, "2026-12-07 10:00:00.050 INFO [app] session started").unwrap();
        gz.finish().unwrap();
    }
    std::fs::write(good_dir.join("meta/icon.png"), b"\x89PNG\r\n\x1a\n\0\0").unwrap();

    // Bad: .tar.gz with iOS-style subpaths, binary crash dump, and injected 502 fault.
    let bad_tgz = dir.path().join("ios_bundle.tar.gz");
    {
        let f = std::fs::File::create(&bad_tgz).unwrap();
        let gz = GzEncoder::new(f, Compression::fast());
        let mut tar = tar::Builder::new(gz);

        let mut append = |name: &str, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, name, data).unwrap();
        };
        append(
            "ios/App/app.log",
            b"2026-12-07 10:00:00.050 INFO [app] session started\n",
        );
        append(
            "ios/Diagnostics/Network/http.log",
            b"2026-12-07 10:00:00.100 INFO [http] GET /v1/pay status=200\n\
              2026-12-07 10:00:00.250 ERROR [http] POST /v1/pay gateway timeout status=502\n",
        );
        append("ios/crash.dmp", b"\0\x01\x02\x03MINIDUMP");
        let gz = tar.into_inner().unwrap();
        gz.finish().unwrap();
    }

    let a = Analysis::open_paths(&[good_dir], &bad_tgz, &AnalysisOptions::default()).unwrap();
    assert_eq!(a.good()[0].meta.container_kind, "dir");
    assert_eq!(a.bad().meta.container_kind, "tar.gz");
    assert_eq!(a.bad().meta.members.len(), 2);

    let s = a.diff(&DiffConfig::default());
    assert_eq!(s.items.len(), 1, "{:#?}", s.items);
    assert_eq!(s.items[0].category, DiffCategory::OnlyInBad);
    assert!(s.items[0].template.pattern.contains("502"));

    let bad_line = a
        .bad()
        .line_no(s.items[0].template.first_bad_entry.unwrap());
    let (member, local) = a.bad().meta.member_for_line(bad_line).unwrap();
    assert_eq!(member.rel_path, "ios/Diagnostics/Network/http.log");
    assert_eq!(local, 2);

    assert!(
        s.member_pairs
            .iter()
            .any(|p| p.good_member.ends_with("http_20261206.log")
                && p.bad_member == "ios/Diagnostics/Network/http.log"),
        "{:#?}",
        s.member_pairs
    );
}

#[test]
fn user_problem_hint_reranks_matching_fault_to_top() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.log");
    let bad = dir.path().join("bad.log");
    {
        let mut fg = std::fs::File::create(&good).unwrap();
        let mut fb = std::fs::File::create(&bad).unwrap();
        for i in 0..30 {
            let line = format!(
                "2026-12-07 14:20:{:02}.000 INFO [ui] frame {i} ok\n",
                i % 60
            );
            fg.write_all(line.as_bytes()).unwrap();
            fb.write_all(line.as_bytes()).unwrap();
        }
        // Unrelated early error (Fault A)
        writeln!(
            fb,
            "2026-12-07 14:20:45.000 ERROR [sync] background cache miss fatal"
        )
        .unwrap();
        // Later user-reported payment 502 timeout (Fault B)
        writeln!(
            fb,
            "2026-12-07 14:23:05.120 WARN [checkout] POST /v1/pay gateway timeout status=502"
        )
        .unwrap();
    }

    let staged = Analysis::start(
        vec![Input::Path(good)],
        Input::Path(bad),
        &AnalysisOptions::default(),
    )
    .unwrap();
    let a = staged.wait().unwrap();

    // Without hint: Fault A ranks #1 because it is first_divergence + "fatal".
    let s_no_hint = a.diff(&DiffConfig::default());
    assert!(s_no_hint.items[0].template.pattern.contains("cache miss"));

    // With Chinese hint + approx_time: Fault B jumps to #1 with hint_reasons & focus line.
    let cfg = DiffConfig {
        hint: Some(ProblemHint {
            description: "点击支付后转圈超时报错 502".into(),
            approx_time: "14:23:05".into(),
            time_window_secs: Some(60),
        }),
        ..DiffConfig::default()
    };
    let s_hint = a.diff(&cfg);
    assert!(
        s_hint.items[0].template.pattern.contains("502"),
        "{:#?}",
        s_hint.items
    );
    assert!(!s_hint.items[0].hint_reasons.is_empty());
    let focus_entry = s_hint.hint_focus_bad_entry.unwrap();
    assert!(
        read_entry_text(a.bad(), focus_entry)
            .unwrap()
            .contains("14:23:05")
    );
    let _ = a.file(FileRef::Bad).unwrap();
}

#[test]
fn completely_different_folder_hierarchy_and_renamed_files_still_pair() {
    let dir = tempfile::tempdir().unwrap();
    let good_dir = dir.path().join("good_tree");
    let bad_dir = dir.path().join("bad_tree");
    std::fs::create_dir_all(good_dir.join("a/b/c")).unwrap();
    std::fs::create_dir_all(bad_dir.join("x/y")).unwrap();

    // Totally unrelated file names & directory depths, same log templates.
    std::fs::write(
        good_dir.join("a/b/c/alpha_net.log"),
        "2026-12-07 10:00:00.100 INFO [net] dns lookup host=api.example.com ok\n\
         2026-12-07 10:00:00.200 INFO [net] tcp connected port=443\n",
    )
    .unwrap();
    std::fs::write(
        bad_dir.join("beta_daemon.txt"),
        "2026-12-07 10:00:00.100 INFO [net] dns lookup host=api.example.com ok\n\
         2026-12-07 10:00:00.200 INFO [net] tcp connected port=443\n\
         2026-12-07 10:00:00.300 ERROR [net] tls handshake failed err=ECONNRESET\n",
    )
    .unwrap();
    // Extra unrelated file only in bad_dir (with its own harmless or separate lines? No, if it's extra in bad, OnlyInBad would appear;
    // keep an unrelated matching file with different name to verify multi-file pairing without name similarity).
    std::fs::write(
        good_dir.join("legacy_boot.out"),
        "2026-12-07 09:59:58.000 INFO [sys] kernel boot ok\n",
    )
    .unwrap();
    std::fs::write(
        bad_dir.join("x/y/startup_trace.log"),
        "2026-12-07 09:59:58.000 INFO [sys] kernel boot ok\n",
    )
    .unwrap();

    let a = Analysis::open_paths(&[good_dir], &bad_dir, &AnalysisOptions::default()).unwrap();
    let s = a.diff(&DiffConfig::default());
    assert_eq!(s.items.len(), 1, "{:#?}", s.items);
    assert_eq!(s.items[0].category, DiffCategory::OnlyInBad);
    assert!(s.items[0].template.pattern.contains("ECONNRESET"));
    assert!(
        s.member_pairs
            .iter()
            .any(|p| p.good_member == "a/b/c/alpha_net.log"
                && p.bad_member == "beta_daemon.txt"
                && p.reason == "templates"),
        "{:#?}",
        s.member_pairs
    );
    assert!(
        s.member_pairs
            .iter()
            .any(|p| p.good_member == "legacy_boot.out"
                && p.bad_member == "x/y/startup_trace.log"
                && p.reason == "templates"),
        "{:#?}",
        s.member_pairs
    );
}
