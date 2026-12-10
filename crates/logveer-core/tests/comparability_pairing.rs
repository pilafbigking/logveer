//! Input classification, comparability verdicts, structure-aware bundle
//! pairing (Qualcomm-style vs MediaTek-style trees) and the per-stream diff.

mod common;

use common::platform_bundles::{self, FAULT_CRASH, FAULT_MAIN};
use logveer_core::analysis::{Analysis, AnalysisOptions, CompareMode, Input, Verdict};
use logveer_core::bundle::{InputClass, LogKind, classify_sample};
use logveer_core::diff_engine::{self, DiffConfig};
use logveer_core::indexer::read_entry_text;
use std::path::Path;

fn class(name: &str, text: &str) -> (InputClass, Option<LogKind>) {
    let lines: Vec<&str> = text.lines().collect();
    let c = classify_sample(name, "", &lines);
    (c.class, c.kind)
}

#[test]
fn classifies_log_kinds_scripts_documents_binaries() {
    use InputClass::*;
    let logcat = "12-10 12:00:00.001  1000  1100 I ActivityManager: Start proc 1:a\n\
                  12-10 12:00:00.002  1000  1100 W ActivityManager: slow\n";
    assert_eq!(class("x.log", logcat), (Log, Some(LogKind::Logcat)));
    let dmesg =
        "[    0.000000] Booting Linux on physical CPU 0x0\n[    0.000123] Linux version 6.1\n";
    assert_eq!(class("dmesg.txt", dmesg), (Log, Some(LogKind::Kernel)));
    let rfc5424 = "<34>1 2026-12-10T12:00:00.003Z host app 12 ID47 - started\n\
                   <34>1 2026-12-10T12:00:01.003Z host app 12 ID47 - stopped\n";
    assert_eq!(class("sys.log", rfc5424), (Log, Some(LogKind::Syslog)));
    let iso =
        "2026-12-10 12:00:00.123 INFO [db] connected\n2026-12-10 12:00:01.123 WARN [db] slow\n";
    assert_eq!(class("app.log", iso), (Log, Some(LogKind::IsoApp)));
    let ci = "2026-12-10T12:00:00.1234567Z ##[group]Run cargo test\n\
              2026-12-10T12:00:00.2234567Z cargo test --all\n\
              2026-12-10T12:00:09.1234567Z ##[error]Process completed with exit code 101.\n";
    assert_eq!(class("job.txt", ci), (Log, Some(LogKind::Ci)));
    let junit = "<?xml version=\"1.0\"?>\n<testsuite name=\"a\" tests=\"1\">\n<testcase name=\"t\"/>\n</testsuite>\n";
    assert_eq!(class("TEST-a.xml", junit), (Log, Some(LogKind::JunitXml)));
    let bugreport = "========================================================\n\
                     == dumpstate: 2026-12-10 12:00:00\n\
                     ========================================================\n";
    assert_eq!(
        class("bugreport-x.txt", bugreport),
        (Log, Some(LogKind::Bugreport))
    );

    let py = "import os\nimport sys\n\ndef main():\n    print(os.getcwd())\n\nif __name__ == '__main__':\n    main()\n";
    assert_eq!(class("collect.py", py).0, Script);
    assert_eq!(class("run", "#!/bin/sh\nset -e\necho hi\n").0, Script);
    let md = "# Title\n\n- one\n- two\n- three\n\n```\ncode\n```\n";
    assert_eq!(class("README.md", md).0, Document);
    let prop = "a.b.c = 1\na.b.d = 2\nx.y = true\nz = 3\nw.v = false\n";
    assert_eq!(class("config.prop", prop).0, Document);
    assert_eq!(class("shot.png", "anything").0, Binary);
    let garbage: String = (0..400u32)
        .map(|i| char::from_u32(i % 31 + 1).unwrap())
        .collect();
    assert_eq!(class("blob.bin2", &garbage).0, Binary);
    // A Python traceback inside a timestamped log stays a log.
    let tb = "2026-12-10 12:00:00,001 ERROR boom\nTraceback (most recent call last):\n  \
              File \"a.py\", line 3, in <module>\n2026-12-10 12:00:00,002 INFO next\n\
              2026-12-10 12:00:00,003 INFO next\n";
    assert_eq!(class("app.log", tb).0, Log);
}

fn write(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

fn logcat_lines(n: usize, tag: &str, extra: &str) -> String {
    (0..n)
        .map(|i| {
            format!(
                "12-10 12:{:02}:{:02}.{:03}  1000  1100 I {tag}: step {} done{extra}\n",
                (i / 60) % 60,
                i % 60,
                i % 1000,
                i % 7
            )
        })
        .collect()
}

fn open(good: &Path, bad: &Path) -> Analysis {
    Analysis::open(
        vec![Input::Path(good.to_path_buf())],
        Input::Path(bad.to_path_buf()),
        &AnalysisOptions::default(),
    )
    .unwrap()
}

#[test]
fn identical_inputs_are_reported_and_single_file_mode_is_available() {
    let d = tempfile::tempdir().unwrap();
    let mut text = logcat_lines(300, "Svc", "");
    text.push_str("12-10 12:59:59.000  1000  1100 E Svc: fatal: disk full\n");
    let g = write(d.path(), "a.log", &text);
    let b = write(d.path(), "b.log", &text);
    let an = open(&g, &b);
    let (s, rep) = an.diff_with_report(&DiffConfig::default());
    assert_eq!(rep.verdict, Verdict::NotComparable);
    assert!(rep.reasons.iter().any(|r| r.code == "identical"));
    // Nothing differs: the diff says so (no invented differences).
    assert_eq!(rep.mode, CompareMode::Pairwise);
    assert!(s.items.is_empty());
    // On request, single-file mode points at the bad log's own failure.
    let s = an.diff_single_file(&DiffConfig::default());
    let top = s.items[0].template.first_bad_entry.unwrap();
    assert!(
        read_entry_text(an.bad(), top)
            .unwrap()
            .contains("disk full")
    );
}

#[test]
fn length_gap_and_kind_mismatch_are_not_comparable() {
    let d = tempfile::tempdir().unwrap();
    // 12 lines, mostly other messages, vs 2,894 lines: not comparable.
    let mut short = logcat_lines(2, "Svc", "");
    for i in 0..10 {
        short.push_str(&format!(
            "12-10 12:00:{i:02}.000  1000  1100 I Boot{i}: stage {i} unique{i} text\n"
        ));
    }
    let g = write(d.path(), "g.log", &short);
    let b = write(d.path(), "b.log", &logcat_lines(2894, "Svc", ""));
    let rep = open(&g, &b).comparability().clone();
    assert_eq!(rep.verdict, Verdict::NotComparable);
    assert!(
        rep.reasons.iter().any(|r| r.code == "length_gap"),
        "{rep:?}"
    );
    // A short run whose lines all occur in the long one stopped early:
    // partially comparable, classic diff.
    let g = write(d.path(), "g2.log", &logcat_lines(2894, "Svc", ""));
    let b = write(d.path(), "b2.log", &logcat_lines(12, "Svc", ""));
    let rep = open(&g, &b).comparability().clone();
    assert_eq!(rep.verdict, Verdict::Partial, "{rep:?}");
    assert_eq!(rep.mode, CompareMode::Pairwise);

    let dmesg: String = (0..300)
        .map(|i| format!("[{:5}.{:06}] usb 1-1: new device {}\n", i, i * 7, i % 5))
        .collect();
    let g = write(d.path(), "dmesg.txt", &dmesg);
    let b = write(d.path(), "logcat.txt", &logcat_lines(300, "Svc", ""));
    let rep = open(&g, &b).comparability().clone();
    assert_eq!(rep.verdict, Verdict::NotComparable);
    assert_eq!(rep.mode, CompareMode::SingleFile);
    assert!(
        rep.reasons.iter().any(|r| r.code == "kind_mismatch"),
        "{rep:?}"
    );
}

#[test]
fn non_log_inputs_are_reported() {
    let d = tempfile::tempdir().unwrap();
    let py = "import os\n\ndef f():\n    return 1\n\nclass A:\n    pass\n\nif __name__ == '__main__':\n    f()\n";
    let g = write(d.path(), "collect.py", py);
    let b = write(d.path(), "b.log", &logcat_lines(50, "Svc", ""));
    let rep = open(&g, &b).comparability().clone();
    assert_eq!(rep.verdict, Verdict::NotComparable);
    assert!(rep.reasons.iter().any(|r| r.code == "good_not_log"));

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend((0..2000u32).map(|x| (x % 256) as u8));
    let b = d.path().join("shot.png");
    std::fs::write(&b, png).unwrap();
    let g = write(d.path(), "g.log", &logcat_lines(50, "Svc", ""));
    let rep = open(&g, &b).comparability().clone();
    assert_eq!(rep.verdict, Verdict::NotComparable);
    assert!(
        rep.reasons.iter().any(|r| r.code == "bad_not_log"),
        "{rep:?}"
    );
}

#[test]
fn comparable_single_files_keep_the_classic_diff() {
    let d = tempfile::tempdir().unwrap();
    let g = write(d.path(), "g.log", &logcat_lines(400, "Svc", ""));
    let mut bad = logcat_lines(400, "Svc", "");
    bad.push_str("12-10 12:59:59.000  1000  1100 E Svc: connect failed: ECONNREFUSED\n");
    let b = write(d.path(), "b.log", &bad);
    let an = open(&g, &b);
    let cfg = DiffConfig::default();
    let (s, rep) = an.diff_with_report(&cfg);
    assert_eq!(rep.verdict, Verdict::Comparable);
    assert_eq!(rep.mode, CompareMode::Pairwise);
    let classic = diff_engine::diff(an.good(), an.bad(), an.drain(), &cfg);
    assert_eq!(
        serde_json::to_value(&s.items).unwrap(),
        serde_json::to_value(&classic.items).unwrap()
    );
    assert_eq!(
        s.first_divergence_bad_entry,
        classic.first_divergence_bad_entry
    );
}

#[test]
fn qualcomm_vs_mediatek_trees_pair_by_stream_and_find_the_fault() {
    let d = tempfile::tempdir().unwrap();
    let (good, bad) = platform_bundles::write_pair(d.path(), 3 << 20, 256 << 10);
    assert!(
        good.log_files >= 8 && bad.log_files >= 8,
        "{} {}",
        good.log_files,
        bad.log_files
    );
    let an = open(&good.root, &bad.root);
    let (s, rep) = an.diff_per_stream(&DiffConfig::default());
    assert_eq!(rep.mode, CompareMode::PerStream, "{rep:#?}");
    assert_ne!(rep.verdict, Verdict::NotComparable);

    // Not logs: listed as skipped with a reason.
    let skipped = |name: &str| {
        rep.skipped
            .iter()
            .find(|s| s.rel_path.ends_with(name))
            .map(|s| s.reason.clone())
    };
    assert_eq!(skipped("screen.png").as_deref(), Some("binary_extension"));
    assert_eq!(skipped(".muxz").as_deref(), Some("binary_content"));
    assert_eq!(skipped("pull_logs.py").as_deref(), Some("script"));
    assert_eq!(skipped("README.md").as_deref(), Some("document"));
    assert_eq!(skipped("mtklog-config.prop").as_deref(), Some("document"));

    // Streams: every MTK buffer pairs with its Qualcomm counterpart, all
    // shards of a buffer in one stream; the AEE report stands alone.
    let stream_of = |bad_prefix: &str| {
        rep.streams
            .iter()
            .find(|st| {
                st.bad_members
                    .iter()
                    .any(|m| m.rsplit('/').next().unwrap().starts_with(bad_prefix))
            })
            .unwrap_or_else(|| panic!("no stream for {bad_prefix}: {rep:#?}"))
    };
    for (b, g) in [
        ("main_log_", "logcat_main_"),
        ("radio_log_", "logcat_radio_"),
        ("sys_log_", "logcat_system_"),
        ("kernel_log_", "dmesg_"),
    ] {
        let st = stream_of(b);
        assert!(st.verdict.is_some(), "{b} unpaired: {st:#?}");
        assert!(
            st.bad_members
                .iter()
                .all(|m| m.rsplit('/').next().unwrap().starts_with(b)),
            "{b}: {:?}",
            st.bad_members
        );
        assert!(
            !st.good_members.is_empty()
                && st.good_members.iter().all(|m| m
                    .rel_path
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .starts_with(g)),
            "{b} paired with {:?}",
            st.good_members
        );
    }
    let aee = stream_of("__exp_main");
    assert_eq!(aee.verdict, None);
    assert_eq!(aee.mode, CompareMode::SingleFile);

    // The fault is near the top of the merged ranking, and line numbers
    // point into the right member.
    let rank = |needle: &str| {
        s.items.iter().position(|it| {
            it.template
                .first_bad_entry
                .and_then(|e| read_entry_text(an.bad(), e).ok())
                .is_some_and(|t| t.contains(needle))
        })
    };
    let r_main = rank(FAULT_MAIN).expect("ETIMEDOUT reported");
    let r_crash = rank(FAULT_CRASH).expect("crash reported");
    assert!(r_main < 5, "ETIMEDOUT at rank {r_main}");
    assert!(r_crash < 10, "crash at rank {r_crash}");
    let e = s.items[r_main].template.first_bad_entry.unwrap();
    let (m, _) = an.bad().meta.member_for_line(an.bad().line_no(e)).unwrap();
    assert!(m.rel_path.contains("main_log_"), "{}", m.rel_path);
    // Vendor-only noise is not a top clue.
    for it in s.items.iter().take(3) {
        let t = read_entry_text(an.bad(), it.template.first_bad_entry.unwrap()).unwrap();
        assert!(!t.contains("MtkPowerHal") && !t.contains("AEE_AED"), "{t}");
    }
    assert!(!s.member_pairs.is_empty());

    // Default: the bundle is ranked as a whole, the stream pairing is
    // still reported, and the faults are still near the top.
    let (w, wrep) = an.diff_with_report(&DiffConfig::default());
    assert_eq!(wrep.mode, CompareMode::Pairwise);
    assert_eq!(wrep.streams.len(), rep.streams.len());
    assert_eq!(wrep.skipped.len(), rep.skipped.len());
    let wrank = |needle: &str| {
        w.items.iter().position(|it| {
            it.template
                .first_bad_entry
                .and_then(|e| read_entry_text(an.bad(), e).ok())
                .is_some_and(|t| t.contains(needle))
        })
    };
    assert!(wrank(FAULT_MAIN).expect("ETIMEDOUT reported") < 5);
    assert!(wrank(FAULT_CRASH).expect("crash reported") < 10);
}

/// Generate a large pair for manual measurement:
/// `LOGVEER_GEN_DIR=/path LOGVEER_GEN_MB=1024 cargo test --release -p logveer-core
///  --test comparability_pairing -- --ignored gen_large --nocapture`
#[test]
#[ignore]
fn gen_large_platform_bundles() {
    let dir = std::env::var("LOGVEER_GEN_DIR").expect("LOGVEER_GEN_DIR");
    let mb: u64 = std::env::var("LOGVEER_GEN_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024);
    let shard_mb: u64 = std::env::var("LOGVEER_GEN_SHARD_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    let (g, b) = platform_bundles::write_pair(Path::new(&dir), mb << 20, shard_mb << 20);
    println!(
        "good: {} log files, {} MB; bad: {} log files, {} MB",
        g.log_files,
        g.bytes >> 20,
        b.log_files,
        b.bytes >> 20
    );
}

#[test]
fn diff_in_ranges_over_full_ranges_equals_diff() {
    let d = tempfile::tempdir().unwrap();
    let g1 = write(d.path(), "g1.log", &logcat_lines(500, "Svc", ""));
    let g2 = write(d.path(), "g2.log", &logcat_lines(450, "Svc", ""));
    let mut bad = logcat_lines(480, "Svc", "");
    bad.push_str("12-10 12:59:59.000  1000  1100 E Svc: connect failed: ECONNREFUSED\n");
    bad.push_str("12-10 12:59:59.500  1000  1100 F Svc: FATAL EXCEPTION: main\n");
    let b = write(d.path(), "b.log", &bad);
    let an = Analysis::open(
        vec![Input::Path(g1), Input::Path(g2)],
        Input::Path(b),
        &AnalysisOptions::default(),
    )
    .unwrap();
    let cfg = DiffConfig::default();
    let full = diff_engine::diff(an.good(), an.bad(), an.drain(), &cfg);
    let ranges: Vec<(usize, usize)> = an
        .good()
        .iter()
        .map(|g| (0, g.entry_templates.len()))
        .collect();
    let ranged = diff_engine::diff_in_ranges(
        an.good(),
        &ranges,
        an.bad(),
        (0, an.bad().entry_templates.len()),
        an.drain(),
        &cfg,
    );
    assert_eq!(
        serde_json::to_string(&full).unwrap(),
        serde_json::to_string(&ranged).unwrap()
    );
}

fn zip_bytes(members: &[(&str, String)]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in members {
        w.start_file(*name, opts).unwrap();
        w.write_all(data.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn ci_lines(job: &str, n: usize, fail: bool) -> String {
    let mut s: String = (0..n)
        .map(|i| {
            format!(
                "2026-12-10T12:{:02}:{:02}.1234567Z [{job}] compiling unit {} of {n}\n",
                (i / 60) % 60,
                i % 60,
                i % 9
            )
        })
        .collect();
    if fail {
        s.push_str("2026-12-10T12:59:58.1234567Z error: linker `cc` not found\n");
        s.push_str("2026-12-10T12:59:59.1234567Z ##[error]Process completed with exit code 1.\n");
    }
    s
}

/// Per-stream mode must not reorder bundle members: reported line numbers
/// are those of the archive's member order, which users and old reports see.
/// Here the `build` stream (`1_build`, `3_build`) is split by `2_test`.
#[test]
fn per_stream_mode_keeps_member_order_line_numbers() {
    let d = tempfile::tempdir().unwrap();
    let mk = |fail: bool| {
        vec![
            ("1_build.txt", ci_lines("build", 120, false)),
            ("2_test.txt", ci_lines("test", 90, false)),
            ("3_build.txt", ci_lines("build", 110, fail)),
        ]
    };
    let (good_m, bad_m) = (mk(false), mk(true));
    let good = d.path().join("good.zip");
    let bad = d.path().join("bad.zip");
    std::fs::write(&good, zip_bytes(&good_m)).unwrap();
    std::fs::write(&bad, zip_bytes(&bad_m)).unwrap();
    let an = open(&good, &bad);
    let (s, rep) = an.diff_per_stream(&DiffConfig::default());
    assert_eq!(rep.mode, CompareMode::PerStream);
    let order: Vec<&str> = an
        .bad()
        .meta
        .members
        .iter()
        .map(|m| m.rel_path.as_str())
        .collect();
    assert_eq!(order, ["1_build.txt", "2_test.txt", "3_build.txt"]);

    // The line at a reported number, read straight from the member contents.
    let text_at =
        |f: &logveer_core::models::IndexedLogFile, src: &[(&str, String)], line: usize| {
            let (m, local) = f.meta.member_for_line(line).unwrap();
            let body = &src.iter().find(|(n, _)| *n == m.rel_path).unwrap().1;
            body.lines().nth(local - 1).unwrap().to_owned()
        };
    assert!(!s.items.is_empty());
    let mut saw_error = false;
    for it in &s.items {
        if let Some(e) = it.template.first_bad_entry {
            let line = an.bad().line_no(e);
            let want = text_at(an.bad(), &bad_m, line);
            assert_eq!(read_entry_text(an.bad(), e).unwrap().trim_end(), want);
            saw_error |= want.contains("exit code 1");
        }
        if let Some((f, e)) = it.template.first_good_entry {
            let g = &an.good()[f];
            let want = text_at(g, &good_m, g.line_no(e));
            assert_eq!(read_entry_text(g, e).unwrap().trim_end(), want);
        }
    }
    assert!(saw_error, "the failure line is reported");
    // The error sits in the third member, after both earlier members.
    let err = s
        .items
        .iter()
        .find_map(|it| {
            let e = it.template.first_bad_entry?;
            read_entry_text(an.bad(), e)
                .unwrap()
                .contains("exit code 1")
                .then(|| an.bad().line_no(e))
        })
        .unwrap();
    assert_eq!(err, 120 + 90 + 112);
}
