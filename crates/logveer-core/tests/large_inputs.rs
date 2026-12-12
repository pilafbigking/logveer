//! Large inputs: the sparse entry reader, the per-app filter streaming in
//! blocks over files bigger than one block, clear errors for truncated
//! archives, and an ignored perf run on real 300 MB - 2 GB pairs.

use logveer_core::analysis::{Analysis, AnalysisOptions, EntryFilter, FileRef, Input};
use logveer_core::bundle;
use logveer_core::diff_engine::DiffConfig;
use logveer_core::drain::{Drain, DrainConfig};
use logveer_core::indexer::{self, EntryReader, IndexOptions};
use std::io::Write;
use std::path::PathBuf;

fn logcat(t: u64, pid: u32, tag: &str, msg: &str) -> String {
    format!(
        "12-05 10:{:02}:{:02}.{:03}  {pid:5}  {pid:5} I {tag}: {msg}\n",
        (t / 60_000) % 60,
        (t / 1000) % 60,
        t % 1000
    )
}

fn write_tmp(dir: &tempfile::TempDir, name: &str, body: &[u8]) -> PathBuf {
    let p = dir.path().join(name);
    std::fs::File::create(&p).unwrap().write_all(body).unwrap();
    p
}

#[test]
fn entry_reader_matches_read_entry_text_in_any_order() {
    let mut s = String::new();
    for i in 0..4000u64 {
        s.push_str(&logcat(
            i,
            100 + (i % 7) as u32,
            "Tag",
            &format!("event {i}"),
        ));
        if i % 97 == 0 {
            s.push_str("java.lang.IllegalStateException: boom\n\tat a.B.c(B.java:1)\n");
        }
        if i == 2500 {
            // One entry larger than the reader's 256 KiB window.
            let long = "x".repeat(300 << 10);
            s.push_str(&logcat(i, 5, "Big", &long));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_tmp(&dir, "a.log", s.as_bytes());
    let mut drain = Drain::new(DrainConfig::default());
    let on_disk = indexer::index_path(&path, &IndexOptions::default(), &mut drain).unwrap();
    let in_mem =
        indexer::index_bytes("m", s.into_bytes(), &IndexOptions::default(), &mut drain).unwrap();
    for f in [&on_disk, &in_mem] {
        let n = f.entry_offsets.len();
        assert!(n > 4000);
        let expect: Vec<String> = (0..n)
            .map(|i| indexer::read_entry_text(f, i).unwrap())
            .collect();
        let mut r = EntryReader::new(f);
        for (i, e) in expect.iter().enumerate() {
            assert_eq!(&r.text(i).unwrap(), e, "forward {i}");
        }
        let mut r = EntryReader::new(f);
        for i in (0..n).rev() {
            assert_eq!(r.text(i).unwrap(), expect[i], "backward {i}");
        }
        let mut r = EntryReader::new(f);
        for i in (0..n).step_by(13).chain((0..n).step_by(331)) {
            assert_eq!(r.text(i).unwrap(), expect[i], "strided {i}");
        }
        assert!(EntryReader::new(f).text(n).is_err());
    }
}

/// A whole-device log of `n` lines: the app (pid `app`) logs every 50th
/// line, noise otherwise; the app's `Start proc` line comes last, after
/// several 64 Ki-entry blocks, so its pid is only known at the end.
fn device_log(n: u64, app: u32, fail_at: Option<u64>) -> String {
    let mut s = String::new();
    for i in 0..n {
        if i % 50 == 0 {
            s.push_str(&logcat(i, app, "AppNet", &format!("step {} sent", i / 50)));
        } else {
            s.push_str(&logcat(
                i,
                700 + (i % 11) as u32,
                "Noise",
                &format!("tick {}", i % 13),
            ));
        }
        if fail_at == Some(i) {
            s.push_str(&logcat(
                i,
                app,
                "AppNet",
                "load failed: ERR_CONNECTION_RESET",
            ));
        }
    }
    s.push_str(&logcat(
        n,
        1000,
        "ActivityManager",
        &format!("Start proc {app}:com.example.app/u0a1 for activity"),
    ));
    s
}

#[test]
fn app_filter_streams_across_blocks_with_original_line_numbers() {
    let n = 200_000;
    let dir = tempfile::tempdir().unwrap();
    let good = write_tmp(&dir, "good.log", device_log(n, 2000, None).as_bytes());
    let bad = write_tmp(
        &dir,
        "bad.log",
        device_log(n, 3000, Some(150_000)).as_bytes(),
    );
    let opts = AnalysisOptions {
        filter: EntryFilter {
            apps: vec!["com.example.app".into()],
            ..Default::default()
        },
        ..AnalysisOptions::default()
    };
    let a = Analysis::open(vec![Input::Path(good)], Input::Path(bad), &opts).unwrap();
    let st = a.filter_stats();
    assert_eq!(st[0].pids, vec![2000]);
    assert_eq!(st[1].pids, vec![3000]);
    // n / 50 app steps + the Start proc line (+ the failure in bad).
    assert_eq!(st[0].kept_entries, (n / 50 + 1) as usize);
    assert_eq!(st[1].kept_entries, (n / 50 + 2) as usize);
    let s = a.diff(&DiffConfig::default());
    let it = s
        .items
        .iter()
        .find(|i| i.template.pattern.contains("ERR_CONNECTION_RESET"))
        .expect("fault found");
    let e = it.template.first_bad_entry.unwrap();
    // Line 150,001 is step 3000; the failure line follows it.
    assert_eq!(a.bad().entry_raw_line_no[e], 150_002);
    let page = a.lines_page(FileRef::Bad, e, 1, None).unwrap();
    assert!(page[0].text.contains("ERR_CONNECTION_RESET"));
    // An app line from the first block keeps its own line number too.
    let page = a.lines_page(FileRef::Bad, 1, 1, None).unwrap();
    assert_eq!(page[0].line_no, 51);
    assert!(page[0].text.contains("step 1 sent"));
}

#[test]
fn truncated_or_corrupt_archives_name_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = String::new();
    for i in 0..20_000u64 {
        text.push_str(&logcat(
            i,
            42,
            "Tag",
            &format!("event {i} value {}", i * 7919 % 1000),
        ));
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(text.as_bytes()).unwrap();
    let gz = gz.finish().unwrap();
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file(
        "main.log",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    w.write_all(text.as_bytes()).unwrap();
    let zip = w.finish().unwrap().into_inner();

    let mut flipped = gz.clone();
    let mid = flipped.len() / 2;
    flipped[mid..mid + 8].copy_from_slice(&[0xff; 8]);
    let cases = [
        ("cut.log.gz", gz[..gz.len() / 2].to_vec(), "gzip -t"),
        ("flip.log.gz", flipped, "gzip -t"),
        ("cut.zip", zip[..zip.len() / 2].to_vec(), "unzip -t"),
    ];
    for (name, bytes, tool) in cases {
        let p = write_tmp(&dir, name, &bytes);
        let err = bundle::prepare_path(&p).unwrap_err().to_string();
        assert!(err.contains(name), "{err}");
        assert!(err.contains("truncated or corrupt"), "{err}");
        assert!(err.contains(tool), "{err}");
    }
    let err = bundle::prepare_path(&dir.path().join("missing.log"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("missing.log"), "{err}");
    // Intact copies still open.
    let ok = write_tmp(&dir, "ok.log.gz", &gz);
    assert!(bundle::prepare_path(&ok).is_ok());
}

/// Perf run on a real pair: `LOGVEER_LARGE_PAIR=<dir with good.log(.gz) and
/// bad.log(.gz)> cargo test --release -p logveer-core --test large_inputs
/// -- --ignored --nocapture`. Prints the time of each stage; numbers and
/// method in bench/README.md ("大文件稳健性").
#[test]
#[ignore]
fn large_pair_perf() {
    let Ok(dir) = std::env::var("LOGVEER_LARGE_PAIR") else {
        eprintln!("LOGVEER_LARGE_PAIR not set; skipping");
        return;
    };
    let pick = |stem: &str| {
        let d = PathBuf::from(&dir);
        [format!("{stem}.log"), format!("{stem}.log.gz")]
            .into_iter()
            .map(|n| d.join(n))
            .find(|p| p.exists())
            .unwrap_or_else(|| panic!("{stem}.log(.gz) not found in {dir}"))
    };
    let t = std::time::Instant::now();
    let staged = Analysis::start(
        vec![Input::Path(pick("good"))],
        Input::Path(pick("bad")),
        &AnalysisOptions::default(),
    )
    .unwrap();
    let lines_ms = t.elapsed().as_millis();
    let a = staged.wait().unwrap();
    let open_ms = t.elapsed().as_millis();
    let diff = a.diff(&DiffConfig::default());
    let diff_ms = t.elapsed().as_millis();
    let app = a.suggest_app().unwrap();
    let app_ms = t.elapsed().as_millis();
    let pack = logveer_core::clues::build(&a, &diff, &Default::default()).unwrap();
    let clues_ms = t.elapsed().as_millis();
    eprintln!(
        "lines {lines_ms} ms, open {open_ms} ms, diff {diff_ms} ms, suggest_app {app_ms} ms \
         ({app:?}), clues {clues_ms} ms: {} entries, {} differences, {} regions",
        a.bad().entry_offsets.len(),
        diff.items.len(),
        pack.regions.len()
    );
}
