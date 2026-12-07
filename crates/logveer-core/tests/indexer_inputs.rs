//! Indexer integration tests: input containers and encodings.

use logveer_core::indexer::{
    IndexOptions, index_bytes, index_path, read_entry_message, read_entry_text,
};
use logveer_core::models::{IndexedLogFile, LogSource};
use logveer_core::testutil::ExactAssigner;
use std::io::Write;
use std::time::Instant;

const SAMPLE: &str = "\
2024-12-05 10:00:00.100 INFO [net] connect id=1
2024-12-05 10:00:00.200 ERROR [net] failed
java.lang.IllegalStateException: boom
\tat com.example.Net.open(Net.java:12)
\tat com.example.Main.main(Main.java:3)
2024-12-05 10:00:01.000 INFO [net] connect id=2
";

fn messages(f: &IndexedLogFile) -> Vec<String> {
    (0..f.meta.total_entries)
        .map(|i| read_entry_message(f, i).unwrap())
        .collect()
}

fn check_sample(f: &IndexedLogFile) {
    assert_eq!(f.meta.total_entries, 3, "{:?}", messages(f));
    assert_eq!(f.meta.total_raw_lines, 6);
    assert_eq!(f.entry_raw_line_no, vec![1, 2, 6]);
    assert!(read_entry_text(f, 1).unwrap().contains("Main.java:3"));
    assert_eq!(f.entry_templates[0], f.entry_templates[2]);
    assert!(f.meta.start_timestamp_ms.unwrap() < f.meta.end_timestamp_ms.unwrap());
}

/// Plain files are read lazily by offset, so the directory must outlive the
/// index; it is leaked into the OS temp dir for the test's lifetime.
fn index_file(bytes: &[u8], name: &str) -> IndexedLogFile {
    let dir = tempfile::tempdir().unwrap().keep();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    let mut a = ExactAssigner::default();
    index_path(&p, &IndexOptions::default(), &mut a).unwrap()
}

#[test]
fn plain_file() {
    let f = index_file(SAMPLE.as_bytes(), "a.log");
    assert!(matches!(f.source, LogSource::File(_)));
    check_sample(&f);
}

#[test]
fn gzip_detected_by_magic_not_extension() {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(SAMPLE.as_bytes()).unwrap();
    let gz = enc.finish().unwrap();
    check_sample(&index_file(&gz, "renamed.txt"));
}

#[test]
fn zip_picks_largest_member() {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        z.start_file("small.txt", o).unwrap();
        z.write_all(b"tiny\n").unwrap();
        z.start_file("logs/app.log", o).unwrap();
        z.write_all(SAMPLE.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    let f = index_file(&buf.into_inner(), "bundle.zip");
    assert_eq!(f.meta.container_kind, "zip");
    assert_eq!(f.meta.members.len(), 2);
    assert_eq!(f.meta.total_raw_lines, 7);
    assert_eq!(f.meta.total_entries, 4);
}

#[test]
fn crlf_ansi_and_no_trailing_newline() {
    let text = SAMPLE
        .trim_end()
        .replace('\n', "\r\n")
        .replace("ERROR", "\x1b[31mERROR\x1b[0m");
    let f = index_file(text.as_bytes(), "crlf.log");
    check_sample(&f);
    let all: String = messages(&f).concat();
    assert!(!all.contains('\r') && !all.contains('\x1b'));
}

#[test]
fn non_utf8_is_lossy_not_fatal() {
    let mut bytes = b"2024-12-05 10:00:00.000 INFO caf\xe9 ok\n".to_vec();
    bytes.extend_from_slice(b"2024-12-05 10:00:00.001 INFO \xff\xfe next\n");
    let f = index_file(&bytes, "latin1.log");
    assert_eq!(f.meta.total_entries, 2);
    assert!(read_entry_message(&f, 0).unwrap().contains("ok"));
}

#[test]
fn empty_inputs() {
    let f = index_file(b"", "empty.log");
    assert_eq!(f.meta.total_entries, 0);
    assert_eq!(f.meta.start_timestamp_ms, None);
    let mut a = ExactAssigner::default();
    let g = index_bytes("paste", Vec::new(), &IndexOptions::default(), &mut a).unwrap();
    assert_eq!(g.meta.total_entries, 0);
}

#[test]
fn clipboard_bytes_match_file() {
    let mut a = ExactAssigner::default();
    let g = index_bytes(
        "paste",
        SAMPLE.as_bytes().to_vec(),
        &IndexOptions::default(),
        &mut a,
    )
    .unwrap();
    check_sample(&g);
}

/// 200 MB logcat-style file. `cargo test --release -p logveer-core --test
/// indexer_inputs -- --ignored --nocapture`
#[test]
#[ignore]
fn perf_index_200mb_logcat() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("big.log");
    {
        let mut w = std::io::BufWriter::new(std::fs::File::create(&p).unwrap());
        let tags = [
            "ActivityManager",
            "WifiStateMachine",
            "RIL",
            "NetworkMonitor",
            "AudioFlinger",
        ];
        let mut i: u64 = 0;
        let mut written = 0usize;
        while written < 200 * 1024 * 1024 {
            let ms = i * 7;
            let line = format!(
                "12-05 {:02}:{:02}:{:02}.{:03}  {:5} {:5} I {}: event seq={} rssi=-{} state=CONNECTED latency={}ms\n",
                (ms / 3_600_000) % 24,
                (ms / 60_000) % 60,
                (ms / 1000) % 60,
                ms % 1000,
                1000 + i % 50,
                2000 + i % 300,
                tags[(i % 5) as usize],
                i,
                40 + i % 50,
                i % 900
            );
            written += line.len();
            w.write_all(line.as_bytes()).unwrap();
            i += 1;
        }
    }
    let size = std::fs::metadata(&p).unwrap().len();
    let mut a = ExactAssigner::default();
    let t = Instant::now();
    let f = index_path(&p, &IndexOptions::default(), &mut a).unwrap();
    let el = t.elapsed();
    // offsets 16 + line 4 + timestamp 8 + template 4 + tag id 4 + index 4
    let index_bytes_est = f.entry_offsets.len() * 40;
    println!(
        "size={:.1} MB entries={} index={:.2?} ({:.0} MB/s) index_vectors~{:.0} MB",
        size as f64 / 1048576.0,
        f.meta.total_entries,
        el,
        size as f64 / 1048576.0 / el.as_secs_f64(),
        index_bytes_est as f64 / 1048576.0
    );
}
