//! Integration tests for `indexer`: plain text on disk, gzip, zip, ANSI,
//! non-UTF-8, CRLF, missing final newline, empty input.

use logveer_core::indexer::{
    IndexOptions, index_bytes, index_path, read_entry_message, read_entry_text, read_entry_texts,
};
use logveer_core::models::{IndexedLogFile, LogSource};
use logveer_core::testutil::ExactAssigner;
use std::io::Write;
use std::path::Path;

const SAMPLE: &str = "\
12-05 10:00:00.100  100  100 I Net: connect 1
12-05 10:00:00.200  100  101 W Net: retry 2
12-05 10:00:00.300  100  100 E AndroidRuntime: java.lang.IllegalStateException: boom
12-05 10:00:00.300  100  100 E AndroidRuntime: \tat com.foo.Main.run(Main.java:10)
12-05 10:00:00.300  100  100 E AndroidRuntime: Caused by: java.io.IOException: closed
12-05 10:00:00.400  100  100 I Net: connect 3
";

fn index_file(path: &Path) -> (IndexedLogFile, ExactAssigner) {
    let mut a = ExactAssigner::default();
    let f = index_path(path, &IndexOptions::default(), &mut a).unwrap();
    (f, a)
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    w.add_directory("logs/", opts).unwrap();
    for (name, data) in members {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Shared expectations for SAMPLE, whatever the container.
fn check_sample(f: &IndexedLogFile) {
    assert_eq!(f.meta.total_raw_lines, 6);
    assert_eq!(f.meta.total_entries, 4);
    assert_eq!(f.entry_raw_line_no, vec![1, 2, 3, 6]);
    assert_eq!(f.entry_offsets.len(), 4);
    assert_eq!(f.entry_modules.get(2), Some("AndroidRuntime"));
    assert_eq!(f.meta.start_timestamp_ms, f.entry_timestamps.get(0));
    assert_eq!(f.meta.end_timestamp_ms, f.entry_timestamps.get(3));
    assert_eq!(
        f.entry_timestamps.get(3).unwrap() - f.entry_timestamps.get(0).unwrap(),
        300
    );
    // "connect 1" and "connect 3" share a template under ExactAssigner.
    assert_eq!(f.entry_templates[0], f.entry_templates[3]);
    assert_eq!(f.template_index[&f.entry_templates[0]], vec![0, 3]);
    let total: usize = f.template_index.values().map(Vec::len).sum();
    assert_eq!(total, 4);
    assert_eq!(
        read_entry_message(f, 2).unwrap(),
        "java.lang.IllegalStateException: boom\n\tat com.foo.Main.run(Main.java:10)\n\
         Caused by: java.io.IOException: closed"
    );
    let text = read_entry_text(f, 2).unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(text.starts_with("12-05 10:00:00.300  100  100 E AndroidRuntime: java.lang"));
    assert_eq!(
        read_entry_text(f, 3).unwrap(),
        "12-05 10:00:00.400  100  100 I Net: connect 3"
    );
}

#[test]
fn plain_file_reads_by_offset() {
    let dir = tempfile::tempdir().unwrap();
    let p = write(dir.path(), "a.log", SAMPLE.as_bytes());
    let (f, _) = index_file(&p);
    assert!(matches!(f.source, LogSource::File(_)));
    assert_eq!(f.meta.size_bytes, SAMPLE.len() as u64);
    assert_eq!(f.meta.path, p.display().to_string());
    check_sample(&f);
    let all = read_entry_texts(&f, 0, 4).unwrap();
    assert_eq!(all[1], "12-05 10:00:00.200  100  101 W Net: retry 2");
}

#[test]
fn gzip_detected_by_magic_not_extension() {
    let dir = tempfile::tempdir().unwrap();
    let p = write(dir.path(), "a.txt", &gzip(SAMPLE.as_bytes()));
    let (f, _) = index_file(&p);
    assert!(matches!(f.source, LogSource::Memory(_)));
    assert_eq!(f.meta.size_bytes, SAMPLE.len() as u64);
    check_sample(&f);
}

#[test]
fn concatenated_gzip_members() {
    let half = SAMPLE.len() / 2;
    let cut = SAMPLE[..half].rfind('\n').unwrap() + 1;
    let mut bytes = gzip(&SAMPLE.as_bytes()[..cut]);
    bytes.extend(gzip(&SAMPLE.as_bytes()[cut..]));
    let dir = tempfile::tempdir().unwrap();
    let (f, _) = index_file(&write(dir.path(), "rot.log.gz", &bytes));
    check_sample(&f);
}

#[test]
fn zip_picks_largest_text_member() {
    let binary = vec![0u8; 50_000];
    let bytes = zip(&[
        ("logs/small.log", b"just one line\n"),
        ("logs/core.bin", &binary),
        ("logs/main.log", SAMPLE.as_bytes()),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let (f, _) = index_file(&write(dir.path(), "bundle.dat", &bytes));
    assert_eq!(f.meta.container_kind, "zip");
    assert_eq!(f.meta.members.len(), 2);
    assert_eq!(f.meta.total_raw_lines, 7);
    assert_eq!(f.meta.total_entries, 5);

    // index_bytes keeps the single-largest-text-member path.
    let mut a = ExactAssigner::default();
    let f = index_bytes("clip", bytes, &IndexOptions::default(), &mut a).unwrap();
    check_sample(&f);
}

#[test]
fn zip_without_text_member_is_unsupported() {
    let bytes = zip(&[("a.bin", &[0u8, 1, 2, 3][..])]);
    let mut a = ExactAssigner::default();
    let err = index_bytes("z", bytes, &IndexOptions::default(), &mut a).unwrap_err();
    assert!(err.to_string().contains("no text member"), "{err}");
}

#[test]
fn corrupt_gzip_is_an_archive_error() {
    let mut bytes = gzip(SAMPLE.as_bytes());
    let n = bytes.len();
    bytes.truncate(n / 2);
    let mut a = ExactAssigner::default();
    let err = index_bytes("g", bytes, &IndexOptions::default(), &mut a).unwrap_err();
    assert!(err.to_string().contains("gzip"), "{err}");
}

#[test]
fn ansi_codes_are_stripped() {
    let colored = "\x1b[32m2024-12-05 10:00:00.000\x1b[0m \x1b[1;34mINFO\x1b[0m [net] up 1\n\
                   2024-12-05 10:00:01.000 INFO [net] up 2\n";
    let dir = tempfile::tempdir().unwrap();
    let (f, a) = index_file(&write(dir.path(), "c.log", colored.as_bytes()));
    assert_eq!(f.meta.total_entries, 2);
    assert_eq!(f.entry_templates[0], f.entry_templates[1]);
    assert_eq!(a.pattern_of(f.entry_templates[0]), Some("up #"));
    assert_eq!(f.entry_modules.get(0), Some("net"));
    assert_eq!(
        read_entry_text(&f, 0).unwrap(),
        "2024-12-05 10:00:00.000 INFO [net] up 1"
    );
    assert_eq!(
        f.entry_timestamps.get(1).unwrap() - f.entry_timestamps.get(0).unwrap(),
        1000
    );
}

#[test]
fn non_utf8_is_lossy() {
    let mut bytes = b"2024-12-05 10:00:00.000 user \xff\xfe name\n".to_vec();
    bytes.extend_from_slice("2024-12-05 10:00:01.000 中文 ok\n".as_bytes());
    bytes.extend_from_slice(b"2024-12-05 10:00:02.000 latin1 caf\xe9\n");
    let dir = tempfile::tempdir().unwrap();
    let (f, _) = index_file(&write(dir.path(), "n.log", &bytes));
    assert_eq!(f.meta.total_entries, 3);
    assert_eq!(
        read_entry_message(&f, 0).unwrap(),
        "user \u{fffd}\u{fffd} name"
    );
    assert_eq!(read_entry_message(&f, 1).unwrap(), "中文 ok");
    assert_eq!(read_entry_message(&f, 2).unwrap(), "latin1 caf\u{fffd}");
}

#[test]
fn crlf_line_endings() {
    let crlf = SAMPLE.replace('\n', "\r\n");
    let dir = tempfile::tempdir().unwrap();
    let (f, _) = index_file(&write(dir.path(), "w.log", crlf.as_bytes()));
    check_sample(&f);
    // Entry lengths exclude the final \r.
    let (off, len) = f.entry_offsets[3];
    assert_eq!(off + len as u64 + 2, crlf.len() as u64);
}

#[test]
fn last_line_without_newline() {
    let text = SAMPLE.trim_end_matches('\n');
    let dir = tempfile::tempdir().unwrap();
    let (f, _) = index_file(&write(dir.path(), "x.log", text.as_bytes()));
    check_sample(&f);
    let (off, len) = f.entry_offsets[3];
    assert_eq!(off + len as u64, text.len() as u64);
}

#[test]
fn empty_inputs() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("e.log", Vec::new()),
        ("e.gz", gzip(b"")),
        ("e.zip", zip(&[("e.log", b"")])),
    ] {
        let (f, _) = index_file(&write(dir.path(), name, &bytes));
        assert_eq!(f.meta.total_entries, 0, "{name}");
        assert_eq!(f.meta.total_raw_lines, 0, "{name}");
        assert_eq!(f.meta.start_timestamp_ms, None);
        assert!(f.template_index.is_empty());
        assert!(read_entry_text(&f, 0).is_err());
    }
}

#[test]
fn blank_lines_only() {
    let mut a = ExactAssigner::default();
    let f = index_bytes("b", b"\n\n\n".to_vec(), &IndexOptions::default(), &mut a).unwrap();
    assert_eq!(f.meta.total_raw_lines, 3);
    assert_eq!(f.meta.total_entries, 1);
    assert_eq!(read_entry_message(&f, 0).unwrap(), "\n\n");
}

#[test]
fn lines_longer_than_read_buffer() {
    // A 9 MiB line crosses the 4 MiB chunk boundary twice.
    let long = "x".repeat(9 << 20);
    let text = format!(
        "2024-12-05 10:00:00.000 a\n2024-12-05 10:00:01.000 {long}\n2024-12-05 10:00:02.000 b"
    );
    let dir = tempfile::tempdir().unwrap();
    let (f, _) = index_file(&write(dir.path(), "l.log", text.as_bytes()));
    assert_eq!(f.meta.total_entries, 3);
    assert_eq!(read_entry_message(&f, 1).unwrap().len(), long.len());
    assert_eq!(read_entry_message(&f, 2).unwrap(), "b");
}

#[test]
fn file_and_memory_give_identical_indexes() {
    // Big enough to need several chunk reads (> 4 MiB).
    let mut text = String::new();
    let mut i = 0u64;
    while text.len() < 9 << 20 {
        text.push_str(&format!(
            "2024-12-05 10:{:02}:{:02}.{:03} INFO [w{}] job {} done\n",
            (i / 60_000) % 60,
            (i / 1000) % 60,
            i % 1000,
            i % 4,
            i
        ));
        if i.is_multiple_of(97) {
            text.push_str("java.lang.Exception: x\n\tat a.B.c(B.java:1)\n");
        }
        i += 1;
    }
    let dir = tempfile::tempdir().unwrap();
    let (ff, _) = index_file(&write(dir.path(), "big.log", text.as_bytes()));
    let mut a = ExactAssigner::default();
    let mf = index_bytes("m", text.into_bytes(), &IndexOptions::default(), &mut a).unwrap();
    assert_eq!(ff.entry_offsets, mf.entry_offsets);
    assert_eq!(ff.entry_raw_line_no, mf.entry_raw_line_no);
    assert_eq!(ff.entry_timestamps, mf.entry_timestamps);
    assert_eq!(ff.entry_modules, mf.entry_modules);
    assert_eq!(ff.meta.total_raw_lines, mf.meta.total_raw_lines);
    assert_eq!(ff.meta.total_entries as u64, i);
    let last = ff.meta.total_entries - 1;
    assert_eq!(
        read_entry_text(&ff, last).unwrap(),
        read_entry_text(&mf, last).unwrap()
    );
}
