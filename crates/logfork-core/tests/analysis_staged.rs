//! `Analysis::start`: lines readable at once, and the finished analysis is
//! the one `Analysis::open` builds.

use logfork_core::analysis::{Analysis, AnalysisOptions, EntryFilter, FileRef, Input};
use logfork_core::diff_engine::DiffConfig;
use logfork_core::indexer;
use logfork_core::models::{DiffSummary, IndexedLogFile};
use logfork_core::synth::{SynthSpec, generate};
use std::io::Write;
use std::path::{Path, PathBuf};

fn write(dir: &Path, name: &str, spec: &SynthSpec) -> PathBuf {
    let p = dir.join(name);
    let mut f = std::io::BufWriter::new(std::fs::File::create(&p).unwrap());
    generate(spec, &mut f).unwrap();
    p
}

fn gzip(src: &Path) -> PathBuf {
    let dst = src.with_extension("log.gz");
    let mut e = flate2::write::GzEncoder::new(
        std::fs::File::create(&dst).unwrap(),
        flate2::Compression::fast(),
    );
    e.write_all(&std::fs::read(src).unwrap()).unwrap();
    e.finish().unwrap();
    dst
}

fn same_file(a: &IndexedLogFile, b: &IndexedLogFile) {
    assert_eq!(a.meta.total_entries, b.meta.total_entries);
    assert_eq!(a.meta.total_raw_lines, b.meta.total_raw_lines);
    assert_eq!(a.entry_offsets, b.entry_offsets);
    assert_eq!(a.entry_raw_line_no, b.entry_raw_line_no);
    assert_eq!(a.entry_templates, b.entry_templates);
    assert_eq!(a.entry_timestamps, b.entry_timestamps);
    assert_eq!(a.entry_modules, b.entry_modules);
    assert_eq!(a.template_index, b.template_index);
}

fn json(mut s: DiffSummary) -> String {
    s.elapsed_ms = 0;
    format!("{s:?}")
}

fn check(paths: &[PathBuf], opts: &AnalysisOptions) {
    let inputs = || {
        let mut v: Vec<Input> = paths.iter().cloned().map(Input::Path).collect();
        let bad = v.pop().unwrap();
        (v, bad)
    };
    let (g, b) = inputs();
    let direct = Analysis::open(g, b, opts).unwrap();
    let (g, b) = inputs();
    let staged = Analysis::start(g, b, opts).unwrap();

    // Lines are there before the analysis is waited for, and match the
    // full index line for line.
    let refs: Vec<FileRef> = (0..staged.n_good())
        .map(FileRef::Good)
        .chain([FileRef::Bad])
        .collect();
    let lines: Vec<Vec<String>> = refs
        .iter()
        .map(|&r| {
            let ix = staged.lines(r).unwrap();
            ix.read_lines(1, usize::MAX).unwrap()
        })
        .collect();
    assert!(staged.lines(FileRef::Good(9)).is_err());

    let a = staged.wait().unwrap();
    for (k, &r) in refs.iter().enumerate() {
        let f = a.file(r).unwrap();
        let d = direct.file(r).unwrap();
        same_file(f, d);
        if opts.filter.is_empty() {
            assert_eq!(lines[k].len(), f.meta.total_raw_lines);
        }
        // Every entry's text is its lines, as the line index reads them.
        for i in (0..f.meta.total_entries).step_by(97) {
            let text = indexer::read_entry_text(f, i).unwrap();
            let n = text.split('\n').count();
            let at = f.line_no(i) - 1;
            assert_eq!(text, lines[k][at..at + n].join("\n"), "entry {i}");
        }
    }
    assert_eq!(
        json(a.diff(&DiffConfig::default())),
        json(direct.diff(&DiffConfig::default()))
    );
}

#[test]
fn staged_matches_open_on_plain_and_gzip_files() {
    let dir = tempfile::tempdir().unwrap();
    let g0 = write(dir.path(), "g0.log", &SynthSpec::good(1, 600_000));
    let g1 = write(dir.path(), "g1.log", &SynthSpec::good(2, 500_000));
    let b = write(dir.path(), "b.log", &SynthSpec::bad(3, 700_000));
    check(
        &[g0.clone(), g1.clone(), b.clone()],
        &AnalysisOptions::default(),
    );
    check(&[gzip(&g0), g1, gzip(&b)], &AnalysisOptions::default());
}

#[test]
fn staged_matches_open_with_a_filter() {
    let dir = tempfile::tempdir().unwrap();
    let g = write(dir.path(), "g.log", &SynthSpec::good(4, 300_000));
    let b = write(dir.path(), "b.log", &SynthSpec::bad(5, 300_000));
    let tag = {
        let a = Analysis::open_paths(std::slice::from_ref(&g), &b, &AnalysisOptions::default())
            .unwrap();
        a.bad()
            .entry_modules
            .get(0)
            .expect("synth lines have tags")
            .to_owned()
    };
    let opts = AnalysisOptions {
        filter: EntryFilter {
            tags: vec![tag],
            ..Default::default()
        },
        ..AnalysisOptions::default()
    };
    check(&[g, b], &opts);
}

#[test]
fn progress_reaches_the_total() {
    let dir = tempfile::tempdir().unwrap();
    let g = write(dir.path(), "g.log", &SynthSpec::good(6, 9_000_000));
    let b = gzip(&write(dir.path(), "b.log", &SynthSpec::bad(7, 200_000)));
    let s = Analysis::start(
        vec![Input::Path(g.clone())],
        Input::Path(b),
        &AnalysisOptions::default(),
    )
    .unwrap();
    let (done, total) = s.progress();
    assert!(done <= total);
    assert_eq!(
        total,
        std::fs::metadata(&g).unwrap().len() + s.lines(FileRef::Bad).unwrap().size_bytes()
    );
    while !s.is_ready() {
        std::thread::yield_now();
        assert!(s.progress().0 <= total);
    }
    assert_eq!(s.progress(), (total, total));
    s.wait().unwrap();
}

#[test]
fn errors() {
    let missing = PathBuf::from("/nonexistent/logfork.log");
    assert!(
        Analysis::start(
            vec![],
            Input::Path(missing.clone()),
            &AnalysisOptions::default()
        )
        .is_err()
    );
    assert!(
        Analysis::start(
            vec![Input::Path(missing.clone())],
            Input::Path(missing),
            &AnalysisOptions::default()
        )
        .is_err()
    );
}
