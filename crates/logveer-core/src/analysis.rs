//! One analysis session: N good baselines + 1 bad file indexed through one
//! shared Drain, plus the operations the CLI and MCP server need. Owner: wave 2.
//!
//! File numbering: good files are `0..n_good` (in the order given), the bad
//! file is `n_good`. [`FileRef`] converts between the user-facing
//! (side, index) form and that absolute index.

use crate::bugreport;
use crate::bundle::{self, PreparedInput};
use crate::decoder::DecoderRule;
use crate::diff_engine::{self, DiffConfig};
use crate::drain::{Drain, DrainConfig};
use crate::indexer::{self, IndexOptions};
use crate::line_index::LineIndex;
use crate::models::{
    AlignmentAnchor, DiffSummary, EntryRange, IndexedLogFile, LocalDiffResult, RawLineItem,
    SegmentMatch,
};
use crate::segment_matcher::{self, SegmentIndex};
use crate::timestamp;
use crate::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

mod compare;
pub use compare::{
    ComparabilityReport, CompareMode, GoodMemberRef, MemberInfo, Reason, SkippedInfo, StreamReport,
    Verdict,
};

#[derive(Debug, Clone, Default)]
pub struct AnalysisOptions {
    pub drain: DrainConfig,
    pub index: IndexOptions,
    /// Keep only some processes / tags before comparing. Empty: keep all.
    pub filter: EntryFilter,
    /// External decoder command hooks for proprietary/binary extensions.
    pub decoders: Vec<DecoderRule>,
    /// Optional domain canonicalization profile (e.g. `"3gpp"` for cross-platform
    /// Qualcomm / MediaTek / Apple modem signaling comparison).
    pub profile: Option<String>,
}

/// Which entries to keep, applied to every file before clustering. An entry
/// is kept when it matches *any* criterion. Whole-device logs (e.g. a full
/// `adb logcat`) are dominated by unrelated background activity that differs
/// every run; comparing only the app under test removes that noise.
///
/// Line numbers in all results still refer to the original files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryFilter {
    /// App / process names, e.g. `com.android.chrome`. Their pids are found
    /// per file from Android `Start proc <pid>:<name>` lines, so each run's
    /// own pids are used; sub-processes (`<name>:sandboxed_process0`) count.
    /// System reports about the app from other processes are kept too: the
    /// system logs what happened to the app (its DNS lookups failing, its
    /// process dying or being killed) from `system_server` or `lmkd`. That
    /// is an entry naming the app as a whole word whose tag is in
    /// `SYSTEM_APP_TAGS` or whose level is error / fatal. Window and surface
    /// state dumps also name the app but differ every run, so other tags at
    /// lower levels are left out.
    /// `"auto"` picks the app with [`guess_app`].
    #[serde(default)]
    pub apps: Vec<String>,
    /// Process ids, same in every file.
    #[serde(default)]
    pub pids: Vec<u32>,
    /// Tags / modules (logcat tag, syslog program, `[module]`), exact match.
    #[serde(default)]
    pub tags: Vec<String>,
}

impl EntryFilter {
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty() && self.pids.is_empty() && self.tags.is_empty()
    }
}

/// What the filter did to one file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterStat {
    pub path: String,
    pub kept_entries: usize,
    pub total_entries: usize,
    /// Pids kept in this file (from `apps` and `pids`), ascending.
    pub pids: Vec<u32>,
}

/// A file as the user names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "side", content = "index")]
pub enum FileRef {
    /// `Good(i)`: the i-th good baseline.
    Good(usize),
    Bad,
}

/// Input for one file: a path on disk, in-memory bytes, or a prepared bundle.
pub enum Input {
    Path(PathBuf),
    /// Plain, `.gz` or `.zip` bytes.
    Bytes {
        name: String,
        bytes: Vec<u8>,
    },
    /// Plain (already decompressed) bytes shared with other readers.
    Shared {
        name: String,
        bytes: Arc<Vec<u8>>,
    },
    /// Already prepared file, archive, or directory bundle.
    Prepared(PreparedInput),
}

impl Input {
    fn index(
        self,
        o: &IndexOptions,
        decoders: &[DecoderRule],
        assigner: &mut dyn crate::TemplateAssigner,
    ) -> Result<IndexedLogFile> {
        let prepared = |prep: PreparedInput, assigner: &mut dyn crate::TemplateAssigner| {
            let collected = prep.bugreport.clone();
            let mut f = indexer::index_prepared(prep, o, assigner)?;
            bugreport::annotate(&mut f, &collected);
            Ok::<_, CoreError>(f)
        };
        let mut f = match self {
            Input::Path(p) => {
                return prepared(bundle::prepare_path_with_decoders(&p, decoders)?, assigner);
            }
            Input::Prepared(p) => return prepared(p, assigner),
            Input::Bytes { name, bytes } => indexer::index_bytes(&name, bytes, o, assigner)?,
            Input::Shared { name, bytes } => indexer::index_shared(&name, bytes, o, assigner)?,
        };
        bugreport::annotate(&mut f, &Default::default());
        Ok(f)
    }
}

/// Progress of a [`Staged`] analysis, readable from any thread.
#[derive(Debug, Clone)]
pub struct ProgressHandle {
    done: Arc<AtomicU64>,
    total: u64,
}

impl ProgressHandle {
    /// (bytes split into entries so far, total bytes).
    pub fn get(&self) -> (u64, u64) {
        (
            self.done.load(Ordering::Relaxed).min(self.total),
            self.total,
        )
    }
}

/// An analysis whose files can already be shown line by line while the full
/// index (entries, templates) is built on a background thread; see
/// [`Analysis::start`].
pub struct Staged {
    lines: Vec<LineIndex>,
    n_good: usize,
    lines_ms: u64,
    done: Arc<AtomicU64>,
    total: u64,
    worker: std::thread::JoinHandle<Result<Analysis>>,
}

impl Staged {
    pub fn n_good(&self) -> usize {
        self.n_good
    }
    /// Raw lines of a file, available at once.
    pub fn lines(&self, r: FileRef) -> Result<&LineIndex> {
        match r {
            FileRef::Good(i) if i < self.n_good => Ok(&self.lines[i]),
            FileRef::Good(i) => Err(CoreError::InvalidArgument(format!(
                "good file {i} does not exist ({} given)",
                self.n_good
            ))),
            FileRef::Bad => Ok(&self.lines[self.n_good]),
        }
    }
    /// Time until every file's line index was ready.
    pub fn lines_ms(&self) -> u64 {
        self.lines_ms
    }
    /// (bytes split into entries so far, total bytes) over all files. With
    /// a filter this covers the first pass; clustering the kept entries
    /// follows.
    pub fn progress(&self) -> (u64, u64) {
        (
            self.done.load(Ordering::Relaxed).min(self.total),
            self.total,
        )
    }
    pub fn is_ready(&self) -> bool {
        self.worker.is_finished()
    }
    /// A handle that keeps reporting [`Staged::progress`] after `self` is
    /// consumed by [`Staged::wait`] (e.g. on another thread).
    pub fn progress_handle(&self) -> ProgressHandle {
        ProgressHandle {
            done: self.done.clone(),
            total: self.total,
        }
    }
    /// Block until the full analysis is built.
    pub fn wait(self) -> Result<Analysis> {
        self.worker
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    }
}

pub struct Analysis {
    /// Good files then the bad file.
    files: Vec<IndexedLogFile>,
    n_good: usize,
    drain: Drain,
    segments: OnceLock<SegmentIndex>,
    anchor: Option<AlignmentAnchor>,
    index_ms: u64,
    filter_stats: Vec<FilterStat>,
    guessed_app: Option<String>,
    /// Inputs were canonicalized by a domain profile (`3gpp`).
    canonical: bool,
    plan: OnceLock<compare::Plan>,
}

impl Analysis {
    pub fn open(good: Vec<Input>, bad: Input, opts: &AnalysisOptions) -> Result<Self> {
        if good.is_empty() {
            return Err(CoreError::InvalidArgument(
                "at least one good baseline is required".into(),
            ));
        }
        let t = Instant::now();
        let mut drain = Drain::new(opts.drain.clone());
        drain.set_low_memory(opts.index.low_memory);
        let n_good = good.len();
        let mut files = Vec::with_capacity(n_good + 1);
        let mut filter_stats = Vec::new();
        let mut guessed_app = None;
        let opt = |i: usize| IndexOptions {
            file_idx: i,
            ..opts.index.clone()
        };
        let inputs = good.into_iter().chain(std::iter::once(bad));
        let use_3gpp = opts
            .profile
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("3gpp") || p.eq_ignore_ascii_case("modem"));
        if opts.filter.is_empty() && !use_3gpp {
            for (i, input) in inputs.enumerate() {
                files.push(input.index(&opt(i), &opts.decoders, &mut drain)?);
            }
        } else if opts.filter.is_empty() && use_3gpp {
            let mut fulls = Vec::with_capacity(n_good + 1);
            for (i, input) in inputs.enumerate() {
                fulls.push(input.index(&opt(i), &opts.decoders, &mut NoTemplates)?);
            }
            let mut canon_files = Vec::with_capacity(fulls.len());
            let mut canon_stats = Vec::with_capacity(fulls.len());
            for (i, full) in fulls.iter().enumerate() {
                let o = IndexOptions {
                    progress: None,
                    ..opt(i)
                };
                let (f, stat) = index_3gpp_canonical(full, &o, &mut drain)?;
                canon_stats.push(stat);
                canon_files.push(f);
            }
            let bad_non_empty = fulls.last().is_some_and(|f| !f.entry_offsets.is_empty());
            if canon_stats.iter().all(|s| s.kept_entries == 0)
                || (bad_non_empty && canon_stats.last().is_some_and(|s| s.kept_entries == 0))
            {
                // No 3GPP signaling found in any file (or bad file produced 0 events):
                // fall back to raw clustering so `--profile 3gpp` never returns a silent blank diff.
                for (i, full) in fulls.into_iter().enumerate() {
                    let o = IndexOptions {
                        progress: None,
                        ..opt(i)
                    };
                    files.push(re_index_raw_entries(&full, &o, &mut drain)?);
                }
            } else {
                filter_stats = canon_stats;
                files = canon_files;
            }
        } else {
            // Pass 1: split every file into entries (templates not needed).
            let mut fulls = Vec::with_capacity(n_good + 1);
            for (i, input) in inputs.enumerate() {
                fulls.push(input.index(&opt(i), &opts.decoders, &mut NoTemplates)?);
            }
            let mut filter = opts.filter.clone();
            if filter.apps.iter().any(|a| a == AUTO_APP) {
                let refs: Vec<&IndexedLogFile> = fulls.iter().collect();
                let app = guess_app(&refs)?.ok_or_else(|| {
                    CoreError::InvalidArgument(
                        "app \"auto\": no app is started (`Start proc`) in every file, \
                         or two are equally likely; name it, or pass pids / tags"
                            .into(),
                    )
                })?;
                filter.apps.retain(|a| a != AUTO_APP);
                filter.apps.push(app.clone());
                guessed_app = Some(app);
            }
            // Pass 2: keep the selected entries, cluster them.
            for (i, full) in fulls.into_iter().enumerate() {
                let o = IndexOptions {
                    progress: None, // the bytes were counted in pass 1
                    ..opt(i)
                };
                let info = full.meta.bugreport.clone();
                let (mut f, stat) = index_filtered(full, &filter, &o, &mut drain)?;
                f.meta.bugreport = info;
                filter_stats.push(stat);
                files.push(f);
            }
        }
        Ok(Self {
            files,
            n_good,
            drain,
            segments: OnceLock::new(),
            anchor: None,
            index_ms: t.elapsed().as_millis() as u64,
            filter_stats,
            guessed_app,
            canonical: use_3gpp,
            plan: OnceLock::new(),
        })
    }

    /// Like [`Analysis::open`], but return as soon as every file can be
    /// shown line by line (one newline scan per file, in parallel), with the
    /// full analysis continuing on a background thread. The finished
    /// analysis is the same as `open` would build. `.gz` / `.zip` inputs are
    /// decompressed once, before both.
    pub fn start(good: Vec<Input>, bad: Input, opts: &AnalysisOptions) -> Result<Staged> {
        if good.is_empty() {
            return Err(CoreError::InvalidArgument(
                "at least one good baseline is required".into(),
            ));
        }
        let t = Instant::now();
        let n_good = good.len();
        // Decompress / spool every input at the same time: for large `.gz`
        // or `.zip` files this is most of the wait before lines can be shown.
        let decoders = &opts.decoders;
        let srcs = std::thread::scope(|sc| {
            let hs: Vec<_> = good
                .into_iter()
                .chain(std::iter::once(bad))
                .map(|input| {
                    sc.spawn(move || -> Result<Input> {
                        Ok(match input {
                            Input::Path(p) => {
                                Input::Prepared(bundle::prepare_path_with_decoders(&p, decoders)?)
                            }
                            Input::Bytes { name, bytes } => Input::Shared {
                                name,
                                bytes: Arc::new(indexer::decompress(bytes)?),
                            },
                            shared @ Input::Shared { .. } => shared,
                            prep @ Input::Prepared(_) => prep,
                        })
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect::<Result<Vec<_>>>()
        })?;
        let copy = |i: &Input| match i {
            Input::Path(p) => Input::Path(p.clone()),
            Input::Shared { name, bytes } => Input::Shared {
                name: name.clone(),
                bytes: bytes.clone(),
            },
            Input::Prepared(p) => Input::Prepared(p.clone()),
            Input::Bytes { .. } => unreachable!("decompressed above"),
        };
        let mut background: Vec<Input> = srcs.iter().map(copy).collect();
        let bad = background.pop().expect("bad input");
        let done = Arc::new(AtomicU64::new(0));
        let mut o = opts.clone();
        o.index.progress = Some(done.clone());
        let worker = std::thread::Builder::new()
            .name("logveer-index".into())
            .spawn(move || Analysis::open(background, bad, &o))?;

        let lines = std::thread::scope(|sc| {
            let hs: Vec<_> = srcs
                .iter()
                .map(|s| {
                    sc.spawn(move || match s {
                        Input::Path(p) => LineIndex::from_file(p),
                        Input::Shared { name, bytes } => {
                            Ok(LineIndex::from_bytes(name, bytes.clone()))
                        }
                        Input::Prepared(p) => LineIndex::from_prepared(p),
                        Input::Bytes { .. } => unreachable!("decompressed above"),
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect::<Result<Vec<_>>>()
        })?;
        Ok(Staged {
            total: lines.iter().map(LineIndex::size_bytes).sum(),
            lines,
            n_good,
            lines_ms: t.elapsed().as_millis() as u64,
            done,
            worker,
        })
    }

    pub fn open_paths(
        good: &[PathBuf],
        bad: &std::path::Path,
        opts: &AnalysisOptions,
    ) -> Result<Self> {
        Self::open(
            good.iter().cloned().map(Input::Path).collect(),
            Input::Path(bad.to_path_buf()),
            opts,
        )
    }

    pub fn n_good(&self) -> usize {
        self.n_good
    }
    pub fn good(&self) -> &[IndexedLogFile] {
        &self.files[..self.n_good]
    }
    pub fn bad(&self) -> &IndexedLogFile {
        &self.files[self.n_good]
    }
    pub fn drain(&self) -> &Drain {
        &self.drain
    }
    pub fn anchor(&self) -> Option<&AlignmentAnchor> {
        self.anchor.as_ref()
    }
    pub fn index_ms(&self) -> u64 {
        self.index_ms
    }
    /// Per file (good files then bad) when a filter was set, else empty.
    pub fn filter_stats(&self) -> &[FilterStat] {
        &self.filter_stats
    }
    /// The app `"auto"` resolved to, if it was asked for.
    pub fn guessed_app(&self) -> Option<&str> {
        self.guessed_app.as_deref()
    }
    /// For an unfiltered analysis of Android logs: the app that would be
    /// chosen by `"auto"` (see [`guess_app`]). A hint for whole-device logs,
    /// where comparing only that app removes most of the noise.
    pub fn suggest_app(&self) -> Result<Option<String>> {
        if !self.filter_stats.is_empty() {
            return Ok(None);
        }
        // Read only entries whose template can match: on GB whole-device
        // logs there are 100k+ `Activity*` entries, each a random disk read.
        let d = &self.drain;
        let maybe = |t: u32| {
            let p = d.template_pattern(t);
            p.contains("Start proc") || p.contains("START") || p.contains("Displayed")
        };
        guess_app_in(&self.files.iter().collect::<Vec<_>>(), &maybe)
    }

    /// Absolute file index for a user-facing reference.
    pub fn abs(&self, r: FileRef) -> Result<usize> {
        match r {
            FileRef::Good(i) if i < self.n_good => Ok(i),
            FileRef::Good(i) => Err(CoreError::InvalidArgument(format!(
                "good file {i} does not exist ({} given)",
                self.n_good
            ))),
            FileRef::Bad => Ok(self.n_good),
        }
    }

    /// User-facing reference for an absolute file index.
    pub fn file_ref(&self, abs: usize) -> FileRef {
        if abs >= self.n_good {
            FileRef::Bad
        } else {
            FileRef::Good(abs)
        }
    }

    pub fn file(&self, r: FileRef) -> Result<&IndexedLogFile> {
        Ok(&self.files[self.abs(r)?])
    }

    /// Guess which field the bad log comes from (see [`crate::domain`]).
    /// A suggestion for the user; [`Analysis::diff`] never applies it.
    pub fn suggest_domain(&self) -> Option<(crate::domain::Domain, usize)> {
        let bad = self.bad();
        let mut ids: Vec<u32> = bad.template_index.keys().copied().collect();
        if ids.is_empty() {
            let set: std::collections::BTreeSet<u32> =
                bad.entry_templates.iter().copied().collect();
            ids = set.into_iter().collect();
        }
        ids.sort_unstable();
        crate::domain::Domain::detect(ids.iter().map(|&t| self.drain.template_pattern(t)))
    }

    fn plan(&self) -> &compare::Plan {
        self.plan
            .get_or_init(|| compare::plan(self.good(), self.bad(), &self.drain, self.canonical))
    }

    /// Whether the inputs can be compared, how each file / bundle member was
    /// classified, which were skipped, and (bundles) how members were paired
    /// into streams. [`Analysis::diff`] follows its `mode`; per-stream item
    /// counts are filled by [`Analysis::diff_with_report`].
    pub fn comparability(&self) -> &ComparabilityReport {
        &self.plan().report
    }

    /// Global diff. `elapsed_ms` = indexing + diff time.
    ///
    /// Two single logs that can be compared get the classic whole-file diff
    /// (unchanged). Inputs judged not comparable get single-file mode (the
    /// bad log ranked on its own), except identical inputs, whose empty diff
    /// is the true answer ([`Analysis::diff_single_file`] ranks them anyway). Bundles with several log members are
    /// diffed stream by stream; see [`Analysis::comparability`].
    pub fn diff(&self, cfg: &DiffConfig) -> DiffSummary {
        self.diff_with_report(cfg).0
    }

    /// Single-file mode on request: the bad log ranked on its own (empty
    /// baselines), whatever the comparability verdict. Not a comparison.
    pub fn diff_single_file(&self, cfg: &DiffConfig) -> DiffSummary {
        let t = Instant::now();
        let mut s = compare::diff_single_file(self.good(), self.bad(), &self.drain, cfg);
        s.elapsed_ms = self.index_ms + t.elapsed().as_millis() as u64;
        s
    }

    /// [`Analysis::diff`] plus the comparability report with per-stream
    /// item counts.
    pub fn diff_with_report(&self, cfg: &DiffConfig) -> (DiffSummary, ComparabilityReport) {
        let t = Instant::now();
        let plan = self.plan();
        let mut report = plan.report.clone();
        let mut s = if report.mode == CompareMode::SingleFile {
            compare::diff_single_file(self.good(), self.bad(), &self.drain, cfg)
        } else {
            // Bundles are ranked as a whole: bundle-wide context (chip
            // platform, CI boilerplate, first divergence) is lost when each
            // stream is ranked alone (region eval: xplatform no-hint
            // synthetic 87.5% whole vs 70.8% per stream). The stream pairing
            // stays in the report; `diff_per_stream` ranks per stream.
            if report.mode == CompareMode::PerStream {
                report.mode = CompareMode::Pairwise;
            }
            let mut s = diff_engine::diff(self.good(), self.bad(), &self.drain, cfg);
            s.member_pairs = bundle::pair_members(self.good(), self.bad());
            s
        };
        s.elapsed_ms = self.index_ms + t.elapsed().as_millis() as u64;
        (s, report)
    }

    /// Experimental: diff each paired logical stream of a bundle on its own
    /// and merge the results (unpaired bad-side streams ranked single-file
    /// and labelled). Falls back to [`Analysis::diff_with_report`] when the
    /// inputs are not bundles with several streams. Line numbers keep the
    /// member order of the merged index.
    pub fn diff_per_stream(&self, cfg: &DiffConfig) -> (DiffSummary, ComparabilityReport) {
        let t = Instant::now();
        let plan = self.plan();
        let Some(streams) = &plan.streams else {
            return self.diff_with_report(cfg);
        };
        let mut report = plan.report.clone();
        let mut s = compare::diff_streams(
            self.good(),
            self.bad(),
            &self.drain,
            cfg,
            streams,
            &mut report,
        );
        s.elapsed_ms = self.index_ms + t.elapsed().as_millis() as u64;
        (s, report)
    }

    fn segment_index(&self) -> &SegmentIndex {
        self.segments.get_or_init(|| {
            let refs: Vec<&IndexedLogFile> = self.files.iter().collect();
            SegmentIndex::build(&refs)
        })
    }

    /// Top-K regions similar to `range` of `source`, searched in every file.
    /// `target_file_idx` in the result is absolute (see module docs);
    /// `preview_first_line` is filled.
    /// Only other files are searched unless `include_source_file`: the usual
    /// question is "where is this flow in the other log", and the same file
    /// tends to repeat its own flows.
    pub fn find_similar(
        &self,
        source: FileRef,
        range: EntryRange,
        top_k: usize,
        include_source_file: bool,
    ) -> Result<Vec<SegmentMatch>> {
        let src = self.abs(source)?;
        let refs: Vec<&IndexedLogFile> = self.files.iter().collect();
        let ask = if include_source_file {
            top_k
        } else {
            top_k.saturating_mul(4).saturating_add(16)
        };
        let mut out =
            self.segment_index()
                .find_similar(&refs, src, range, ask, self.anchor.as_ref());
        if !include_source_file {
            out.retain(|m| m.target_file_idx != src);
            out.truncate(top_k);
        }
        for m in &mut out {
            if m.preview_first_line.is_empty() {
                let text =
                    indexer::read_entry_text(&self.files[m.target_file_idx], m.target_start_entry)?;
                m.preview_first_line = text.lines().next().unwrap_or("").to_owned();
            }
        }
        Ok(out)
    }

    pub fn diff_segments(
        &self,
        good_file_idx: usize,
        good_range: EntryRange,
        bad_range: EntryRange,
        cfg: &DiffConfig,
    ) -> Result<LocalDiffResult> {
        let gi = self.abs(FileRef::Good(good_file_idx))?;
        Ok(diff_engine::diff_ranges(
            &self.files[gi],
            gi,
            good_range,
            self.bad(),
            bad_range,
            &self.drain,
            cfg,
        ))
    }

    /// Set (both entries given) or clear (either missing) the `t = 0` anchor.
    pub fn set_anchor(
        &mut self,
        good_file_idx: usize,
        good_entry: Option<usize>,
        bad_entry: Option<usize>,
    ) -> Result<Option<AlignmentAnchor>> {
        let gi = self.abs(FileRef::Good(good_file_idx))?;
        self.anchor = match (good_entry, bad_entry) {
            (Some(g), Some(b)) => {
                if g >= self.files[gi].entry_templates.len()
                    || b >= self.bad().entry_templates.len()
                {
                    return Err(CoreError::InvalidArgument(
                        "anchor entry out of range".into(),
                    ));
                }
                Some(segment_matcher::make_anchor(
                    &self.files[gi],
                    gi,
                    g,
                    self.bad(),
                    b,
                ))
            }
            _ => None,
        };
        Ok(self.anchor.clone())
    }

    /// Up to `limit` entries from `start_entry` on, optionally only those of
    /// one module. `rel_time_ms` is relative to the anchor for the anchor's
    /// good file and the bad file, else to the file start.
    pub fn lines_page(
        &self,
        file: FileRef,
        start_entry: usize,
        limit: usize,
        module_filter: Option<&str>,
    ) -> Result<Vec<RawLineItem>> {
        let abs = self.abs(file)?;
        let f = &self.files[abs];
        let is_bad = abs == self.n_good;
        let anchor = self
            .anchor
            .as_ref()
            .filter(|a| is_bad || a.good_file_idx == abs);
        let mut out = Vec::new();
        let mut reader = indexer::EntryReader::new(f);
        let mut i = start_entry;
        while i < f.entry_templates.len() && out.len() < limit {
            let module = f.entry_modules.get(i);
            if module_filter.is_none_or(|m| module == Some(m)) {
                let text = reader.text(i)?;
                out.push(RawLineItem {
                    entry_idx: i,
                    line_no: f.line_no(i),
                    rel_time_ms: segment_matcher::rel_time_ms(f, i, anchor, is_bad),
                    template_id: Some(f.entry_templates[i]),
                    module: module.map(str::to_owned),
                    is_multiline: text.contains('\n'),
                    text,
                });
            }
            i += 1;
        }
        Ok(out)
    }

    /// Entry index containing a 1-based raw line number.
    pub fn entry_at_line(&self, file: FileRef, line_no: usize) -> Result<usize> {
        let f = self.file(file)?;
        let p = f
            .entry_raw_line_no
            .partition_point(|&l| l as usize <= line_no);
        Ok(p.saturating_sub(1))
    }
}

/// Assigner for the first, unfiltered pass: templates are not needed there.
struct NoTemplates;

impl crate::TemplateAssigner for NoTemplates {
    fn assign(&mut self, _file_idx: usize, _message: &str) -> u32 {
        0
    }
}

fn start_proc_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"Start proc (\d+):([^\s/:]+)").expect("valid regex"))
}

/// A system line saying that process `pid` is gone (so the pid may be reused).
fn proc_end_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r"\(pid (\d+)\) has died|Killing (\d+):|am_proc_died\s*: \[\d+,(\d+),|am_kill\s*: \[\d+,(\d+),|Process (\d+) was reaped",
        )
        .expect("valid regex")
    })
}

/// App lines can come a little before ActivityManager logs `Start proc` (the
/// process is forked first), so a pid's window opens this long before it.
const START_SLACK_MS: i64 = 2_000;

/// For each app start `(entry, pid)`, the entries `[from, to)` that belong to
/// that run of the process: from just before the start until the process is
/// reported gone or its pid is started again (by this or another app).
/// Lines with the same pid outside these windows belong to other processes
/// that happened to get the same pid in a long log.
fn pid_windows(
    starts: &[(usize, u32)],
    ends: &[(usize, u32)],
    ts: &crate::models::Timestamps,
    n: usize,
) -> std::collections::HashMap<u32, Vec<(usize, usize)>> {
    let mut out: std::collections::HashMap<u32, Vec<(usize, usize)>> = Default::default();
    for &(i, pid) in starts {
        let mut from = i;
        if let Some(t0) = ts.get(i) {
            let floor = i.saturating_sub(20_000);
            while from > floor {
                match ts.get(from - 1) {
                    Some(t) if t < t0 - START_SLACK_MS => break,
                    _ => from -= 1,
                }
            }
        }
        let to = ends
            .iter()
            .filter(|&&(j, p)| p == pid && j > i)
            .map(|&(j, _)| j)
            .min()
            .unwrap_or(n);
        out.entry(pid).or_default().push((from, to));
    }
    out
}

/// Index `input` keeping only the entries `filter` selects: a first pass
/// splits the file into entries (any format, compressed or not), the kept
/// entries are indexed again from memory through the shared `drain`, and
/// their line numbers are mapped back to the original file.
/// `apps` value that asks for [`guess_app`].
pub const AUTO_APP: &str = "auto";

fn launch_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?:START u0 \{[^}]*cmp=|Displayed )([\w.]+)/").expect("valid regex")
    })
}

/// Guess the app under test in Android logcat: among the apps whose process
/// is started (`Start proc <pid>:<app>`) in *every* file, the one most often
/// brought to the foreground (`START u0 {... cmp=<app>/...}`, `Displayed
/// <app>/`), then the most often started. `None` when no app is started in
/// every file or the best two tie. Reads only `Activity*` tagged entries.
pub fn guess_app(files: &[&IndexedLogFile]) -> Result<Option<String>> {
    guess_app_in(files, &|_| true)
}

/// [`guess_app`] reading only entries whose template passes `maybe`.
fn guess_app_in(files: &[&IndexedLogFile], maybe: &dyn Fn(u32) -> bool) -> Result<Option<String>> {
    use std::collections::HashMap;
    let mut per_file: Vec<HashMap<String, (u32, u32)>> = Vec::with_capacity(files.len());
    for f in files {
        let mut m: HashMap<String, (u32, u32)> = HashMap::new();
        let mut reader = indexer::EntryReader::new(f);
        for (i, module) in f.entry_modules.iter().enumerate() {
            if !module.is_some_and(|t| t.starts_with("Activity")) || !maybe(f.entry_templates[i]) {
                continue;
            }
            let t = reader.text(i)?;
            for c in start_proc_re().captures_iter(&t) {
                m.entry(c[2].to_owned()).or_default().0 += 1;
            }
            for c in launch_re().captures_iter(&t) {
                m.entry(c[1].to_owned()).or_default().1 += 1;
            }
        }
        per_file.push(m);
    }
    let Some((first, rest)) = per_file.split_first() else {
        return Ok(None);
    };
    let mut scored: Vec<(u32, u32, &String)> = first
        .iter()
        .filter(|&(app, &(s, _))| s > 0 && rest.iter().all(|m| m.get(app).is_some_and(|x| x.0 > 0)))
        .map(|(app, _)| {
            let (s, fg) = per_file
                .iter()
                .filter_map(|m| m.get(app))
                .fold((0, 0), |(a, b), &(s, f)| (a + s, b + f));
            (fg, s, app)
        })
        .collect();
    scored.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)).then(a.2.cmp(b.2)));
    Ok(match scored.as_slice() {
        [] => None,
        [one] => Some(one.2.clone()),
        [a, b, ..] if (a.0, a.1) == (b.0, b.1) => None,
        [a, ..] => Some(a.2.clone()),
    })
}

/// System tags whose entries naming an app are reports about that app.
const SYSTEM_APP_TAGS: &[&str] = &[
    "ActivityManager",
    "InputDispatcher",
    "NetdEventListenerService",
    "DropBoxManagerService",
    "lowmemorykiller",
    "lmkd",
];

/// The entry could be a report about some app from another process: a
/// system tag in `SYSTEM_APP_TAGS`, or error / fatal level (logcat
/// `threadtime` `... E Tag:` or `brief` `E/Tag(pid):`).
fn about_app(first: &str, p: &timestamp::ParsedPrefix) -> bool {
    if p.module
        .as_deref()
        .is_some_and(|m| SYSTEM_APP_TAGS.contains(&m))
    {
        return true;
    }
    let head = first.get(..p.message_start).unwrap_or(first);
    head.split_whitespace()
        .any(|w| matches!(w, "E" | "F") || w.starts_with("E/") || w.starts_with("F/"))
}

/// `text` contains `app` as a whole word: not inside a longer name such as
/// `com.android.chromecast` or `org.com.android.chrome`. A following `:`,
/// `/`, `)` or `.` is fine (`app:proc`, `app/.Activity`, `app.Class`).
fn names_app(text: &str, app: &str) -> bool {
    if app.is_empty() {
        return false;
    }
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(app).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + app.len()..].chars().next();
        !before.is_some_and(|c| word(c) || c == '.') && !after.is_some_and(word)
    })
}

/// Entries read per block when a pass streams over a whole file.
const FILTER_BLOCK: usize = 1 << 16;

fn index_filtered(
    full: IndexedLogFile,
    filter: &EntryFilter,
    o: &IndexOptions,
    drain: &mut Drain,
) -> Result<(IndexedLogFile, FilterStat)> {
    let n = full.entry_offsets.len();
    // Pass 1, in blocks so memory stays bounded on multi-GB files: find the
    // app's pids, and per entry its pid and whether it is kept regardless of
    // pid (tag, or a system report naming the app).
    let mut found = Vec::new();
    let mut starts: Vec<(usize, u32)> = Vec::new();
    let mut ends: Vec<(usize, u32)> = Vec::new();
    let mut entry_pid: Vec<Option<u32>> = Vec::with_capacity(n);
    let mut kept_anyway: Vec<bool> = Vec::with_capacity(n);
    let mut s = 0;
    while s < n {
        let e = (s + FILTER_BLOCK).min(n);
        for (i, t) in (s..).zip(indexer::read_entry_texts(&full, s, e)?) {
            if !filter.apps.is_empty() {
                for c in start_proc_re().captures_iter(&t) {
                    let Ok(p) = c[1].parse::<u32>() else { continue };
                    if filter.apps.iter().any(|a| a == &c[2]) {
                        found.push(p);
                        starts.push((i, p));
                    }
                    ends.push((i, p)); // a new start reuses the pid
                }
                for c in proc_end_re().captures_iter(&t) {
                    if let Some(p) = c.iter().skip(1).flatten().next()
                        && let Ok(p) = p.as_str().parse::<u32>()
                    {
                        ends.push((i, p));
                    }
                }
            }
            let first = t.split('\n').next().unwrap_or("");
            let first = first.trim_start_matches('\u{feff}');
            let p = timestamp::parse_line_prefix(first);
            entry_pid.push(p.pid);
            kept_anyway.push(
                p.module
                    .as_deref()
                    .is_some_and(|m| filter.tags.iter().any(|g| g == m))
                    || (about_app(first, &p) && filter.apps.iter().any(|a| names_app(&t, a))),
            );
        }
        s = e;
    }

    let mut pids: Vec<u32> = filter.pids.clone();
    let windows = pid_windows(&starts, &ends, &full.entry_timestamps, n);
    if !filter.apps.is_empty()
        && found.is_empty()
        && filter.pids.is_empty()
        && filter.tags.is_empty()
    {
        return Err(CoreError::InvalidArgument(format!(
            "{}: no `Start proc <pid>:{}` line found, so the app's pids are unknown. \
             Record from before the app starts (force-stop it first), or pass pids / tags",
            full.meta.path,
            filter.apps.join(",")
        )));
    }
    let mut user_pids = pids.clone();
    user_pids.sort_unstable();
    user_pids.dedup();
    pids.extend(found);
    pids.sort_unstable();
    pids.dedup();

    // Pass 2: read back only the kept entries.
    let mut bytes = Vec::new();
    let mut line_map = Vec::new();
    let mut kept = 0;
    let mut reader = indexer::EntryReader::new(&full);
    for i in 0..n {
        let keep = entry_pid[i].is_some_and(|x| {
            user_pids.binary_search(&x).is_ok()
                || windows
                    .get(&x)
                    .is_some_and(|w| w.iter().any(|&(a, b)| a <= i && i < b))
        }) || kept_anyway[i];
        if !keep {
            continue;
        }
        kept += 1;
        let t = reader.text(i)?;
        let start = full.entry_raw_line_no[i];
        for (k, line) in (0u32..).zip(t.split('\n')) {
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
            line_map.push(start + k);
        }
    }
    let name = full.meta.path.clone();
    let mut f = indexer::index_bytes(&name, bytes, o, drain)?;
    for l in &mut f.entry_raw_line_no {
        *l = line_map.get(*l as usize - 1).copied().unwrap_or(*l);
    }
    let stat = FilterStat {
        path: name,
        kept_entries: kept,
        total_entries: n,
        pids,
    };
    Ok((f, stat))
}

fn re_index_raw_entries(
    full: &IndexedLogFile,
    o: &IndexOptions,
    drain: &mut Drain,
) -> Result<IndexedLogFile> {
    let n = full.entry_offsets.len();
    let mut bytes = Vec::new();
    let mut line_map = Vec::new();
    let mut s = 0;
    while s < n {
        let e = (s + FILTER_BLOCK).min(n);
        for (i, t) in (s..).zip(indexer::read_entry_texts(full, s, e)?) {
            let start = full.entry_raw_line_no[i];
            for (k, line) in (0u32..).zip(t.split('\n')) {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
                line_map.push(start + k);
            }
        }
        s = e;
    }
    let mut f = indexer::index_bytes(&full.meta.path, bytes, o, drain)?;
    for l in &mut f.entry_raw_line_no {
        *l = line_map.get(*l as usize - 1).copied().unwrap_or(*l);
    }
    Ok(f)
}

/// Retain high-severity raw failure lines (crashes, unreachable, backtraces, general errors)
/// when `--profile 3gpp` is active so non-standard srsRAN/ORAN/VoLTE failures are never dropped.
fn looks_like_3gpp_raw_error(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with(';') {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    let is_bt_frame = low.starts_with("#0 0x") || low.starts_with("#1 0x");
    if trimmed.starts_with('#') && !is_bt_frame {
        return false;
    }
    if low.contains("cell scheduler metrics")
        || low.contains("total_dl_brate")
        || low.contains("nof_prbs=")
        || low.contains("slot print_timing:")
    {
        return false;
    }
    const ERR_MARKERS: &[&str] = &[
        "error",
        "fail",
        "fatal",
        "panic",
        "crash",
        "abort",
        "assert",
        "segfault",
        "segmentation fault",
        "sigsegv",
        "sigabrt",
        "unreachable",
        "timeout",
        "timed out",
        "refused",
        "rejected",
        "denied",
        "exception",
        "oom",
        "out of memory",
        "backtrace",
        "traceback",
        "#0 0x",
    ];
    ERR_MARKERS.iter().any(|w| low.contains(w))
}

/// Normalize each entry through [`crate::modem::canonicalize_3gpp_entry`] so
/// Qualcomm, MediaTek, and Apple modem logs align on standard 3GPP signaling
/// while preserving original 1-based line numbers and timestamps.
fn index_3gpp_canonical(
    full: &IndexedLogFile,
    o: &IndexOptions,
    drain: &mut Drain,
) -> Result<(IndexedLogFile, FilterStat)> {
    let n = full.entry_offsets.len();
    let mut bytes = Vec::new();
    let mut line_map = Vec::new();
    let mut kept = 0usize;
    let mut s = 0;
    while s < n {
        let e = (s + FILTER_BLOCK).min(n);
        for (i, t) in (s..).zip(indexer::read_entry_texts(full, s, e)?) {
            let first = t
                .split('\n')
                .next()
                .unwrap_or("")
                .trim_start_matches('\u{feff}');
            let (tag, body): (&str, std::borrow::Cow<'_, str>) =
                if let Some(canon) = crate::modem::canonicalize_3gpp_entry(&t) {
                    ("[3GPP] ", std::borrow::Cow::Owned(canon))
                } else if looks_like_3gpp_raw_error(first) {
                    ("[RAW_ERR] ", std::borrow::Cow::Borrowed(first.trim()))
                } else {
                    continue;
                };
            kept += 1;
            let p = timestamp::parse_line_prefix(first);
            if let Some(ts) = p.ts_ms {
                let mut secs = ts.div_euclid(1000);
                let ms = ts.rem_euclid(1000);
                if secs < 1_000_000_000 {
                    secs += 1_000_000_000;
                }
                let ts_str = format!("{secs}.{ms:03} {tag}");
                bytes.extend_from_slice(ts_str.as_bytes());
            } else {
                bytes.extend_from_slice(tag.as_bytes());
            }
            bytes.extend_from_slice(body.as_bytes());
            bytes.push(b'\n');
            line_map.push(full.entry_raw_line_no[i]);
        }
        s = e;
    }
    let name = full.meta.path.clone();
    // Never merge consecutive canonical [3GPP] lines (e.g. untimestamped lines
    // onto a preceding timestamped line), keeping 1:1 alignment with `line_map`.
    let o3 = IndexOptions {
        max_lines_per_entry: 0,
        ..o.clone()
    };
    let mut f = indexer::index_bytes(&name, bytes, &o3, drain)?;
    for l in &mut f.entry_raw_line_no {
        *l = line_map.get(*l as usize - 1).copied().unwrap_or(*l);
    }
    let stat = FilterStat {
        path: name,
        kept_entries: kept,
        total_entries: n,
        pids: Vec::new(),
    };
    Ok((f, stat))
}

#[cfg(test)]
mod tests {
    use super::{about_app, names_app};
    use crate::timestamp::parse_line_prefix;

    fn about(line: &str) -> bool {
        about_app(line, &parse_line_prefix(line))
    }

    #[test]
    fn system_reports_about_an_app() {
        assert!(about(
            "12-06 12:38:36.332  3022  3973 I ActivityManager: Process x (pid 1) has died"
        ));
        assert!(about(
            "12-06 12:36:40.299  3022  4841 D NetdEventListenerService: DNS Requested by 334"
        ));
        assert!(about(
            "12-06 12:38:35.945 16330 16330 E SomeTag: failed for x"
        ));
        assert!(about("E/SomeTag( 1234): failed for x"));
        assert!(!about(
            "12-06 12:38:29.974  3022  3100 V WindowManager: Sent Transition E x"
        ));
        assert!(!about("12-06 12:38:29.974  3022  3100 I WindowManager: x"));
    }

    #[test]
    fn app_named_as_whole_word() {
        let a = "com.android.chrome";
        assert!(names_app(
            "DNS Requested by 334, 10326(com.android.chrome), 7(NODATA)",
            a
        ));
        assert!(names_app(
            "Process com.android.chrome:privileged_process0 (pid 1) has died",
            a
        ));
        assert!(names_app(
            "cmp=com.android.chrome/com.google.android.apps.chrome.Main",
            a
        ));
        assert!(names_app("crash : com.android.chrome,10326", a));
        assert!(names_app("com.android.chrome", a));
        assert!(!names_app("Start proc 1:com.android.chromecast/u0a1", a));
        assert!(!names_app("pkg=org.com.android.chrome", a));
        assert!(!names_app("nothing here", a));
        assert!(!names_app("anything", ""));
    }

    #[test]
    fn profile_3gpp_does_not_merge_lines_and_falls_back_when_no_3gpp_events() {
        use super::{Analysis, AnalysisOptions, Input};

        // 1. Canonical lines with mixed timestamps must not merge together.
        let good = b"2026-01-01 10:00:00.000 RRCConnectionSetupComplete\n";
        let bad = b"2026-01-01 10:00:00.000 RRCConnectionSetupComplete\n\
                    I/MAC( 123): Random Access Problem on PRACH\n\
                    E/RRC( 123): Radio Link Failure\n";
        let opts = AnalysisOptions {
            profile: Some("3gpp".into()),
            ..Default::default()
        };
        let a = Analysis::open(
            vec![Input::Bytes {
                name: "good.log".into(),
                bytes: good.to_vec(),
            }],
            Input::Bytes {
                name: "bad.log".into(),
                bytes: bad.to_vec(),
            },
            &opts,
        )
        .unwrap();
        let bad_file = a.file(super::FileRef::Bad).unwrap();
        assert_eq!(bad_file.entry_offsets.len(), 3);

        // 2. Non-3GPP logs with `--profile 3gpp` must fall back instead of empty diff.
        let non_g = b"2026-01-01 10:00:00 INFO server started\n";
        let non_b = b"2026-01-01 10:00:00 INFO server started\n\
                      2026-01-01 10:00:01 ERROR out of memory\n";
        let b = Analysis::open(
            vec![Input::Bytes {
                name: "g.log".into(),
                bytes: non_g.to_vec(),
            }],
            Input::Bytes {
                name: "b.log".into(),
                bytes: non_b.to_vec(),
            },
            &opts,
        )
        .unwrap();
        assert!(
            !b.diff(&crate::diff_engine::DiffConfig::default())
                .items
                .is_empty()
        );

        // 3. Preserves raw RAN/ORAN errors alongside [3GPP] events and keeps 0-FP on self-diff.
        let ran_g = b"2026-01-01 10:00:00.000 RRCConnectionSetupComplete\n";
        let ran_b = b"2026-01-01 10:00:00.000 RRCConnectionSetupComplete\n\
                      2026-01-01 10:00:01.000 SCTP connect to near-RT RIC failed: Network is unreachable\n\
                      2026-01-01 10:00:02.000 eNB crash for VoLTE call E-RAB ID 13\n\
                      2026-01-01 10:00:03.000 #0 0x00007f8a1234 in srsenb::mac::step()\n";
        let ran = Analysis::open(
            vec![Input::Bytes {
                name: "ran_g.log".into(),
                bytes: ran_g.to_vec(),
            }],
            Input::Bytes {
                name: "ran_b.log".into(),
                bytes: ran_b.to_vec(),
            },
            &opts,
        )
        .unwrap();
        let diff = ran.diff(&crate::diff_engine::DiffConfig::default());
        assert!(
            diff.items
                .iter()
                .any(|it| it.template.pattern.contains("NGAP:SCTP_FAILURE")),
            "expected canonical NGAP:SCTP_FAILURE in 3gpp diff: {:?}",
            diff.items
        );
        assert!(
            diff.items
                .iter()
                .any(|it| it.template.pattern.contains("eNB crash")),
            "expected raw eNB crash error in 3gpp diff: {:?}",
            diff.items
        );
        assert!(
            diff.items
                .iter()
                .any(|it| it.template.pattern.contains("srsenb::mac::step")),
            "expected C++ backtrace frame in 3gpp diff: {:?}",
            diff.items
        );
        let self_diff = Analysis::open(
            vec![Input::Bytes {
                name: "ran_b.log".into(),
                bytes: ran_b.to_vec(),
            }],
            Input::Bytes {
                name: "ran_b2.log".into(),
                bytes: ran_b.to_vec(),
            },
            &opts,
        )
        .unwrap()
        .diff(&crate::diff_engine::DiffConfig::default());
        assert!(self_diff.items.is_empty());

        // 4. Empty good baseline (single_hint mode) + 3GPP bad file must not fail with entry range 0..0.
        let empty_good = Analysis::open(
            vec![Input::Bytes {
                name: "empty.log".into(),
                bytes: Vec::new(),
            }],
            Input::Bytes {
                name: "bad.log".into(),
                bytes: ran_b.to_vec(),
            },
            &opts,
        )
        .unwrap();
        assert!(
            !empty_good
                .diff(&crate::diff_engine::DiffConfig::default())
                .items
                .is_empty()
        );
    }
}
