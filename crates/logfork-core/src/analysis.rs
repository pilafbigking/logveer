//! One analysis session: N good baselines + 1 bad file indexed through one
//! shared Drain, plus the operations the CLI, MCP server and (later) the
//! desktop app need. Owner: wave 2.
//!
//! File numbering: good files are `0..n_good` (in the order given), the bad
//! file is `n_good`. [`FileRef`] converts between the user-facing
//! (side, index) form and that absolute index.

use crate::diff_engine::{self, DiffConfig};
use crate::drain::{Drain, DrainConfig};
use crate::indexer::{self, IndexOptions};
use crate::models::{
    AlignmentAnchor, DiffSummary, EntryRange, IndexedLogFile, LocalDiffResult, RawLineItem,
    SegmentMatch,
};
use crate::segment_matcher::{self, SegmentIndex};
use crate::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
pub struct AnalysisOptions {
    pub drain: DrainConfig,
    pub index: IndexOptions,
}

/// A file as the user names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "side", content = "index")]
pub enum FileRef {
    /// `Good(i)`: the i-th good baseline.
    Good(usize),
    Bad,
}

/// Input for one file: a path on disk or in-memory bytes (clipboard).
pub enum Input {
    Path(PathBuf),
    Bytes { name: String, bytes: Vec<u8> },
}

pub struct Analysis {
    /// Good files then the bad file.
    files: Vec<IndexedLogFile>,
    n_good: usize,
    drain: Drain,
    segments: OnceLock<SegmentIndex>,
    anchor: Option<AlignmentAnchor>,
    index_ms: u64,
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
        let n_good = good.len();
        let mut files = Vec::with_capacity(n_good + 1);
        for (i, input) in good.into_iter().chain(std::iter::once(bad)).enumerate() {
            let o = IndexOptions {
                file_idx: i,
                ..opts.index.clone()
            };
            let f = match input {
                Input::Path(p) => indexer::index_path(&p, &o, &mut drain),
                Input::Bytes { name, bytes } => indexer::index_bytes(&name, bytes, &o, &mut drain),
            }?;
            files.push(f);
        }
        Ok(Self {
            files,
            n_good,
            drain,
            segments: OnceLock::new(),
            anchor: None,
            index_ms: t.elapsed().as_millis() as u64,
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

    /// Global diff. `elapsed_ms` = indexing + diff time.
    pub fn diff(&self, cfg: &DiffConfig) -> DiffSummary {
        let t = Instant::now();
        let mut s = diff_engine::diff(self.good(), self.bad(), &self.drain, cfg);
        s.elapsed_ms = self.index_ms + t.elapsed().as_millis() as u64;
        s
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
        let mut i = start_entry;
        while i < f.entry_templates.len() && out.len() < limit {
            let module = f.entry_modules[i].as_deref();
            if module_filter.is_none_or(|m| module == Some(m)) {
                let text = indexer::read_entry_text(f, i)?;
                out.push(RawLineItem {
                    entry_idx: i,
                    line_no: f.entry_raw_line_no[i],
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
        let p = f.entry_raw_line_no.partition_point(|&l| l <= line_no);
        Ok(p.saturating_sub(1))
    }
}
