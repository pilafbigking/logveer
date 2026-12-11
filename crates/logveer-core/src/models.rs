//! Core data structures shared by every module (SPEC.md §4).
//!
//! Entry = one logical log record: a first line plus any continuation lines
//! (e.g. a multi-line stack trace merged into it). All `*_entry` indices are
//! entry indices, not raw line numbers.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Auto-cleaning temporary file on disk for large decompressed or merged
/// bundles (> 16 MiB) so peak RSS stays bounded.
#[derive(Debug)]
pub struct TempSpool(PathBuf);

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

impl TempSpool {
    /// Create a uniquely named temporary file in `std::env::temp_dir()`.
    pub fn create() -> std::io::Result<(Self, std::fs::File)> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("logveer-spool-{pid}-{seq}.tmp"));
            match std::fs::OpenOptions::new()
                .write(true)
                .read(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((Self(path), file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp spool path",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// One file inside a folder or archive bundle, mapped into the merged stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleMember {
    pub rel_path: String,
    pub normalized_name: String,
    /// 1-based inclusive start line in the merged stream.
    pub start_line: usize,
    pub line_count: usize,
    pub size_bytes: u64,
}

/// Automatic pairing between a good bundle member and a bad bundle member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMemberPair {
    pub good_file_idx: usize,
    pub good_member: String,
    pub bad_member: String,
    pub good_start_line: usize,
    pub bad_start_line: usize,
    pub score: f32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndexMeta {
    pub path: String,
    pub size_bytes: u64,
    pub total_entries: usize,
    pub total_raw_lines: usize,
    pub start_timestamp_ms: Option<i64>,
    pub end_timestamp_ms: Option<i64>,
    #[serde(default)]
    pub container_kind: String,
    #[serde(default)]
    pub members: Vec<BundleMember>,
    #[serde(default)]
    pub low_memory: bool,
    /// Bundle members left out before indexing (binary content or binary
    /// extension), with the reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_members: Vec<SkippedMember>,
    /// Android bugreport facts (device, capture time, member roles) when the
    /// input is one; see [`crate::bugreport`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bugreport: Option<Box<crate::bugreport::BugreportInfo>>,
}

/// A file inside a folder or archive that was not indexed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkippedMember {
    pub rel_path: String,
    /// Machine-readable reason: `binary_extension`, `binary_content`,
    /// `too_many_files`.
    pub reason: String,
}

impl FileIndexMeta {
    /// Locate the bundle member and 1-based local line number for a 1-based
    /// merged raw line number.
    pub fn member_for_line(&self, line_no: usize) -> Option<(&BundleMember, usize)> {
        if self.members.is_empty() || line_no == 0 {
            return None;
        }
        let idx = self
            .members
            .partition_point(|m| m.start_line <= line_no)
            .checked_sub(1)?;
        let m = &self.members[idx];
        let local = line_no.saturating_sub(m.start_line) + 1;
        if m.line_count > 0 && local > m.line_count {
            return None;
        }
        Some((m, local))
    }
}

/// Where the bytes of an indexed file live. `entry_offsets` point into these
/// bytes (for compressed inputs: into the decompressed bytes).
#[derive(Debug, Clone)]
pub enum LogSource {
    /// Plain file on disk, read lazily by offset.
    File(PathBuf),
    /// Bytes held in memory (clipboard text, small decompressed archive, tests).
    Memory(Arc<Vec<u8>>),
    /// Large decompressed or merged stream spooled to a temporary disk file.
    Spool(Arc<TempSpool>),
}

impl LogSource {
    pub fn disk_path(&self) -> Option<&Path> {
        match self {
            LogSource::File(p) => Some(p.as_path()),
            LogSource::Spool(s) => Some(s.path()),
            LogSource::Memory(_) => None,
        }
    }
}

/// Per-entry arrays are kept compact (about 40 bytes per entry) because a
/// 1 GB log has 10+ million entries.
#[derive(Debug, Clone)]
pub struct IndexedLogFile {
    pub meta: FileIndexMeta,
    pub source: LogSource,
    /// (byte offset, byte length) of each entry, continuation lines included.
    pub entry_offsets: Vec<(u64, u32)>,
    /// 1-based raw line number of the first line of each entry.
    pub entry_raw_line_no: Vec<u32>,
    pub entry_timestamps: Timestamps,
    pub entry_templates: Vec<u32>,
    /// Tag / module per entry.
    pub entry_modules: Tags,
    /// template id -> entry indices in ascending order.
    pub template_index: HashMap<u32, Vec<u32>>,
}

impl IndexedLogFile {
    /// Raw line number (1-based) of the first line of `entry`.
    pub fn line_no(&self, entry: usize) -> usize {
        self.entry_raw_line_no[entry] as usize
    }
}

/// Optional millisecond timestamp per entry, 8 bytes each (`i64::MIN` marks
/// "no timestamp" instead of a 16-byte `Option<i64>`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timestamps(Vec<i64>);

impl Timestamps {
    const NONE: i64 = i64::MIN;

    pub fn push(&mut self, ts: Option<i64>) {
        self.0.push(ts.unwrap_or(Self::NONE));
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// `None` when `entry` is out of range or has no timestamp.
    pub fn get(&self, entry: usize) -> Option<i64> {
        self.0.get(entry).copied().filter(|&t| t != Self::NONE)
    }
    /// Entries `range`, each `Some(ms)` or `None`.
    pub fn range(
        &self,
        range: std::ops::Range<usize>,
    ) -> impl DoubleEndedIterator<Item = Option<i64>> + '_ {
        self.0[range]
            .iter()
            .map(|&t| (t != Self::NONE).then_some(t))
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Option<i64>> + '_ {
        self.range(0..self.0.len())
    }
    pub fn shrink_to_fit(&mut self) {
        self.0.shrink_to_fit();
    }
}

impl FromIterator<Option<i64>> for Timestamps {
    fn from_iter<I: IntoIterator<Item = Option<i64>>>(it: I) -> Self {
        let mut t = Self::default();
        for x in it {
            t.push(x);
        }
        t
    }
}

/// Optional tag / module per entry as a 4-byte id into a table of distinct
/// tags (id 0 = no tag).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tags {
    ids: Vec<u32>,
    names: Vec<Arc<str>>,
    lookup: HashMap<Arc<str>, u32, FxBuild>,
}

impl Tags {
    pub fn push(&mut self, tag: Option<&str>) {
        let id = match tag {
            None => 0,
            Some(t) => match self.lookup.get(t) {
                Some(&id) => id,
                None => {
                    let name: Arc<str> = Arc::from(t);
                    self.names.push(name.clone());
                    let id = self.names.len() as u32;
                    self.lookup.insert(name, id);
                    id
                }
            },
        };
        self.ids.push(id);
    }
    pub fn len(&self) -> usize {
        self.ids.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
    /// `None` when `entry` is out of range or has no tag.
    pub fn get(&self, entry: usize) -> Option<&str> {
        match *self.ids.get(entry)? {
            0 => None,
            id => Some(&self.names[id as usize - 1]),
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = Option<&str>> + '_ {
        (0..self.ids.len()).map(|i| self.get(i))
    }
    pub fn shrink_to_fit(&mut self) {
        self.ids.shrink_to_fit();
    }
}

impl<'a> FromIterator<Option<&'a str>> for Tags {
    fn from_iter<I: IntoIterator<Item = Option<&'a str>>>(it: I) -> Self {
        let mut t = Self::default();
        for x in it {
            t.push(x);
        }
        t
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlignmentAnchor {
    pub good_file_idx: usize,
    pub good_entry: usize,
    pub bad_entry: usize,
    pub good_anchor_ts_ms: Option<i64>,
    pub bad_anchor_ts_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NumericDrift {
    pub slot_index: usize,
    pub good_mean: f64,
    pub bad_mean: f64,
    pub good_max: f64,
    pub bad_max: f64,
    pub drift_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogTemplate {
    pub template_id: u32,
    pub pattern: String,
    pub good_count: usize,
    pub good_file_coverage: usize,
    pub good_total_files: usize,
    pub bad_count: usize,
    /// (good file idx, entry idx)
    pub first_good_entry: Option<(usize, usize)>,
    pub first_bad_entry: Option<usize>,
    pub sample_good_entries: Vec<(usize, usize)>,
    pub sample_bad_entries: Vec<usize>,
    pub numeric_drifts: Vec<NumericDrift>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DiffCategory {
    OnlyInBad,
    OnlyInGood,
    FreqSpike,
    FreqDrop,
    NumericDrift,
    Normal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateDiffItem {
    pub template: LogTemplate,
    pub category: DiffCategory,
    pub severity_score: f32,
    #[serde(default)]
    pub hint_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderAnomaly {
    pub from_template_id: u32,
    pub to_template_id: u32,
    pub from_pattern: String,
    pub to_pattern: String,
    pub module: Option<String>,
    pub good_entry_pair: (usize, usize),
    pub bad_entry_pair: (usize, usize),
    pub good_count: u64,
    pub bad_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingAnomaly {
    pub from_template_id: u32,
    pub to_template_id: u32,
    pub from_pattern: String,
    pub to_pattern: String,
    pub good_delta_ms: i64,
    pub bad_delta_ms: i64,
    pub ratio: f32,
    pub good_entry_pair: (usize, usize),
    pub bad_entry_pair: (usize, usize),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSummary {
    pub good_metas: Vec<FileIndexMeta>,
    pub bad_meta: FileIndexMeta,
    pub elapsed_ms: u64,
    pub total_templates: usize,
    pub first_divergence_bad_entry: Option<usize>,
    /// Sorted by `severity_score` descending.
    pub items: Vec<TemplateDiffItem>,
    pub timing_anomalies: Vec<TimingAnomaly>,
    #[serde(default)]
    pub order_anomalies: Vec<OrderAnomaly>,
    #[serde(default)]
    pub hint_focus_bad_entry: Option<usize>,
    #[serde(default)]
    pub member_pairs: Vec<BundleMemberPair>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentMatch {
    pub target_file_idx: usize,
    pub target_start_entry: usize,
    pub target_end_entry: usize,
    pub target_start_line: usize,
    pub target_end_line: usize,
    pub similarity_score: f32,
    pub matched_template_count: usize,
    pub preview_first_line: String,
    pub rel_time_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDiffResult {
    pub good_file_idx: usize,
    pub good_range: (usize, usize),
    pub bad_range: (usize, usize),
    pub good_duration_ms: Option<i64>,
    pub bad_duration_ms: Option<i64>,
    pub items: Vec<TemplateDiffItem>,
    pub timing_anomalies: Vec<TimingAnomaly>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawLineItem {
    pub entry_idx: usize,
    pub line_no: usize,
    pub rel_time_ms: Option<i64>,
    pub template_id: Option<u32>,
    pub module: Option<String>,
    pub text: String,
    pub is_multiline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiDiagnosisResult {
    pub root_cause_summary: String,
    pub divergence_evidence: Vec<String>,
    pub next_steps: Vec<String>,
    pub jira_markdown: String,
    pub alert_regex_or_assertion: String,
}

/// Ranges in this crate are half-open entry ranges: `(start, end)` covers
/// `start..end`.
pub type EntryRange = (usize, usize);

/// Fast non-cryptographic hasher (the "Fx" multiply-rotate scheme) for the
/// per-entry hash maps on the indexing hot path. Keys come from the log
/// itself and only group candidates, so HashDoS resistance is not needed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FxBuild;

pub(crate) struct FxHasher(u64);

impl std::hash::BuildHasher for FxBuild {
    type Hasher = FxHasher;
    fn build_hasher(&self) -> FxHasher {
        FxHasher(0)
    }
}

impl FxHasher {
    const K: u64 = 0xf135_7aea_2e62_a9c5;
    #[inline]
    fn add(&mut self, w: u64) {
        self.0 = (self.0.rotate_left(26) ^ w).wrapping_mul(Self::K);
    }
}

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rest) = bytes.as_chunks::<8>();
        for c in chunks {
            self.add(u64::from_le_bytes(*c));
        }
        if !rest.is_empty() {
            let mut b = [0u8; 8];
            b[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(b) ^ ((rest.len() as u64) << 56));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}
