//! Core data structures shared by every module (SPEC.md §4).
//!
//! Entry = one logical log record: a first line plus any continuation lines
//! (e.g. a multi-line stack trace merged into it). All `*_entry` indices are
//! entry indices, not raw line numbers.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndexMeta {
    pub path: String,
    pub size_bytes: u64,
    pub total_entries: usize,
    pub total_raw_lines: usize,
    pub start_timestamp_ms: Option<i64>,
    pub end_timestamp_ms: Option<i64>,
}

/// Where the bytes of an indexed file live. `entry_offsets` point into these
/// bytes (for compressed inputs: into the decompressed bytes).
#[derive(Debug, Clone)]
pub enum LogSource {
    /// Plain file on disk, read lazily by offset.
    File(PathBuf),
    /// Bytes held in memory (clipboard text, decompressed archive, tests).
    Memory(Arc<Vec<u8>>),
}

#[derive(Debug, Clone)]
pub struct IndexedLogFile {
    pub meta: FileIndexMeta,
    pub source: LogSource,
    /// (byte offset, byte length) of each entry, continuation lines included.
    pub entry_offsets: Vec<(u64, u32)>,
    /// 1-based raw line number of the first line of each entry.
    pub entry_raw_line_no: Vec<usize>,
    pub entry_timestamps: Vec<Option<i64>>,
    pub entry_templates: Vec<u32>,
    /// Tag / module per entry; equal tags share one allocation.
    pub entry_modules: Vec<Option<Arc<str>>>,
    /// template id -> entry indices in ascending order.
    pub template_index: HashMap<u32, Vec<usize>>,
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
