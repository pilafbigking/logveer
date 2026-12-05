//! Global semantic diff (1 vs N golden baseline), numeric drift, first
//! divergence point and timing regressions. Owner: wave 1 module B.

use crate::drain::Drain;
use crate::models::{DiffSummary, EntryRange, IndexedLogFile, LocalDiffResult};

#[derive(Debug, Clone)]
pub struct DiffConfig {
    /// Max sample entries kept per side per template.
    pub max_samples: usize,
    /// Count ratio (bad vs good mean) above which a template is FreqSpike;
    /// its inverse marks FreqDrop.
    pub freq_ratio: f32,
    /// Relative mean change above which a numeric slot counts as drift.
    pub numeric_drift_ratio: f64,
    /// Bad/good duration ratio above which a consecutive template pair is a
    /// timing anomaly.
    pub timing_ratio: f32,
    /// Templates the user muted as noise.
    pub muted_templates: Vec<u32>,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            max_samples: 5,
            freq_ratio: 3.0,
            numeric_drift_ratio: 0.5,
            timing_ratio: 3.0,
            muted_templates: Vec::new(),
        }
    }
}

/// Diff one bad file against N good baselines. `good[i]` was indexed with
/// `file_idx = i`, `bad` with `file_idx = good.len()`, all through `drain`.
/// `elapsed_ms` is left 0; the caller measures end-to-end time.
pub fn diff(
    good: &[IndexedLogFile],
    bad: &IndexedLogFile,
    drain: &Drain,
    config: &DiffConfig,
) -> DiffSummary {
    let _ = (good, bad, drain, config);
    todo!("module B: global diff")
}

/// Diff a range of one good file against a range of the bad file.
pub fn diff_ranges(
    good: &IndexedLogFile,
    good_file_idx: usize,
    good_range: EntryRange,
    bad: &IndexedLogFile,
    bad_range: EntryRange,
    drain: &Drain,
    config: &DiffConfig,
) -> LocalDiffResult {
    let _ = (
        good,
        good_file_idx,
        good_range,
        bad,
        bad_range,
        drain,
        config,
    );
    todo!("module B: local diff")
}
