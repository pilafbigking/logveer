//! Cross-file segment matching (rare-template IDF anchors + elastic sliding
//! window) and manual `t = 0` alignment. Owner: wave 1 module C.

use crate::models::{AlignmentAnchor, EntryRange, IndexedLogFile, SegmentMatch};

/// Precomputed per-analysis data for fast matching (template document
/// frequencies etc.). Build once after all files are indexed.
pub struct SegmentIndex {
    // Implementation-defined fields.
}

impl SegmentIndex {
    /// `files[i]` must be the file indexed with `file_idx = i`.
    pub fn build(files: &[&IndexedLogFile]) -> Self {
        let _ = files;
        todo!("module C: SegmentIndex::build")
    }

    /// Top-K regions in other files most similar to `range` of `source_file_idx`.
    /// Must not return the source region itself. Target: < 30 ms for a
    /// 200 MB file on an M1. `preview_first_line` may be left empty; the
    /// caller fills it by reading the entry text.
    pub fn find_similar(
        &self,
        files: &[&IndexedLogFile],
        source_file_idx: usize,
        range: EntryRange,
        top_k: usize,
        anchor: Option<&AlignmentAnchor>,
    ) -> Vec<SegmentMatch> {
        let _ = (files, source_file_idx, range, top_k, anchor);
        todo!("module C: find_similar")
    }
}

/// Build an anchor from user-picked entries (fills the anchor timestamps).
pub fn make_anchor(
    good: &IndexedLogFile,
    good_file_idx: usize,
    good_entry: usize,
    bad: &IndexedLogFile,
    bad_entry: usize,
) -> AlignmentAnchor {
    let _ = (good, good_file_idx, good_entry, bad, bad_entry);
    todo!("module C: make_anchor")
}

/// Time of `entry` relative to the anchor point of its side (`is_bad` picks
/// the side). Without an anchor: relative to the file's first timestamp.
pub fn rel_time_ms(
    file: &IndexedLogFile,
    entry: usize,
    anchor: Option<&AlignmentAnchor>,
    is_bad: bool,
) -> Option<i64> {
    let _ = (file, entry, anchor, is_bad);
    todo!("module C: rel_time_ms")
}
