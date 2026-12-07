//! Cross-file segment matching (rare-template IDF anchors + elastic sliding
//! window) and manual `t = 0` alignment. Owner: wave 1 module C.
//!
//! # How `find_similar` works
//!
//! 1. **Source profile.** The selected entries become a multiset of template
//!    ids. Every template carries an IDF weight precomputed by
//!    [`SegmentIndex::build`] (`ln(1 + N / count)` over all entries of all
//!    files), so rare templates dominate and chatty ones (heartbeats, other
//!    threads) barely count.
//! 2. **Anchors.** The selection's templates with the highest IDF (at most
//!    [`MAX_ANCHORS`]) are looked up in every file's `template_index`. Each
//!    occurrence votes for the region start it implies (`position - offset in
//!    the selection`), bucketed at a quarter of the selection length. Votes are
//!    capped by a global budget: very frequent anchors are stride-sampled, so a
//!    selection made only of common templates still finishes quickly.
//! 3. **Candidates.** Buckets are smoothed over their neighbours and the best
//!    ones (with non-maximum suppression) become candidate regions.
//! 4. **Elastic window.** Around each candidate, windows of 0.5×–2× the
//!    selection length are slid entry by entry with an incremental IDF-weighted
//!    multiset Jaccard score (`Σ w·min / Σ w·max`), which ignores order and so
//!    tolerates thread interleaving, while extra unrelated entries lower it.
//! 5. **Final score** = `0.8 · bag + 0.2 · order`, where `order` is an
//!    IDF-weighted Kendall concordance of the mean relative positions of the
//!    shared templates (1 = same order, 0 = reversed). Overlapping windows in
//!    one file are de-duplicated and the source region is never returned.

use crate::models::{AlignmentAnchor, EntryRange, IndexedLogFile, SegmentMatch};
use std::collections::HashMap;

/// Most distinct templates used as anchors for one query.
const MAX_ANCHORS: usize = 8;
/// Source occurrences of one anchor template that cast votes (evenly picked).
const MAX_OFFSETS_PER_ANCHOR: usize = 3;
/// Upper bound on anchor occurrences visited per query, over all anchors.
const VOTE_BUDGET: usize = 60_000;
/// Once two anchors are taken, stop adding anchors more frequent than this.
const FREQUENT_ANCHOR_OCC: usize = VOTE_BUDGET / 4;
/// Target window lengths tried, as multiples of the selection length.
const SCALES: [f64; 7] = [0.5, 0.67, 0.8, 1.0, 1.25, 1.5, 2.0];
const BAG_WEIGHT: f64 = 0.8;
const ORDER_WEIGHT: f64 = 0.2;
/// Vote smoothing radius and non-maximum-suppression radius, in buckets.
const SMOOTH_RADIUS: usize = 2;
const NMS_RADIUS: usize = 4;

/// Precomputed per-analysis data for fast matching (template document
/// frequencies etc.). Build once after all files are indexed.
pub struct SegmentIndex {
    total_entries: usize,
    /// template id -> IDF weight over all entries of all files.
    idf: HashMap<u32, f64>,
}

impl SegmentIndex {
    /// `files[i]` must be the file indexed with `file_idx = i`.
    pub fn build(files: &[&IndexedLogFile]) -> Self {
        let mut counts: HashMap<u32, usize> = HashMap::new();
        let mut total_entries = 0usize;
        for f in files {
            total_entries += f.entry_templates.len();
            if f.meta.low_memory {
                for &t in &f.entry_templates {
                    *counts.entry(t).or_insert(0) += 1;
                }
            } else {
                for (&t, positions) in &f.template_index {
                    *counts.entry(t).or_insert(0) += positions.len();
                }
            }
        }
        let idf = counts
            .into_iter()
            .map(|(t, c)| (t, idf_of(total_entries, c)))
            .collect();
        Self { total_entries, idf }
    }

    fn idf(&self, t: u32) -> f64 {
        self.idf
            .get(&t)
            .copied()
            .unwrap_or_else(|| idf_of(self.total_entries, 0))
    }

    /// Top-K regions in other files most similar to `range` of `source_file_idx`.
    /// Must not return the source region itself. Target: < 30 ms for a
    /// 200 MB file on an M1. `preview_first_line` may be left empty; the
    /// caller fills it by reading the entry text.
    ///
    /// Returns an empty list for `top_k == 0`, an empty or out-of-bounds range,
    /// or an unknown `source_file_idx`. The source region's own file is
    /// searched too (outside the selection): a repeated flow there is a valid
    /// match. `rel_time_ms` is relative to the anchor when the target is the
    /// anchor's good file or the bad file (the last file, per the
    /// `TemplateAssigner` file order), otherwise to the target file's first
    /// timestamp.
    pub fn find_similar(
        &self,
        files: &[&IndexedLogFile],
        source_file_idx: usize,
        range: EntryRange,
        top_k: usize,
        anchor: Option<&AlignmentAnchor>,
    ) -> Vec<SegmentMatch> {
        let Some(src) = files.get(source_file_idx) else {
            return Vec::new();
        };
        let (start, end) = range;
        if top_k == 0 || start >= end || end > src.entry_templates.len() {
            return Vec::new();
        }
        let prof = self.profile(&src.entry_templates[start..end]);
        let excluded =
            |fi: usize, s: usize, e: usize| fi == source_file_idx && s < end && start < e;

        let anchors = self.pick_anchors(&prof, files, source_file_idx, range);
        if anchors.is_empty() {
            return Vec::new();
        }

        // --- Voting -------------------------------------------------------
        let bucket = (prof.len / 4).max(1);
        let per_anchor_budget = (VOTE_BUDGET / anchors.len()).max(1);
        let mut votes: HashMap<(usize, usize), f64> = HashMap::new();
        for &(a, occ) in &anchors {
            let tid = prof.tids[a];
            let offs = pick_evenly(&prof.offsets[a], MAX_OFFSETS_PER_ANCHOR);
            let w = prof.weights[a] / offs.len() as f64;
            let stride = occ.div_ceil(per_anchor_budget).max(1);
            let mut seen = 0usize;
            for (fi, f) in files.iter().enumerate() {
                if f.meta.low_memory {
                    for (p, &t) in f.entry_templates.iter().enumerate() {
                        if t != tid || (fi == source_file_idx && p >= start && p < end) {
                            continue;
                        }
                        seen += 1;
                        if !(seen - 1).is_multiple_of(stride) {
                            continue;
                        }
                        for &o in &offs {
                            *votes
                                .entry((fi, p.saturating_sub(o) / bucket))
                                .or_insert(0.0) += w;
                        }
                    }
                    continue;
                }
                let Some(positions) = f.template_index.get(&tid) else {
                    continue;
                };
                for p in positions.iter().map(|&p| p as usize) {
                    if fi == source_file_idx && p >= start && p < end {
                        continue;
                    }
                    seen += 1;
                    if !(seen - 1).is_multiple_of(stride) {
                        continue;
                    }
                    for &o in &offs {
                        *votes
                            .entry((fi, p.saturating_sub(o) / bucket))
                            .or_insert(0.0) += w;
                    }
                }
            }
        }

        // --- Candidate regions (smoothed votes + NMS) ----------------------
        let mut smoothed: Vec<(usize, usize, f64)> = votes
            .keys()
            .map(|&(fi, b)| {
                let lo = b.saturating_sub(SMOOTH_RADIUS);
                let v: f64 = (lo..=b + SMOOTH_RADIUS)
                    .filter_map(|x| votes.get(&(fi, x)))
                    .sum();
                (fi, b, v)
            })
            .collect();
        smoothed.sort_by(|x, y| y.2.total_cmp(&x.2).then(x.0.cmp(&y.0)).then(x.1.cmp(&y.1)));
        let max_candidates = (top_k.saturating_mul(4) + 16).min(256);
        let mut candidates: Vec<(usize, usize)> = Vec::new();
        for &(fi, b, _) in &smoothed {
            if candidates.len() >= max_candidates {
                break;
            }
            if candidates
                .iter()
                .any(|&(cf, cb)| cf == fi && cb.abs_diff(b) <= NMS_RADIUS)
            {
                continue;
            }
            candidates.push((fi, b));
        }

        // --- Elastic window refinement --------------------------------------
        let mut scored: Vec<Scored> = Vec::new();
        for &(fi, b) in &candidates {
            let s0 = b * bucket + bucket / 2;
            let Some((s, e, bag)) = self.refine(&prof, files[fi], s0, |s, e| excluded(fi, s, e))
            else {
                continue;
            };
            let (order, shared) = order_score(&prof, &files[fi].entry_templates[s..e]);
            if shared == 0 {
                continue;
            }
            let score = (BAG_WEIGHT * bag + ORDER_WEIGHT * order).clamp(0.0, 1.0);
            scored.push(Scored {
                file: fi,
                start: s,
                end: e,
                score,
                shared,
            });
        }

        // --- De-duplicate overlaps, keep top K ------------------------------
        scored.sort_by(|x, y| {
            y.score
                .total_cmp(&x.score)
                .then(x.file.cmp(&y.file))
                .then(x.start.cmp(&y.start))
        });
        let mut kept: Vec<Scored> = Vec::new();
        for c in scored {
            if kept.len() >= top_k {
                break;
            }
            if kept
                .iter()
                .any(|k| k.file == c.file && c.start < k.end && k.start < c.end)
            {
                continue;
            }
            kept.push(c);
        }

        kept.into_iter()
            .map(|c| {
                let f = files[c.file];
                let (side_anchor, is_bad) = side_of(files.len(), c.file, anchor);
                let rel = (c.start..c.end)
                    .find(|&i| f.entry_timestamps.get(i).is_some())
                    .and_then(|i| rel_time_ms(f, i, side_anchor, is_bad));
                SegmentMatch {
                    target_file_idx: c.file,
                    target_start_entry: c.start,
                    target_end_entry: c.end,
                    target_start_line: f.entry_raw_line_no.get(c.start).map_or(0, |&l| l as usize),
                    target_end_line: f
                        .entry_raw_line_no
                        .get(c.end - 1)
                        .map_or(0, |&l| l as usize),
                    similarity_score: c.score as f32,
                    matched_template_count: c.shared,
                    preview_first_line: String::new(),
                    rel_time_ms: rel,
                }
            })
            .collect()
    }

    fn profile(&self, sel: &[u32]) -> Profile {
        let mut p = Profile {
            local: HashMap::new(),
            tids: Vec::new(),
            weights: Vec::new(),
            counts: Vec::new(),
            offsets: Vec::new(),
            mean_rel_pos: Vec::new(),
            len: sel.len(),
            total_weight: 0.0,
        };
        for (off, &t) in sel.iter().enumerate() {
            let i = *p.local.entry(t).or_insert_with(|| {
                p.tids.push(t);
                p.weights.push(self.idf(t));
                p.counts.push(0);
                p.offsets.push(Vec::new());
                p.tids.len() - 1
            });
            p.counts[i] += 1;
            p.offsets[i].push(off);
            p.total_weight += p.weights[i];
        }
        p.mean_rel_pos = p
            .offsets
            .iter()
            .map(|o| o.iter().sum::<usize>() as f64 / o.len() as f64 / p.len as f64)
            .collect();
        p
    }

    /// Anchor templates (local id, occurrences outside the selection), rarest
    /// (highest IDF) first. Templates absent from every target are skipped.
    fn pick_anchors(
        &self,
        prof: &Profile,
        files: &[&IndexedLogFile],
        source_file_idx: usize,
        (start, end): EntryRange,
    ) -> Vec<(usize, usize)> {
        let mut all: Vec<(usize, usize)> = (0..prof.tids.len())
            .map(|i| {
                let t = prof.tids[i];
                let occ: usize = files
                    .iter()
                    .enumerate()
                    .filter_map(|(fi, f)| {
                        if f.meta.low_memory {
                            let mut n = 0usize;
                            for (p, &tid) in f.entry_templates.iter().enumerate() {
                                if tid == t && !(fi == source_file_idx && p >= start && p < end) {
                                    n += 1;
                                }
                            }
                            return (n > 0).then_some(n);
                        }
                        let pos = f.template_index.get(&t)?;
                        let mut n = pos.len();
                        if fi == source_file_idx {
                            let a = pos.partition_point(|&p| (p as usize) < start);
                            let b = pos.partition_point(|&p| (p as usize) < end);
                            n -= b - a;
                        }
                        Some(n)
                    })
                    .sum();
                (i, occ)
            })
            .filter(|&(_, occ)| occ > 0)
            .collect();
        all.sort_by(|&(a, oa), &(b, ob)| {
            prof.weights[b]
                .total_cmp(&prof.weights[a])
                .then(oa.cmp(&ob))
                .then(a.cmp(&b))
        });
        let mut out = Vec::new();
        for (i, occ) in all {
            if out.len() >= MAX_ANCHORS || (out.len() >= 2 && occ > FREQUENT_ANCHOR_OCC) {
                break;
            }
            out.push((i, occ));
        }
        out
    }

    /// Best window near implied start `s0`: tries every length in [`SCALES`]
    /// and every start in `s0 - L ..= s0 + L/2`. Returns `(start, end, bag)`.
    fn refine(
        &self,
        prof: &Profile,
        file: &IndexedLogFile,
        s0: usize,
        excluded: impl Fn(usize, usize) -> bool,
    ) -> Option<(usize, usize, f64)> {
        let tpl = &file.entry_templates;
        let n = tpl.len();
        if n == 0 {
            return None;
        }
        let l = prof.len;
        let lo = s0.saturating_sub(l);
        let hi = (s0 + l / 2).min(n - 1);
        let mut lengths: Vec<usize> = SCALES
            .iter()
            .map(|s| ((l as f64 * s).round() as usize).clamp(1, n))
            .collect();
        lengths.dedup();

        let mut best: Option<(usize, usize, f64)> = None;
        let mut tc = vec![0u32; prof.tids.len()];
        for &len in &lengths {
            let last_start = hi.min(n - len);
            if lo > last_start {
                continue;
            }
            tc.fill(0);
            let mut st = SlideState {
                num: 0.0,
                den: prof.total_weight,
            };
            for &t in &tpl[lo..lo + len] {
                self.slide(prof, t, true, &mut tc, &mut st);
            }
            let mut s = lo;
            loop {
                if !excluded(s, s + len) {
                    let bag = if st.den > 0.0 {
                        (st.num / st.den).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let better = match best {
                        None => bag > 0.0,
                        Some((bs, be, bb)) => {
                            bag > bb + 1e-9
                                || ((bag - bb).abs() <= 1e-9
                                    && len.abs_diff(l) < (be - bs).abs_diff(l))
                        }
                    };
                    if better {
                        best = Some((s, s + len, bag));
                    }
                }
                if s == last_start {
                    break;
                }
                self.slide(prof, tpl[s], false, &mut tc, &mut st);
                self.slide(prof, tpl[s + len], true, &mut tc, &mut st);
                s += 1;
            }
        }
        best
    }

    /// Incrementally add/remove one target entry to the weighted Jaccard sums.
    fn slide(&self, prof: &Profile, t: u32, add: bool, tc: &mut [u32], st: &mut SlideState) {
        match prof.local.get(&t) {
            Some(&i) => {
                let w = prof.weights[i];
                if add {
                    if tc[i] < prof.counts[i] {
                        st.num += w;
                    } else {
                        st.den += w;
                    }
                    tc[i] += 1;
                } else {
                    tc[i] -= 1;
                    if tc[i] < prof.counts[i] {
                        st.num -= w;
                    } else {
                        st.den -= w;
                    }
                }
            }
            None => {
                let w = self.idf(t);
                if add {
                    st.den += w;
                } else {
                    st.den -= w;
                }
            }
        }
    }
}

struct Profile {
    local: HashMap<u32, usize>,
    tids: Vec<u32>,
    weights: Vec<f64>,
    counts: Vec<u32>,
    offsets: Vec<Vec<usize>>,
    /// Mean offset of each template in the selection, divided by its length.
    mean_rel_pos: Vec<f64>,
    len: usize,
    /// Σ weight · count over the selection.
    total_weight: f64,
}

struct SlideState {
    num: f64,
    den: f64,
}

struct Scored {
    file: usize,
    start: usize,
    end: usize,
    score: f64,
    shared: usize,
}

fn idf_of(total: usize, count: usize) -> f64 {
    (1.0 + total as f64 / count.max(1) as f64).ln()
}

/// Up to `k` items spread evenly over `v` (first and last included).
fn pick_evenly(v: &[usize], k: usize) -> Vec<usize> {
    if v.len() <= k {
        return v.to_vec();
    }
    (0..k).map(|i| v[i * (v.len() - 1) / (k - 1)]).collect()
}

/// IDF-weighted Kendall concordance between the mean relative positions of
/// the templates shared by the selection and `window`. Returns
/// `(order in 0..=1, number of distinct shared templates)`.
fn order_score(prof: &Profile, window: &[u32]) -> (f64, usize) {
    let k = prof.tids.len();
    let mut sum = vec![0usize; k];
    let mut cnt = vec![0usize; k];
    for (off, t) in window.iter().enumerate() {
        if let Some(&i) = prof.local.get(t) {
            sum[i] += off;
            cnt[i] += 1;
        }
    }
    let shared: Vec<(f64, f64, f64)> = (0..k)
        .filter(|&i| cnt[i] > 0)
        .map(|i| {
            let tgt = sum[i] as f64 / cnt[i] as f64 / window.len() as f64;
            (prof.mean_rel_pos[i], tgt, prof.weights[i])
        })
        .collect();
    if shared.len() < 2 {
        // No pair to compare: full marks only if the selection itself has a
        // single template, otherwise neutral.
        let order = if k < 2 { 1.0 } else { 0.5 };
        return (order, shared.len());
    }
    let (mut agree, mut total) = (0.0, 0.0);
    for i in 0..shared.len() {
        for j in i + 1..shared.len() {
            let (si, ti, wi) = shared[i];
            let (sj, tj, wj) = shared[j];
            let w = wi * wj;
            let ds = si - sj;
            let dt = ti - tj;
            total += w;
            if ds == 0.0 || dt == 0.0 {
                agree += 0.5 * w;
            } else if (ds > 0.0) == (dt > 0.0) {
                agree += w;
            }
        }
    }
    let order = if total > 0.0 { agree / total } else { 0.5 };
    (order, shared.len())
}

/// Which anchor side a file is on: the anchor's good file, the bad file (the
/// last one), or neither.
fn side_of(
    files_len: usize,
    file_idx: usize,
    anchor: Option<&AlignmentAnchor>,
) -> (Option<&AlignmentAnchor>, bool) {
    match anchor {
        Some(a) if file_idx == a.good_file_idx => (Some(a), false),
        Some(a) if file_idx + 1 == files_len => (Some(a), true),
        _ => (None, false),
    }
}

fn first_timestamp(file: &IndexedLogFile) -> Option<i64> {
    file.meta
        .start_timestamp_ms
        .or_else(|| file.entry_timestamps.iter().flatten().next())
}

/// Timestamp of `entry`, or of the nearest earlier timestamped entry, or of
/// the nearest later one.
fn nearest_timestamp(file: &IndexedLogFile, entry: usize) -> Option<i64> {
    let ts = &file.entry_timestamps;
    if entry >= ts.len() {
        return None;
    }
    ts.range(0..entry + 1)
        .rev()
        .flatten()
        .next()
        .or_else(|| ts.range(entry + 1..ts.len()).flatten().next())
}

/// Build an anchor from user-picked entries (fills the anchor timestamps).
///
/// An entry without its own timestamp takes the nearest earlier timestamp in
/// its file (else the nearest later one); out-of-range entries get `None`.
pub fn make_anchor(
    good: &IndexedLogFile,
    good_file_idx: usize,
    good_entry: usize,
    bad: &IndexedLogFile,
    bad_entry: usize,
) -> AlignmentAnchor {
    AlignmentAnchor {
        good_file_idx,
        good_entry,
        bad_entry,
        good_anchor_ts_ms: nearest_timestamp(good, good_entry),
        bad_anchor_ts_ms: nearest_timestamp(bad, bad_entry),
    }
}

/// Time of `entry` relative to the anchor point of its side (`is_bad` picks
/// the side). Without an anchor: relative to the file's first timestamp.
///
/// `None` when the entry has no timestamp. If the anchor's timestamp for that
/// side is missing, falls back to the file's first timestamp.
pub fn rel_time_ms(
    file: &IndexedLogFile,
    entry: usize,
    anchor: Option<&AlignmentAnchor>,
    is_bad: bool,
) -> Option<i64> {
    let ts = file.entry_timestamps.get(entry)?;
    let base = anchor
        .and_then(|a| {
            if is_bad {
                a.bad_anchor_ts_ms
            } else {
                a.good_anchor_ts_ms
            }
        })
        .or_else(|| first_timestamp(file))?;
    Some(ts - base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{ExactAssigner, mock_file};

    /// Digit-free name for index `k` (digits would be folded by ExactAssigner).
    fn letters(mut k: usize) -> String {
        let mut s = String::new();
        loop {
            s.push((b'a' + (k % 26) as u8) as char);
            k /= 26;
            if k == 0 {
                return s;
            }
        }
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const NOISE_KINDS: usize = 40;

    fn noise(rng: &mut Lcg) -> String {
        let k = rng.below(NOISE_KINDS);
        format!("thread-{} poll queue size {}", letters(k), rng.below(1000))
    }

    fn noises(rng: &mut Lcg, n: usize) -> Vec<String> {
        (0..n).map(|_| noise(rng)).collect()
    }

    fn step(flow: &str, i: usize) -> String {
        format!("{flow} step-{} done in {} ms", letters(i), i * 3 + 7)
    }

    fn flow(name: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| step(name, i)).collect()
    }

    /// Flow steps with `gap` noise entries after each step.
    fn interleaved(rng: &mut Lcg, steps: &[String], gap: usize) -> Vec<String> {
        let mut v = Vec::new();
        for s in steps {
            v.push(s.clone());
            v.extend(noises(rng, gap));
        }
        v
    }

    fn build(name: &str, idx: usize, msgs: &[String], a: &mut ExactAssigner) -> IndexedLogFile {
        let entries: Vec<(Option<i64>, Option<&str>, &str)> = msgs
            .iter()
            .enumerate()
            .map(|(i, m)| {
                (
                    Some(1_000_000 * idx as i64 + 10 * i as i64),
                    None,
                    m.as_str(),
                )
            })
            .collect();
        mock_file(name, idx, &entries, a)
    }

    fn overlaps(m: &SegmentMatch, s: usize, e: usize) -> bool {
        m.target_start_entry < e && s < m.target_end_entry
    }

    fn assert_sane(res: &[SegmentMatch], top_k: usize, src: (usize, usize, usize)) {
        assert!(res.len() <= top_k);
        for (i, m) in res.iter().enumerate() {
            assert!((0.0..=1.0).contains(&m.similarity_score), "{m:?}");
            assert!(m.target_start_entry < m.target_end_entry);
            if m.target_file_idx == src.0 {
                assert!(!overlaps(m, src.1, src.2), "returned source region: {m:?}");
            }
            for n in &res[i + 1..] {
                assert!(
                    n.target_file_idx != m.target_file_idx
                        || !overlaps(n, m.target_start_entry, m.target_end_entry),
                    "overlapping results {m:?} {n:?}"
                );
            }
            if i > 0 {
                assert!(res[i - 1].similarity_score >= m.similarity_score);
            }
        }
    }

    /// Two good files and one bad file (last). The bad selection is the
    /// checkout flow interleaved with other threads; good0 holds a decoy
    /// prefix of it plus the full flow interleaved with different noise.
    #[test]
    fn interleaved_flow_in_baseline_ranks_first() {
        let mut rng = Lcg(1);
        let mut a = ExactAssigner::default();
        let steps = flow("checkout", 30);

        let mut g0 = noises(&mut rng, 100);
        g0.extend(steps[..8].iter().cloned()); // decoy: prefix only
        g0.extend(noises(&mut rng, 200));
        let plant = g0.len();
        for s in &steps {
            g0.push(s.clone());
            let gap = rng.below(3);
            g0.extend(noises(&mut rng, gap));
        }
        let plant_end = g0.len();
        g0.extend(noises(&mut rng, 200));

        let mut g1 = noises(&mut rng, 150);
        g1.extend(interleaved(&mut rng, &flow("refund", 30), 1));
        g1.extend(noises(&mut rng, 300));

        let mut bad = noises(&mut rng, 200);
        bad.extend(interleaved(&mut rng, &steps, 1));
        bad.extend(noises(&mut rng, 200));

        let f0 = build("g0", 0, &g0, &mut a);
        let f1 = build("g1", 1, &g1, &mut a);
        let f2 = build("bad", 2, &bad, &mut a);
        let files = [&f0, &f1, &f2];
        let idx = SegmentIndex::build(&files);
        let res = idx.find_similar(&files, 2, (200, 260), 5, None);
        assert_sane(&res, 5, (2, 200, 260));
        let top = &res[0];
        assert_eq!(top.target_file_idx, 0, "{res:?}");
        assert!(
            top.target_start_entry.abs_diff(plant) <= 3,
            "{top:?} plant {plant}"
        );
        assert!(
            top.target_end_entry.abs_diff(plant_end) <= 4,
            "{top:?} end {plant_end}"
        );
        // 30 flow steps plus whichever noise templates both sides share.
        assert!(top.matched_template_count >= 30, "{top:?}");
        assert!(top.similarity_score > 0.7, "{top:?}");
        assert_eq!(top.target_start_line, top.target_start_entry + 1);
        assert_eq!(top.target_end_line, top.target_end_entry);
        // The decoy prefix scores below the full flow if it shows up at all.
        if let Some(d) = res.iter().find(|m| overlaps(m, 100, 108)) {
            assert!(d.similarity_score < top.similarity_score);
        }
    }

    #[test]
    fn finds_longer_and_shorter_targets() {
        let mut rng = Lcg(2);
        let mut a = ExactAssigner::default();
        let steps = flow("login", 25);

        // Source compact (25 entries); target stretched to 2x by other threads.
        let mut src = noises(&mut rng, 100);
        src.extend(steps.iter().cloned());
        src.extend(noises(&mut rng, 100));
        let mut long = noises(&mut rng, 300);
        let long_start = long.len();
        long.extend(interleaved(&mut rng, &steps, 1));
        let long_end = long.len() - 1; // trailing noise after the last step
        long.extend(noises(&mut rng, 300));
        // Second source: stretched (50 entries); target compact.
        let mut src2 = noises(&mut rng, 100);
        src2.extend(interleaved(&mut rng, &steps, 1));
        src2.extend(noises(&mut rng, 100));
        let mut short = noises(&mut rng, 250);
        short.extend(steps.iter().cloned());
        short.extend(noises(&mut rng, 250));

        let f0 = build("long", 0, &long, &mut a);
        let f1 = build("short", 1, &short, &mut a);
        let f2 = build("src", 2, &src, &mut a);
        let f3 = build("src2", 3, &src2, &mut a);
        let files = [&f0, &f1, &f2, &f3];
        let idx = SegmentIndex::build(&files);

        let res = idx.find_similar(&files, 2, (100, 125), 3, None);
        assert_sane(&res, 3, (2, 100, 125));
        let hit = res
            .iter()
            .find(|m| m.target_file_idx == 0)
            .expect("long hit");
        assert!(hit.target_start_entry.abs_diff(long_start) <= 2, "{hit:?}");
        assert!(hit.target_end_entry.abs_diff(long_end) <= 3, "{hit:?}");
        assert!(
            hit.target_end_entry - hit.target_start_entry > 40,
            "{hit:?}"
        );

        let res = idx.find_similar(&files, 3, (100, 150), 3, None);
        assert_sane(&res, 3, (3, 100, 150));
        let hit = res
            .iter()
            .find(|m| m.target_file_idx == 1)
            .expect("short hit");
        // The source carries 50% noise, so the window may take in a few
        // surrounding noise entries as well.
        assert!(hit.target_start_entry.abs_diff(250) <= 12, "{hit:?}");
        assert!(hit.target_end_entry.abs_diff(275) <= 3, "{hit:?}");
        // Both the compact copy and the original source file rank on top.
        assert!(res[0].similarity_score > 0.6, "{res:?}");
    }

    #[test]
    fn selection_of_only_frequent_templates_is_handled() {
        let mut rng = Lcg(3);
        let mut a = ExactAssigner::default();
        let hb = |rng: &mut Lcg| match rng.below(3) {
            0 => format!("heartbeat seq {}", rng.below(99_999)),
            1 => format!("gc pause {} ms", rng.below(50)),
            _ => format!("metrics flush {} keys", rng.below(500)),
        };
        let t: Vec<String> = (0..5000).map(|_| hb(&mut rng)).collect();
        let s: Vec<String> = (0..500).map(|_| hb(&mut rng)).collect();
        let f0 = build("t", 0, &t, &mut a);
        let f1 = build("s", 1, &s, &mut a);
        let files = [&f0, &f1];
        let idx = SegmentIndex::build(&files);
        let res = idx.find_similar(&files, 1, (100, 150), 5, None);
        assert_eq!(res.len(), 5, "{res:?}");
        assert_sane(&res, 5, (1, 100, 150));
        assert!(res[0].similarity_score > 0.5, "{res:?}");
        // ExactAssigner folds each digit, so number widths make extra templates.
        assert!(res[0].matched_template_count >= 3, "{res:?}");
    }

    #[test]
    fn top_k_larger_than_candidates() {
        let mut rng = Lcg(4);
        let mut a = ExactAssigner::default();
        let steps = flow("upload", 10);
        let mut t: Vec<String> = (0..60)
            .map(|i| format!("other-{} line", letters(i)))
            .collect();
        t.extend(steps.iter().cloned());
        t.extend((0..60).map(|i| format!("other-{} tail", letters(i))));
        let mut s = noises(&mut rng, 20);
        s.extend(steps.iter().cloned());
        let f0 = build("t", 0, &t, &mut a);
        let f1 = build("s", 1, &s, &mut a);
        let files = [&f0, &f1];
        let idx = SegmentIndex::build(&files);
        let res = idx.find_similar(&files, 1, (20, 30), 50, None);
        assert!(!res.is_empty() && res.len() < 50, "{res:?}");
        assert_sane(&res, 50, (1, 20, 30));
        assert_eq!(
            (res[0].target_start_entry, res[0].target_end_entry),
            (60, 70)
        );
        assert!((res[0].similarity_score - 1.0).abs() < 1e-6, "{res:?}");
    }

    #[test]
    fn empty_or_invalid_input_returns_empty() {
        let mut rng = Lcg(5);
        let mut a = ExactAssigner::default();
        let msgs = noises(&mut rng, 50);
        let f0 = build("a", 0, &msgs, &mut a);
        let empty = build("e", 1, &[], &mut a);
        let files = [&f0, &empty];
        let idx = SegmentIndex::build(&files);
        assert!(idx.find_similar(&files, 0, (5, 5), 5, None).is_empty());
        assert!(idx.find_similar(&files, 0, (10, 5), 5, None).is_empty());
        assert!(idx.find_similar(&files, 0, (0, 51), 5, None).is_empty());
        assert!(idx.find_similar(&files, 0, (60, 70), 5, None).is_empty());
        assert!(idx.find_similar(&files, 9, (0, 5), 5, None).is_empty());
        assert!(idx.find_similar(&files, 0, (0, 5), 0, None).is_empty());
        assert!(idx.find_similar(&files, 1, (0, 1), 5, None).is_empty());
        // Whole file selected, only an empty other file: nothing to return.
        assert!(idx.find_similar(&files, 0, (0, 50), 5, None).is_empty());
        // No files at all.
        let none = SegmentIndex::build(&[]);
        assert!(none.find_similar(&[], 0, (0, 1), 5, None).is_empty());
    }

    #[test]
    fn repeat_in_same_file_found_but_not_source_itself() {
        let mut rng = Lcg(6);
        let mut a = ExactAssigner::default();
        let steps = flow("retry", 15);
        let mut m = noises(&mut rng, 50);
        m.extend(steps.iter().cloned());
        m.extend(noises(&mut rng, 100));
        m.extend(steps.iter().cloned());
        m.extend(noises(&mut rng, 50));
        let f0 = build("m", 0, &m, &mut a);
        let files = [&f0];
        let idx = SegmentIndex::build(&files);
        let res = idx.find_similar(&files, 0, (50, 65), 5, None);
        assert_sane(&res, 5, (0, 50, 65));
        assert_eq!(
            (res[0].target_start_entry, res[0].target_end_entry),
            (165, 180)
        );
    }

    #[test]
    fn order_consistency_breaks_ties() {
        let mut rng = Lcg(7);
        let mut a = ExactAssigner::default();
        let steps = flow("sync", 20);
        let mut rev = steps.clone();
        rev.reverse();
        let mut fa = noises(&mut rng, 80);
        fa.extend(rev);
        fa.extend(noises(&mut rng, 80));
        let mut fb = noises(&mut rng, 80);
        fb.extend(steps.iter().cloned());
        fb.extend(noises(&mut rng, 80));
        let mut s = noises(&mut rng, 30);
        s.extend(steps.iter().cloned());
        s.extend(noises(&mut rng, 30));
        let f0 = build("rev", 0, &fa, &mut a);
        let f1 = build("fwd", 1, &fb, &mut a);
        let f2 = build("src", 2, &s, &mut a);
        let files = [&f0, &f1, &f2];
        let idx = SegmentIndex::build(&files);
        let res = idx.find_similar(&files, 2, (30, 50), 5, None);
        assert_sane(&res, 5, (2, 30, 50));
        assert_eq!(res[0].target_file_idx, 1, "{res:?}");
        let r = res
            .iter()
            .find(|m| m.target_file_idx == 0)
            .expect("reversed hit");
        assert!(
            r.similarity_score < res[0].similarity_score - 0.1,
            "{res:?}"
        );
    }

    #[test]
    fn anchor_sets_relative_time() {
        let mut rng = Lcg(8);
        let mut a = ExactAssigner::default();
        let steps = flow("boot", 12);
        let mut g = noises(&mut rng, 300);
        g.extend(steps.iter().cloned());
        g.extend(noises(&mut rng, 50));
        let mut b = noises(&mut rng, 40);
        b.extend(steps.iter().cloned());
        b.extend(noises(&mut rng, 40));
        let good = build("good", 0, &g, &mut a);
        let bad = build("bad", 1, &b, &mut a);
        let files = [&good, &bad];
        let idx = SegmentIndex::build(&files);

        // Without anchor: relative to the good file's first timestamp.
        let res = idx.find_similar(&files, 1, (40, 52), 1, None);
        assert_eq!(res[0].target_start_entry, 300);
        assert_eq!(res[0].rel_time_ms, Some(3000));

        let anchor = make_anchor(&good, 0, 290, &bad, 40);
        assert_eq!(anchor.good_anchor_ts_ms, Some(2900));
        assert_eq!(anchor.bad_anchor_ts_ms, Some(1_000_000 + 400));
        let res = idx.find_similar(&files, 1, (40, 52), 1, Some(&anchor));
        assert_eq!(res[0].rel_time_ms, Some(100));

        // Reverse direction: target is the bad file -> bad side of the anchor.
        let res = idx.find_similar(&files, 0, (300, 312), 1, Some(&anchor));
        assert_eq!(res[0].target_file_idx, 1);
        assert_eq!(res[0].target_start_entry, 40);
        assert_eq!(res[0].rel_time_ms, Some(0));
    }

    #[test]
    fn make_anchor_and_rel_time_edge_cases() {
        let mut a = ExactAssigner::default();
        let f = mock_file(
            "x",
            0,
            &[
                (None, None, "start"),
                (Some(100), None, "a"),
                (None, None, "b"),
                (Some(250), None, "c"),
            ],
            &mut a,
        );
        // Without anchor: relative to first timestamp (100).
        assert_eq!(rel_time_ms(&f, 3, None, false), Some(150));
        assert_eq!(rel_time_ms(&f, 2, None, false), None);
        assert_eq!(rel_time_ms(&f, 99, None, true), None);

        let anc = make_anchor(&f, 0, 2, &f, 0);
        assert_eq!(anc.good_anchor_ts_ms, Some(100)); // nearest earlier
        assert_eq!(anc.bad_anchor_ts_ms, Some(100)); // nearest later
        assert_eq!(
            (anc.good_file_idx, anc.good_entry, anc.bad_entry),
            (0, 2, 0)
        );
        let anc2 = make_anchor(&f, 0, 3, &f, 1);
        assert_eq!(rel_time_ms(&f, 1, Some(&anc2), false), Some(-150));
        assert_eq!(rel_time_ms(&f, 3, Some(&anc2), true), Some(150));

        let oob = make_anchor(&f, 0, 10, &f, 10);
        assert_eq!(oob.good_anchor_ts_ms, None);
        // Anchor without a timestamp falls back to the file's first timestamp.
        assert_eq!(rel_time_ms(&f, 3, Some(&oob), false), Some(150));
    }

    /// `cargo test --release -p logveer-core -- --ignored --nocapture perf_`
    #[test]
    #[ignore]
    fn perf_find_similar_3m_entries() {
        use std::time::Instant;
        const N: usize = 3_000_000;
        const KINDS: usize = 2000;
        let mut rng = Lcg(42);
        let pool: Vec<String> = (0..KINDS)
            .map(|k| format!("svc-{} worker handled request id=42 status=200", letters(k)))
            .collect();
        let steps = flow("payment", 30);
        // Zipf-like skew: kind = KINDS * u^3, so kind 0 is ~8% of all lines.
        let pick = |rng: &mut Lcg| -> usize {
            let u = rng.below(1 << 20) as f64 / (1 << 20) as f64;
            ((u * u * u) * KINDS as f64) as usize
        };
        let mut msgs: Vec<&str> = Vec::with_capacity(N);
        let plants = [400_000usize, 1_200_000, 2_100_000, 2_900_000];
        let mut next_plant = 0;
        while msgs.len() < N {
            if next_plant < plants.len() && msgs.len() >= plants[next_plant] {
                for s in &steps {
                    msgs.push(s);
                    let k = pick(&mut rng);
                    msgs.push(&pool[k]);
                }
                next_plant += 1;
            } else {
                let k = pick(&mut rng);
                msgs.push(&pool[k]);
            }
        }
        let bytes: usize = msgs.iter().map(|m| m.len() + 25).sum();
        let entries: Vec<(Option<i64>, Option<&str>, &str)> = msgs
            .iter()
            .enumerate()
            .map(|(i, m)| (Some(i as i64), None, *m))
            .collect();
        let mut a = ExactAssigner::default();
        let t0 = Instant::now();
        let target = mock_file("big", 0, &entries, &mut a);
        let setup = t0.elapsed();

        let mut src: Vec<&str> = Vec::new();
        for _ in 0..100 {
            let k = pick(&mut rng);
            src.push(&pool[k]);
        }
        for s in &steps[..25] {
            src.push(s);
            let k = pick(&mut rng);
            src.push(&pool[k]);
        }
        for _ in 0..100 {
            let k = pick(&mut rng);
            src.push(&pool[k]);
        }
        let src_entries: Vec<(Option<i64>, Option<&str>, &str)> =
            src.iter().map(|m| (Some(0), None, *m)).collect();
        let source = mock_file("src", 1, &src_entries, &mut a);
        let files = [&target, &source];

        let t0 = Instant::now();
        let idx = SegmentIndex::build(&files);
        let build = t0.elapsed();

        let time = |range: EntryRange| {
            let _ = idx.find_similar(&files, 1, range, 5, None); // warm-up
            let mut v: Vec<f64> = (0..15)
                .map(|_| {
                    let t = Instant::now();
                    let r = idx.find_similar(&files, 1, range, 5, None);
                    std::hint::black_box(r);
                    t.elapsed().as_secs_f64() * 1e3
                })
                .collect();
            v.sort_by(f64::total_cmp);
            (v[v.len() / 2], v[v.len() - 1])
        };
        let res = idx.find_similar(&files, 1, (100, 150), 5, None);
        assert!(
            res.iter().any(|m| plants
                .iter()
                .any(|&p| m.target_start_entry.abs_diff(p) < 10)),
            "{res:?}"
        );
        let (rare_med, rare_max) = time((100, 150));
        let (freq_med, freq_max) = time((0, 50));
        println!(
            "entries={N} (~{} MB) setup={:.2?} build={:.2?}\n\
             find_similar rare-anchor selection: median {rare_med:.3} ms, max {rare_max:.3} ms\n\
             find_similar frequent-only selection: median {freq_med:.3} ms, max {freq_max:.3} ms\n\
             top: {:?}",
            bytes / 1_000_000,
            setup,
            build,
            res.first()
        );
    }
}
