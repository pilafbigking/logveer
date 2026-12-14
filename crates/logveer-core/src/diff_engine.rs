//! Global semantic diff (1 vs N golden baseline), numeric drift, first
//! divergence point and timing regressions. Owner: wave 1 module B.
//!
//! # Rules
//!
//! Counts are compared as *rates* (occurrences per entry), so a bad log that
//! stops early is not reported as "everything dropped".
//!
//! | Category | When |
//! | :--- | :--- |
//! | `OnlyInBad` | template never seen in any baseline |
//! | `OnlyInGood` | seen in a strict majority of baselines, never in the bad file (a template seen in only a minority is baseline noise and ignored) |
//! | `FreqSpike` | bad rate ≥ `freq_ratio` × mean baseline rate, above every baseline, and ≥ 3 occurrences |
//! | `FreqDrop` | bad rate ≤ mean / `freq_ratio`, below every baseline, and ≥ 3 occurrences expected |
//! | `NumericDrift` | otherwise normal, but some numeric slot's bad mean moved by more than `numeric_drift_ratio` (relative) and left the baseline's min..max range |
//!
//! `Normal` templates are not listed in `items`.
//!
//! **Severity** = category base × 1.5 if the pattern reads like an error ×
//! proximity bonus (up to 2×) for templates whose first bad occurrence is
//! near the first divergence point.
//!
//! **First divergence** = first bad entry of a non-muted `OnlyInBad`
//! template; if there is none, the earliest point where a `FreqSpike`
//! template exceeds the most any baseline produced (scaled to length).
//!
//! **Timing**: for each module (thread / tag), consecutive entries A → B form
//! a transition; its delay is compared between baselines and the bad file,
//! by mean and by worst case. Transitions absent from the baselines are left
//! to the template categories.

use crate::bugreport;
use crate::domain::{self, Domain, Platform};
use crate::drain::{Drain, PreparedBatch, SlotStats};
use crate::hint::{self, ProblemHint};
use crate::indexer;
use crate::models::{
    DiffCategory, DiffSummary, EntryRange, FxBuild, IndexedLogFile, LocalDiffResult, LogTemplate,
    NumericDrift, OrderAnomaly, TemplateDiffItem, TimingAnomaly,
};
use std::collections::{BTreeSet, HashMap};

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
    /// A timing anomaly must also be slower by at least this many ms.
    pub timing_min_delta_ms: i64,
    /// Templates the user muted as noise.
    pub muted_templates: Vec<u32>,
    /// Optional user problem description and approximate time.
    pub hint: Option<ProblemHint>,
    /// Field the logs come from; re-weights the ranking only.
    pub domain: Domain,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            max_samples: 5,
            freq_ratio: 3.0,
            numeric_drift_ratio: 0.5,
            timing_ratio: 3.0,
            timing_min_delta_ms: 50,
            muted_templates: Vec::new(),
            hint: None,
            domain: Domain::General,
        }
    }
}

/// Two bugreports from different devices: a template seen on both sides is
/// not ranked by how often each device printed it ("good 2, bad 15" says
/// little across phones), only by whether the good device printed it at all.
const XDEV_COUNT_MUL: f32 = 0.35;
/// Two different devices: a crash / error line the bad device printed in
/// the current boot that the good device printed too ranks as a new line
/// times this.
const XDEV_SEEN_IN_GOOD_MUL: f32 = 0.75;
/// Two different devices: what only the good one printed is mostly the
/// other device's own chatter.
const XDEV_ONLY_IN_GOOD_MUL: f32 = 0.3;

/// Bugreports: report the best-weighted occurrence of a template as its
/// first bad entry when it outweighs the first occurrence this many times.
const RELOCATE_FIRST_RATIO: f32 = 1.15;

/// Max timing anomalies reported.
const MAX_TIMING: usize = 200;
/// Max execution-order inversions reported.
const MAX_ORDER: usize = 50;

/// Diff one bad file against N good baselines. `good[i]` was indexed with
/// `file_idx = i`, `bad` with `file_idx = good.len()`, all through `drain`.
/// `elapsed_ms` is left 0; the caller measures end-to-end time.
pub fn diff(
    good: &[IndexedLogFile],
    bad: &IndexedLogFile,
    drain: &Drain,
    config: &DiffConfig,
) -> DiffSummary {
    let goods: Vec<(usize, &IndexedLogFile, EntryRange)> = good
        .iter()
        .enumerate()
        .map(|(i, f)| (i, f, (0, f.entry_templates.len())))
        .collect();
    let r = analyze(
        &goods,
        bad,
        (0, bad.entry_templates.len()),
        Some(good.len()),
        drain,
        config,
    );
    DiffSummary {
        good_metas: good.iter().map(|f| f.meta.clone()).collect(),
        bad_meta: bad.meta.clone(),
        elapsed_ms: 0,
        total_templates: drain.template_count(),
        first_divergence_bad_entry: r.first_divergence,
        items: r.items,
        timing_anomalies: r.timing,
        order_anomalies: r.order,
        hint_focus_bad_entry: r.hint_focus,
        member_pairs: Vec::new(),
    }
}

/// Diff a range of one good file against a range of the bad file.
/// Numeric drift is not computed for ranges (Drain keeps file-level stats).
pub fn diff_ranges(
    good: &IndexedLogFile,
    good_file_idx: usize,
    good_range: EntryRange,
    bad: &IndexedLogFile,
    bad_range: EntryRange,
    drain: &Drain,
    config: &DiffConfig,
) -> LocalDiffResult {
    let good_range = clamp(good_range, good);
    let bad_range = clamp(bad_range, bad);
    let r = analyze(
        &[(good_file_idx, good, good_range)],
        bad,
        bad_range,
        None,
        drain,
        config,
    );
    LocalDiffResult {
        good_file_idx,
        good_range,
        bad_range,
        good_duration_ms: duration(good, good_range),
        bad_duration_ms: duration(bad, bad_range),
        items: r.items,
        timing_anomalies: r.timing,
    }
}

/// Like [`diff`], restricted to one entry range per good file and one in
/// the bad file (e.g. one logical stream of a bundle), without copying the
/// index. Ranges are clamped; `(0, 0)` leaves a good file out of the
/// stream. Entry indices in the result are file-level, like [`diff`]'s.
/// Numeric drift uses the file-level slot statistics.
pub fn diff_in_ranges(
    good: &[IndexedLogFile],
    good_ranges: &[EntryRange],
    bad: &IndexedLogFile,
    bad_range: EntryRange,
    drain: &Drain,
    config: &DiffConfig,
) -> DiffSummary {
    let goods: Vec<(usize, &IndexedLogFile, EntryRange)> = good
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let r = good_ranges.get(i).copied().unwrap_or((0, 0));
            (i, f, clamp(r, f))
        })
        .collect();
    let r = analyze(
        &goods,
        bad,
        clamp(bad_range, bad),
        Some(good.len()),
        drain,
        config,
    );
    DiffSummary {
        good_metas: good.iter().map(|f| f.meta.clone()).collect(),
        bad_meta: bad.meta.clone(),
        elapsed_ms: 0,
        total_templates: drain.template_count(),
        first_divergence_bad_entry: r.first_divergence,
        items: r.items,
        timing_anomalies: r.timing,
        order_anomalies: r.order,
        hint_focus_bad_entry: r.hint_focus,
        member_pairs: Vec::new(),
    }
}

fn clamp((s, e): EntryRange, f: &IndexedLogFile) -> EntryRange {
    let n = f.entry_templates.len();
    let e = e.min(n);
    (s.min(e), e)
}

fn duration(f: &IndexedLogFile, (s, e): EntryRange) -> Option<i64> {
    let first = f.entry_timestamps.range(s..e).flatten().next()?;
    let last = f.entry_timestamps.range(s..e).rev().flatten().next()?;
    Some(last - first)
}

// ---------------------------------------------------------------------------

#[derive(Default)]
struct TplCount {
    count: usize,
    first: usize,
    samples: Vec<usize>,
}

type SeqPairs = HashMap<(Option<String>, u32, u32), (u64, (usize, usize))>;

struct Side {
    file_idx: usize,
    range: EntryRange,
    counts: HashMap<u32, TplCount>,
    pairs: HashMap<(u32, u32), PairAgg>,
    seq_pairs: SeqPairs,
    /// Entries per module (tag): (total, in the first half of `range`).
    modules: HashMap<String, (usize, usize)>,
}

impl Side {
    fn entries(&self) -> usize {
        (self.range.1 - self.range.0).max(1)
    }
    fn count(&self, t: u32) -> usize {
        self.counts.get(&t).map_or(0, |c| c.count)
    }
    fn rate(&self, t: u32) -> f64 {
        self.count(t) as f64 / self.entries() as f64
    }
}

#[derive(Clone, Copy)]
struct PairAgg {
    count: u64,
    sum: i64,
    max: i64,
    max_pair: (usize, usize),
}

fn scan(file_idx: usize, file: &IndexedLogFile, range: EntryRange, max_samples: usize) -> Side {
    let mut counts: HashMap<u32, TplCount> = HashMap::new();
    let mut pairs: HashMap<(u32, u32), PairAgg> = HashMap::new();
    let mut prev: HashMap<Option<&str>, (u32, usize, i64)> = HashMap::new();
    let mut seq_pairs: SeqPairs = HashMap::new();
    let mut seq_prev: HashMap<Option<&str>, (u32, usize)> = HashMap::new();
    let multi_member = file.meta.members.len() > 1;
    let mut last_member: Option<&str> = None;
    let mut modules: HashMap<&str, (usize, usize), FxBuild> = HashMap::with_hasher(FxBuild);
    let half = range.0 + (range.1 - range.0) / 2;

    for i in range.0..range.1 {
        let t = file.entry_templates[i];
        let c = counts.entry(t).or_insert_with(|| TplCount {
            first: i,
            ..Default::default()
        });
        c.count += 1;
        if c.samples.len() < max_samples {
            c.samples.push(i);
        }

        if multi_member {
            let cur_member = file
                .meta
                .member_for_line(file.line_no(i))
                .map(|(m, _)| m.rel_path.as_str());
            if cur_member != last_member {
                prev.clear();
                seq_prev.clear();
                last_member = cur_member;
            }
        }

        let module = file.entry_modules.get(i);
        if let Some(m) = module {
            let c = modules.entry(m).or_default();
            c.0 += 1;
            if i < half {
                c.1 += 1;
            }
        }
        if let Some(&(pt, pe)) = seq_prev.get(&module) {
            let key = (module.map(str::to_owned), pt, t);
            seq_pairs
                .entry(key)
                .and_modify(|(cnt, _)| *cnt += 1)
                .or_insert((1, (pe, i)));
        }
        seq_prev.insert(module, (t, i));

        let Some(ts) = file.entry_timestamps.get(i) else {
            continue;
        };
        if let Some(&(pt, pe, pts)) = prev.get(&module) {
            let d = ts - pts;
            if d >= 0 {
                let a = pairs.entry((pt, t)).or_insert(PairAgg {
                    count: 0,
                    sum: 0,
                    max: i64::MIN,
                    max_pair: (pe, i),
                });
                a.count += 1;
                a.sum += d;
                if d > a.max {
                    a.max = d;
                    a.max_pair = (pe, i);
                }
            }
        }
        prev.insert(module, (t, i, ts));
    }
    Side {
        file_idx,
        range,
        counts,
        pairs,
        seq_pairs,
        modules: modules
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    }
}

struct Analysis {
    items: Vec<TemplateDiffItem>,
    first_divergence: Option<usize>,
    timing: Vec<TimingAnomaly>,
    order: Vec<OrderAnomaly>,
    hint_focus: Option<usize>,
}

fn analyze(
    goods: &[(usize, &IndexedLogFile, EntryRange)],
    bad_file: &IndexedLogFile,
    bad_range: EntryRange,
    bad_file_idx: Option<usize>,
    drain: &Drain,
    cfg: &DiffConfig,
) -> Analysis {
    let good_files: Vec<&IndexedLogFile> = goods.iter().map(|g| g.1).collect();
    let goods: Vec<Side> = goods
        .iter()
        .map(|&(fi, f, r)| scan(fi, f, r, cfg.max_samples))
        .collect();
    let bad = scan(usize::MAX, bad_file, bad_range, cfg.max_samples);
    let split = platform_split(&goods, &bad, drain);
    // Android bugreports: role (event / state snapshot) and age of each
    // template's best occurrence; counts are not compared across devices.
    let br_weigher = bugreport::Weigher::new(bad_file);
    let br_bad = br_weigher.as_ref().map(|w| w.template_weights(bad_range));
    let br_goods: Vec<Option<HashMap<u32, (f32, usize)>>> = goods
        .iter()
        .zip(&good_files)
        .map(|(g, f)| bugreport::Weigher::new(f).map(|w| w.template_weights(g.range)))
        .collect();
    let cross_device = bugreport::different_devices(&good_files, bad_file);
    let n = goods.len().max(1);
    let muted: BTreeSet<u32> = cfg.muted_templates.iter().copied().collect();
    let freq = cfg.freq_ratio.max(1.0) as f64;

    let mut tids: BTreeSet<u32> = bad.counts.keys().copied().collect();
    for g in &goods {
        tids.extend(g.counts.keys().copied());
    }

    struct Pending {
        template: LogTemplate,
        category: DiffCategory,
        base: f32,
        min_good_first: usize,
        /// Environment multiplier: CI boilerplate, chip-platform-only lines,
        /// templates only some baselines have. 1.0 = none.
        env_mul: f32,
    }
    let mut pending: Vec<Pending> = Vec::new();
    let mut first_div: Option<usize> = None;
    let mut first_div_meaningful: Option<usize> = None;
    // Anchor of the proximity bonus. Like `first_div_meaningful` but CI
    // boilerplate may set it: on CI logs that leaves the anchor at the
    // checkout step, i.e. no proximity bonus for setup-phase lines that
    // happen to precede the failure (CiDiff 100: @1 91% vs 89% when the
    // anchor skips boilerplate too).
    let mut proximity_anchor: Option<usize> = None;
    let mut spike_div: Option<usize> = None;

    for t in tids {
        if muted.contains(&t) {
            continue;
        }
        let bad_count = bad.count(t);
        let good_count: usize = goods.iter().map(|g| g.count(t)).sum();
        let coverage = goods.iter().filter(|g| g.count(t) > 0).count();
        let rates: Vec<f64> = goods.iter().map(|g| g.rate(t)).collect();
        let mean_rate = rates.iter().sum::<f64>() / n as f64;
        let max_rate = rates.iter().copied().fold(0.0, f64::max);
        let min_rate = rates.iter().copied().fold(f64::INFINITY, f64::min);
        let bad_rate = bad.rate(t);

        let drifts = match bad_file_idx {
            Some(bi) if bad_count > 0 && good_count > 0 => {
                numeric_drifts(drain, t, &goods, bi, cfg.numeric_drift_ratio)
            }
            _ => Vec::new(),
        };

        let (category, base) = if cross_device
            && bad_count > 0
            && good_count > 0
            && br_bad
                .as_ref()
                .is_some_and(|ws| ws.get(&t).is_some_and(|x| x.0 >= 1.0))
            && {
                let p = drain.template_pattern(t);
                looks_like_code_crash(p) || looks_like_error(p)
            } {
            // Two different phones: counts are not comparable, so a failure
            // the bad device printed in the current boot ranks like a new
            // line, demoted only because the good device printed it too.
            (
                DiffCategory::FreqSpike,
                (8.0 + 0.3 * (1.0 + bad_count as f32).ln()) * XDEV_SEEN_IN_GOOD_MUL,
            )
        } else if bad_count > 0 && good_count == 0 {
            (
                DiffCategory::OnlyInBad,
                8.0 + 0.3 * (1.0 + bad_count as f32).ln(),
            )
        } else if bad_count == 0 && good_count > 0 {
            if coverage * 3 >= goods.len() * 2 {
                (DiffCategory::OnlyInGood, 6.0 * coverage as f32 / n as f32)
            } else {
                continue;
            }
        } else {
            let ratio = bad_rate / mean_rate.max(f64::MIN_POSITIVE);
            let expected = mean_rate * bad.entries() as f64;
            if ratio >= freq && bad_rate > max_rate && bad_count >= 3 {
                let r = ratio.min(1024.0) as f32;
                (DiffCategory::FreqSpike, 3.0 + r.log2())
            } else if ratio <= 1.0 / freq && bad_rate < min_rate && expected >= 3.0 {
                let r = (1.0 / ratio.max(1.0 / 1024.0)) as f32;
                (DiffCategory::FreqDrop, 2.0 + r.log2())
            } else if !drifts.is_empty() {
                let m = drifts
                    .iter()
                    .map(|d| d.drift_ratio.abs())
                    .fold(0.0, f64::max)
                    .min(20.0) as f32;
                (DiffCategory::NumericDrift, 2.0 + m / 4.0)
            } else {
                continue;
            }
        };

        let pattern = drain.template_pattern(t).to_owned();
        let bad_tc = bad.counts.get(&t);
        let mut env_mul = 1.0;
        let ci_noise = looks_like_ci_noise(&pattern);
        if ci_noise {
            env_mul *= CI_NOISE_MUL;
        }
        if let Some(sp) = split {
            env_mul *= platform_noise_mul(
                sp,
                t,
                &category,
                &pattern,
                &goods,
                &good_files,
                &bad,
                bad_file,
            );
        }
        if goods.len() >= 2
            && coverage > 0
            && coverage < goods.len()
            && matches!(
                category,
                DiffCategory::FreqSpike | DiffCategory::NumericDrift | DiffCategory::OnlyInGood
            )
            && !looks_like_error(&pattern)
            && !looks_like_code_crash(&pattern)
        {
            env_mul *= PARTIAL_BASELINE_MUL;
        }
        let mut best_bad = None;
        if let Some(ws) = &br_bad
            && let Some(&(w, e)) = ws.get(&t)
        {
            env_mul *= w;
            best_bad = Some(e);
        } else if category == DiffCategory::OnlyInGood {
            let w = br_goods
                .iter()
                .flatten()
                .filter_map(|ws| ws.get(&t).map(|x| x.0))
                .fold(None, |a: Option<f32>, w| Some(a.map_or(w, |a| a.max(w))));
            if let Some(w) = w {
                env_mul *= w;
            }
        }
        if cross_device {
            env_mul *= match category {
                DiffCategory::OnlyInGood => XDEV_ONLY_IN_GOOD_MUL,
                // Seen-on-both failures were scored above.
                DiffCategory::FreqSpike
                    if looks_like_code_crash(&pattern) || looks_like_error(&pattern) =>
                {
                    1.0
                }
                DiffCategory::FreqSpike | DiffCategory::FreqDrop | DiffCategory::NumericDrift => {
                    XDEV_COUNT_MUL
                }
                _ => 1.0,
            };
        }
        if category == DiffCategory::OnlyInBad
            && let Some(c) = bad_tc
        {
            first_div = Some(first_div.map_or(c.first, |d: usize| d.min(c.first)));
            let meaningful = !looks_like_comment_or_config(&pattern)
                && (looks_like_error(&pattern)
                    || looks_like_code_crash(&pattern)
                    || !looks_like_env_or_banner_noise(&pattern));
            let min = |v: Option<usize>| Some(v.map_or(c.first, |d: usize| d.min(c.first)));
            if meaningful && env_mul >= 1.0 {
                first_div_meaningful = min(first_div_meaningful);
            }
            if meaningful && (env_mul >= 1.0 || (ci_noise && env_mul >= CI_NOISE_MUL)) {
                proximity_anchor = min(proximity_anchor);
            }
        }
        if category == DiffCategory::FreqSpike {
            // Occurrence number at which the bad file exceeds every baseline.
            let allowed = goods
                .iter()
                .map(|g| g.rate(t) * bad.entries() as f64)
                .fold(0.0, f64::max)
                .ceil() as usize;
            if let Some(pos) = nth_in_range(bad_file, t, bad_range, allowed) {
                spike_div = Some(spike_div.map_or(pos, |d: usize| d.min(pos)));
            }
        }

        let mut sample_good = Vec::new();
        let mut first_good = None;
        let mut min_good_first = usize::MAX;
        for g in &goods {
            if let Some(c) = g.counts.get(&t) {
                min_good_first = min_good_first.min(c.first);
                if first_good.is_none() {
                    first_good = Some((g.file_idx, c.first));
                }
                for &e in &c.samples {
                    if sample_good.len() < cfg.max_samples {
                        sample_good.push((g.file_idx, e));
                    }
                }
            }
        }
        pending.push(Pending {
            template: LogTemplate {
                template_id: t,
                pattern,
                good_count,
                good_file_coverage: coverage,
                good_total_files: goods.len(),
                bad_count,
                first_good_entry: first_good,
                // Bugreports: when the first occurrence sits in a much less
                // relevant part (an old ANR copy, a state dump, days ago),
                // point at the most relevant one instead.
                first_bad_entry: bad_tc.map(|c| match (best_bad, &br_weigher, &br_bad) {
                    (Some(e), Some(w), Some(ws))
                        if e != c.first
                            && ws.get(&t).is_some_and(|x| {
                                x.0 >= RELOCATE_FIRST_RATIO * w.entry_weight(c.first)
                            }) =>
                    {
                        e
                    }
                    _ => c.first,
                }),
                sample_good_entries: sample_good,
                sample_bad_entries: {
                    let mut v = bad_tc.map(|c| c.samples.clone()).unwrap_or_default();
                    // Bugreports: the most relevant occurrence (recent event
                    // rather than an old ANR copy) is among the samples, and
                    // far less relevant ones (see `RELOCATE_FIRST_RATIO`) are not.
                    if let (Some(e), Some(w), Some(bw)) = (
                        best_bad,
                        &br_weigher,
                        br_bad.as_ref().and_then(|ws| ws.get(&t)).map(|x| x.0),
                    ) {
                        v.retain(|&x| w.entry_weight(x) * RELOCATE_FIRST_RATIO > bw);
                        if !v.contains(&e) {
                            if v.len() >= cfg.max_samples.max(1) {
                                v.pop();
                            }
                            v.push(e);
                            v.sort_unstable();
                        }
                    }
                    v
                },
                numeric_drifts: drifts,
            },
            category,
            base,
            min_good_first,
            env_mul,
        });
    }

    // When the bad run aborted far earlier than the baselines after hitting a
    // divergence, suppress tail templates that only appear past the point where
    // the bad run stopped (unless they are concise lifecycle milestones).
    let mean_good_entries = goods.iter().map(|g| g.entries()).sum::<usize>() as f64 / n as f64;
    if first_div.is_some() && bad.entries() > 0 && (bad.entries() as f64) * 3.0 < mean_good_entries
    {
        let reached_limit = bad.entries() + (bad.entries() / 10).min(200);
        pending.retain(|p| {
            p.category != DiffCategory::OnlyInGood
                || p.min_good_first <= reached_limit
                || looks_like_milestone(&p.template.pattern)
        });
    }

    // Also suppress singleton OnlyInGood floods occurring well after the first
    // divergence even when the bad run is longer (e.g. a boot-looping or
    // divergent branch where the good run continued printing unique paths).
    if let Some(div) = first_div {
        let oig_count = pending
            .iter()
            .filter(|p| p.category == DiffCategory::OnlyInGood)
            .count();
        if oig_count > 200 {
            let flood_limit = div.saturating_add(200);
            pending.retain(|p| {
                p.category != DiffCategory::OnlyInGood
                    || p.template.good_count > n
                    || p.min_good_first <= flood_limit
                    || looks_like_milestone(&p.template.pattern)
            });
        }
    }

    let active_hint = cfg.hint.as_ref().filter(|h| !h.is_empty());
    let hint_target_ms =
        active_hint.and_then(|h| hint::resolve_time_hint(&h.approx_time, bad_file));
    let hint_focus = hint_target_ms.and_then(|t| hint::closest_entry_for_time(bad_file, t));
    let hint_terms = active_hint.map(|h| hint::extract_hint_terms(&h.description));

    let first_divergence = first_div_meaningful.or(first_div).or(spike_div);
    let anchor = proximity_anchor.or(first_div).or(spike_div);
    let mut items: Vec<TemplateDiffItem> = pending
        .into_iter()
        .map(|p| {
            let mut s = p.base * p.env_mul;
            let is_comment_cfg = looks_like_comment_or_config(&p.template.pattern);
            let is_err = !is_comment_cfg && looks_like_error(&p.template.pattern);
            let is_crash = !is_comment_cfg && looks_like_code_crash(&p.template.pattern);
            if is_err {
                s *= 1.5;
            }
            if is_crash {
                if p.category == DiffCategory::OnlyInBad {
                    s *= 1.45;
                } else if p.category == DiffCategory::FreqSpike {
                    s *= 1.3;
                }
            }
            if is_comment_cfg {
                s *= 0.35;
            } else if !is_err
                && !is_crash
                && matches!(
                    p.category,
                    DiffCategory::OnlyInBad | DiffCategory::OnlyInGood
                )
                && looks_like_env_or_banner_noise(&p.template.pattern)
            {
                s *= 0.45;
            }
            if let (Some(d), Some(f)) = (anchor, p.template.first_bad_entry) {
                s *= 1.0 + 1.0 / (1.0 + f.abs_diff(d) as f32 / 50.0);
            }
            s *= cfg.domain.weight(&p.template.pattern);
            let hint_reasons = if let (Some(h), Some(terms)) = (active_hint, hint_terms.as_ref()) {
                let (mul, reasons) = hint::score_item_hint(
                    h,
                    terms,
                    hint_target_ms,
                    p.template.template_id,
                    &p.template.pattern,
                    bad_file,
                    &p.template.sample_bad_entries,
                );
                s *= mul;
                reasons
            } else {
                Vec::new()
            };
            TemplateDiffItem {
                template: p.template,
                category: p.category,
                severity_score: s,
                hint_reasons,
            }
        })
        .collect();
    let by_score = |a: &TemplateDiffItem, b: &TemplateDiffItem| {
        b.severity_score
            .total_cmp(&a.severity_score)
            .then(a.template.template_id.cmp(&b.template.template_id))
    };
    items.sort_by(by_score);
    // Second pass over the leading candidates only (it reads raw entry text):
    // weight by the record's own log level and demote content-free lines
    // (separators, bare section headers). Tuned on hand-labelled large logs.
    // Also: a run usually stops at its failure, so terminal failures (assertion,
    // segfault, fatal exception, build step error) and error lines in the last
    // tenth of the bad range move up.
    let (bad_s, bad_e) = bad_range;
    let tail_from = bad_e.saturating_sub((bad_e.saturating_sub(bad_s)) / 10);
    for it in items.iter_mut().take(LEVEL_PASS_ITEMS) {
        let mut f = 1.0;
        if let Some(e) = it.template.first_bad_entry
            && let Ok(txt) = indexer::read_entry_text(bad_file, e)
        {
            let first = txt.lines().next().unwrap_or("");
            f *= level_weight(record_level(first));
            let low = first.to_ascii_lowercase();
            if looks_like_config_dump(&txt) {
                // A settings block (`Video:` + indented `Key: value` lines) is not
                // an event, even when a setting is called "fatal error hints".
                f *= CONFIG_DUMP_MUL;
            } else {
                let terminal = looks_like_terminal_failure(&low);
                if terminal {
                    f *= TERMINAL_MUL;
                }
                if e >= tail_from && (terminal || looks_like_error(&low)) {
                    f *= TAIL_ERROR_MUL;
                }
            }
        }
        if looks_content_free(&it.template.pattern) {
            f *= 0.4;
        }
        it.severity_score *= f;
    }
    items.sort_by(by_score);
    // A drifting number points at the first line, which may be long before
    // the values changed: point at where they left the baseline range instead.
    for it in items.iter_mut().take(LEVEL_PASS_ITEMS) {
        if it.category != DiffCategory::NumericDrift {
            continue;
        }
        let t = it.template.template_id;
        let Some(d) = it
            .template
            .numeric_drifts
            .iter()
            .max_by(|a, b| a.drift_ratio.abs().total_cmp(&b.drift_ratio.abs()))
        else {
            continue;
        };
        let mut g = SlotStats::default();
        for side in &goods {
            if let Some(st) = drain.numeric_stats(t, side.file_idx).get(d.slot_index) {
                g.merge(st);
            }
        }
        if g.count == 0 {
            continue;
        }
        if let Some(e) = drift_onset(bad_file, bad_range, t, d.slot_index, (g.min, g.max), drain)
            && it.template.first_bad_entry != Some(e)
        {
            it.template.first_bad_entry = Some(e);
            let v = &mut it.template.sample_bad_entries;
            if !v.contains(&e) {
                if v.len() >= cfg.max_samples.max(1) {
                    v.pop();
                }
                v.push(e);
                v.sort_unstable();
            }
        }
    }

    let mut timing = timing_anomalies(&goods, &bad, bad_file, drain, cfg, &muted);
    let mut order = order_anomalies(&goods, &bad, drain, &muted);
    if let Some(target) = hint_target_ms {
        let win = active_hint
            .and_then(|h| h.time_window_secs)
            .unwrap_or(60)
            .max(5) as i64
            * 1000;
        let near = |e: usize| {
            bad_file
                .entry_timestamps
                .get(e)
                .is_some_and(|t| (t - target).abs() <= win)
        };
        timing.sort_by(|a, b| {
            near(b.bad_entry_pair.1)
                .cmp(&near(a.bad_entry_pair.1))
                .then(b.ratio.total_cmp(&a.ratio))
                .then(b.bad_delta_ms.cmp(&a.bad_delta_ms))
        });
        order.sort_by(|a, b| {
            near(b.bad_entry_pair.0)
                .cmp(&near(a.bad_entry_pair.0))
                .then(b.bad_count.cmp(&a.bad_count))
        });
    }
    let first_divergence =
        first_divergence.or_else(|| order.iter().map(|o| o.bad_entry_pair.0).min());
    Analysis {
        items,
        first_divergence,
        timing,
        order,
        hint_focus,
    }
}

/// Sampled reads when locating where a numeric drift starts (each reads one
/// entry from disk), before the exact entry is found between two samples.
const ONSET_SAMPLES: usize = 2000;
/// Values after a candidate onset that are checked: most must be out of range too.
const ONSET_RUN: usize = 8;

/// First entry of template `t` in `range` from which the number in slot `slot`
/// stays outside the baseline range `(lo, hi)` (most of the next few values
/// are outside too). None when it never does, or only in the first entry.
fn drift_onset(
    f: &IndexedLogFile,
    (s, e): EntryRange,
    t: u32,
    slot: usize,
    (lo, hi): (f64, f64),
    drain: &Drain,
) -> Option<usize> {
    let pos: Vec<usize> = match f.template_index.get(&t) {
        Some(p) if !f.meta.low_memory => {
            let a = p.partition_point(|&x| (x as usize) < s);
            let b = p.partition_point(|&x| (x as usize) < e);
            p[a..b].iter().map(|&x| x as usize).collect()
        }
        _ => (s..e.min(f.entry_templates.len()))
            .filter(|&i| f.entry_templates[i] == t)
            .collect(),
    };
    if pos.len() < 2 {
        return None;
    }
    let mut batch = PreparedBatch::default();
    let mut out = |entry: usize| -> Option<bool> {
        let msg = indexer::read_entry_message(f, entry).ok()?;
        batch.clear();
        batch.push(drain.config.depth, &msg);
        let v = batch
            .numbers(0)
            .iter()
            .find(|&&(p, _)| p as usize == slot)?
            .1;
        Some(v < lo || v > hi)
    };
    // Index into `idx` of the first value that is out of range and followed
    // by mostly out-of-range values.
    let first_sustained = |flags: &[Option<bool>]| -> Option<usize> {
        (0..flags.len()).find(|&i| {
            if flags[i] != Some(true) {
                return false;
            }
            let next: Vec<bool> = flags[i + 1..]
                .iter()
                .flatten()
                .take(ONSET_RUN)
                .copied()
                .collect();
            next.iter().filter(|&&x| x).count() * 2 >= next.len()
        })
    };
    let stride = pos.len().div_ceil(ONSET_SAMPLES).max(1);
    let sampled: Vec<usize> = (0..pos.len()).step_by(stride).collect();
    let flags: Vec<Option<bool>> = sampled.iter().map(|&k| out(pos[k])).collect();
    let k = sampled[first_sustained(&flags)?];
    // Exact occurrence between the previous sample and this one.
    let from = k.saturating_sub(stride - 1);
    let to = (k + ONSET_RUN + 1).min(pos.len());
    let dense: Vec<Option<bool>> = (from..to).map(|j| out(pos[j])).collect();
    let j = from + first_sustained(&dense).unwrap_or(k - from);
    (j > 0).then_some(pos[j])
}

/// Entry index of the `k`-th (0-based) occurrence of `t` inside `range`.
fn nth_in_range(f: &IndexedLogFile, t: u32, (s, e): EntryRange, k: usize) -> Option<usize> {
    if !f.meta.low_memory {
        let pos = f.template_index.get(&t)?;
        let lo = pos.partition_point(|&p| (p as usize) < s);
        return pos.get(lo + k).map(|&p| p as usize).filter(|&p| p < e);
    }
    if s == 0
        && let Some(pos) = f.template_index.get(&t)
        && k < pos.len()
    {
        let p = pos[k] as usize;
        if p < e {
            return Some(p);
        }
    }
    let mut seen = 0usize;
    for (idx, &tid) in f.entry_templates[s..e].iter().enumerate() {
        if tid == t {
            if seen == k {
                return Some(s + idx);
            }
            seen += 1;
        }
    }
    None
}

/// Baseline value count up to which a slot counts as a small sample.
const FEW_VALUES: u64 = 5;

fn numeric_drifts(
    drain: &Drain,
    t: u32,
    goods: &[Side],
    bad_idx: usize,
    ratio: f64,
) -> Vec<NumericDrift> {
    let bad = drain.numeric_stats(t, bad_idx);
    let mut out = Vec::new();
    for (pos, b) in bad.iter().enumerate() {
        if b.count == 0 {
            continue;
        }
        let mut g = SlotStats::default();
        for side in goods {
            if let Some(s) = drain.numeric_stats(t, side.file_idx).get(pos) {
                g.merge(s);
            }
        }
        if g.count == 0 {
            continue;
        }
        let (gm, bm) = (g.mean(), b.mean());
        let denom = if gm.abs() < 1.0 && (bm - gm).abs() >= 0.05 {
            gm.abs().max(0.05)
        } else {
            gm.abs().max(1.0)
        };
        let drift = (bm - gm) / denom;
        let outside = bm > g.max || bm < g.min;
        // Few baseline values that already disagree say little about the
        // normal spread (frame times, startup ms): then ask for a jump twice
        // as large that also lands at least one baseline range away. A value
        // that is the same in every baseline (`state=4`) needs no margin.
        let range = g.max - g.min;
        let few_and_varied = g.count <= FEW_VALUES && range > 0.0;
        // Few values spread wider than their own mean are ids (object
        // hashes), not measurements, and never drift. Tightly clustered
        // baselines (spread <= 20% of mean, bad >= 3x spread outside) are real
        // shifts even with <= 5 baseline samples.
        let margin = (bm - g.max).max(g.min - bm);
        let tight_baseline = g.count >= 3 && range <= 0.20 * gm.abs() && margin >= 3.0 * range;
        let tight_moderate =
            g.count >= 3 && range > 0.0 && range <= 0.15 * gm.abs() && margin >= 3.5 * range;
        let eff_ratio = if tight_moderate {
            ratio.min(0.35)
        } else {
            ratio
        };
        let far = !few_and_varied
            || tight_baseline
            || (drift.abs() >= 2.0 * ratio && margin >= range && range <= gm.abs());
        let mean_drift = drift.abs() > eff_ratio && outside && far;

        // Also catch transient burst spikes (e.g. a brief CPU/latency spike
        // affecting only 2-5% of entries so the global mean barely moves, while
        // bad_max surges >= 5x above a stable multi-sample baseline max).
        let peak_spike = !mean_drift
            && g.count >= 20
            && b.count >= 5
            && g.max >= 0.0
            && b.max > g.max
            && g.max <= 20.0 * gm.abs().max(0.05)
            && b.max >= 5.0 * g.max.max(0.05)
            && (b.max - g.max) >= 5.0 * range.max(0.05);

        if mean_drift || peak_spike {
            let reported_ratio = if mean_drift {
                drift
            } else {
                (b.max - g.max) / g.max.max(0.05)
            };
            out.push(NumericDrift {
                slot_index: pos,
                good_mean: gm,
                bad_mean: bm,
                good_max: g.max,
                bad_max: b.max,
                drift_ratio: reported_ratio,
            });
        }
    }
    out
}

fn timing_anomalies(
    goods: &[Side],
    bad: &Side,
    bad_file: &IndexedLogFile,
    drain: &Drain,
    cfg: &DiffConfig,
    muted: &BTreeSet<u32>,
) -> Vec<TimingAnomaly> {
    let mut good: HashMap<(u32, u32), PairAgg> = HashMap::new();
    for g in goods {
        for (k, a) in &g.pairs {
            good.entry(*k)
                .and_modify(|x| {
                    x.count += a.count;
                    x.sum += a.sum;
                    if a.max > x.max {
                        x.max = a.max;
                        x.max_pair = a.max_pair;
                    }
                })
                .or_insert(*a);
        }
    }
    let ratio_min = cfg.timing_ratio.max(1.0) as f64;
    let mut out = Vec::new();
    for (&(from, to), b) in &bad.pairs {
        if muted.contains(&from) || muted.contains(&to) {
            continue;
        }
        let Some(g) = good.get(&(from, to)) else {
            continue;
        };
        let g_mean = g.sum as f64 / g.count as f64;
        let b_mean = b.sum as f64 / b.count as f64;
        let by_mean = b_mean >= ratio_min * g_mean.max(1.0)
            && b_mean - g_mean >= cfg.timing_min_delta_ms as f64;
        let by_max = b.max as f64 >= ratio_min * (g.max as f64).max(1.0)
            && b.max - g.max >= cfg.timing_min_delta_ms;
        let (gd, bd) = if by_max {
            (g.max, b.max)
        } else if by_mean {
            (g_mean.round() as i64, b_mean.round() as i64)
        } else {
            continue;
        };
        let member = bad_file
            .meta
            .member_for_line(bad_file.line_no(b.max_pair.1))
            .map(|(m, _)| m.normalized_name.clone())
            .or_else(|| bad_file.entry_modules.get(b.max_pair.1).map(str::to_owned));
        out.push(TimingAnomaly {
            from_template_id: from,
            to_template_id: to,
            from_pattern: drain.template_pattern(from).to_owned(),
            to_pattern: drain.template_pattern(to).to_owned(),
            good_delta_ms: gd,
            bad_delta_ms: bd,
            ratio: (bd as f64 / (gd as f64).max(1.0)) as f32,
            good_entry_pair: g.max_pair,
            bad_entry_pair: b.max_pair,
            member,
        });
    }
    out.sort_by(|a, b| {
        b.ratio
            .total_cmp(&a.ratio)
            .then(b.bad_delta_ms.cmp(&a.bad_delta_ms))
            .then(a.from_template_id.cmp(&b.from_template_id))
            .then(a.to_template_id.cmp(&b.to_template_id))
    });
    out.truncate(MAX_TIMING);
    out
}

fn order_anomalies(
    goods: &[Side],
    bad: &Side,
    drain: &Drain,
    muted: &BTreeSet<u32>,
) -> Vec<OrderAnomaly> {
    if goods.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for ((module, from, to), &(bad_count, bad_pair)) in &bad.seq_pairs {
        if from == to || muted.contains(from) || muted.contains(to) {
            continue;
        }
        // Strict inversion: in bad we saw `from -> to` and never `to -> from`,
        // while in every good baseline `to -> from` occurred and `from -> to` never did.
        if bad.seq_pairs.contains_key(&(module.clone(), *to, *from)) {
            continue;
        }
        let mut good_count = 0u64;
        let mut good_pair = (0usize, 0usize);
        let mut ok = true;
        for g in goods {
            if g.seq_pairs.contains_key(&(module.clone(), *from, *to)) {
                ok = false;
                break;
            }
            if let Some(&(cnt, pair)) = g.seq_pairs.get(&(module.clone(), *to, *from)) {
                good_count += cnt;
                if good_pair == (0, 0) {
                    good_pair = pair;
                }
            } else {
                ok = false;
                break;
            }
        }
        if !ok || good_count == 0 {
            continue;
        }
        out.push(OrderAnomaly {
            from_template_id: *from,
            to_template_id: *to,
            from_pattern: drain.template_pattern(*from).to_owned(),
            to_pattern: drain.template_pattern(*to).to_owned(),
            module: module.clone(),
            good_entry_pair: good_pair,
            bad_entry_pair: bad_pair,
            good_count,
            bad_count,
        });
    }
    out.sort_by(|a, b| {
        b.bad_count
            .cmp(&a.bad_count)
            .then(a.bad_entry_pair.0.cmp(&b.bad_entry_pair.0))
            .then(a.from_template_id.cmp(&b.from_template_id))
            .then(a.to_template_id.cmp(&b.to_template_id))
    });
    out.truncate(MAX_ORDER);
    out
}

// ---------------------------------------------------------------------------
// Environment differences: lines that differ only because the two runs were
// set up differently (CI trigger, chip platform, baseline variance). They are
// moved down, never removed, and never count as the first divergence.

/// CI runner / checkout / dependency-setup boilerplate and echoed script
/// source.
const CI_NOISE_MUL: f32 = 0.35;
/// Lines printed only by one chip vendor's BSP when the two logs come from
/// different platforms.
const PLATFORM_MUL: f32 = 0.3;
/// Templates that only some of several baselines have (run-to-run variance).
const PARTIAL_BASELINE_MUL: f32 = 0.6;

/// Echoed shell script source (`echo "..."`, `if [ ... ]; then`, `fi`,
/// `export X=...`, `exit 1`, GitHub's `##[group]Run ...` step header and
/// `shell: /usr/bin/bash -e {0}` lines): the run printing its own script, not
/// an event. True even when the source mentions errors (`echo "::error ..."`);
/// the real error line follows separately. `low` is lower-case.
fn looks_like_shell_source(low: &str) -> bool {
    let t = low.trim();
    let t = t.strip_prefix("+ ").unwrap_or(t).trim_start();
    const PREFIXES: &[&str] = &[
        "echo ",
        "echo\t",
        "printf \"",
        "printf '",
        "if [",
        "if test ",
        "if ! ",
        "elif ",
        "while [",
        "while true",
        "until ",
        "export ",
        "set -e",
        "set -x",
        "set -u",
        "set -o",
        "set +e",
        "set +x",
        "shopt ",
        "##[group]run ",
        "shell: /usr/bin/bash",
        "shell: /bin/bash",
        "shell: bash",
        "shell: sh",
        "shell: /bin/sh",
        "shell: pwsh",
        "shell: c:\\",
    ];
    if PREFIXES.iter().any(|p| t.starts_with(p)) {
        return true;
    }
    if matches!(
        t,
        "then" | "else" | "fi" | "done" | "do" | "esac" | "{" | "}" | "fi;" | "done;"
    ) {
        return true;
    }
    if let Some(rest) = t.strip_prefix("exit ") {
        let r = rest.trim();
        return r == "<*>" || (!r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
    }
    if let Some(rest) = t.strip_prefix("for ") {
        return rest.contains(" in ") && (rest.ends_with("; do") || rest.ends_with(';'));
    }
    false
}

/// GitHub Actions / GitLab runner and checkout chatter, cache and
/// dependency-install progress: present or not depending on how the run was
/// triggered (pull request vs push, cache hit vs miss). Real errors in these
/// phases (`##[error]`, `npm ERR!`, failed downloads) are not noise.
fn looks_like_ci_noise(pattern: &str) -> bool {
    let low = pattern.trim().to_ascii_lowercase();
    if looks_like_shell_source(&low) {
        return true;
    }
    if low.starts_with("##[error]")
        || low.starts_with("::error")
        || looks_like_error(&low)
        || looks_like_code_crash(&low)
    {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "::add-matcher::",
        "::remove-matcher",
        "::group::",
        "::endgroup::",
        "::add-mask::",
        "##[group]",
        "##[endgroup]",
        "##[add-matcher]",
        "secret source:",
        "note: switching to '",
        "you are in 'detached head' state",
        "changes and commit them, and you can discard",
        "state without impacting any branches",
        "if you want to create a new branch to retain",
        "do so (now or later) by using -c",
        "git switch -c",
        "or undo this operation with",
        "git switch -",
        "turn off this advice by setting",
        "head is now at ",
        "/usr/bin/git ",
        "[command]/usr/bin/git ",
        "\"c:\\program files\\git\\bin\\git.exe\"",
        "git version ",
        "switched to a new branch",
        "switched to branch",
        "reset branch '",
        "receiving objects:",
        "resolving deltas:",
        "remote: counting objects",
        "remote: compressing objects",
        "remote: enumerating objects",
        "remote: total ",
        "cloning into '",
        "from https://github.com/",
        "* [new ",
        "* branch ",
        "syncing repository:",
        "getting git version info",
        "initializing the repository",
        "disabling automatic garbage collection",
        "setting up auth",
        "fetching the repository",
        "determining the checkout info",
        "checking out the ref",
        "temporarily overriding home",
        "adding repository directory to the temporary git global config",
        "deleting the contents of",
        "cleaning up orphan processes",
        "post job cleanup",
        "persisting credentials",
        "getting action download info",
        "download action repository",
        "download immutable action package",
        "prepare workflow directory",
        "prepare all required actions",
        "complete job name",
        "job is about to start running",
        "current runner version",
        "runner image provisioner",
        "image release:",
        "included software:",
        "github_token permissions",
        "requested labels:",
        "job defined at:",
        "waiting for a runner",
        "hint: ",
        "cache restored",
        "cache not found",
        "cache hit",
        "cache saved",
        "cache size:",
        "post run actions/",
        "post cache ",
        "requirement already satisfied",
        "collecting ",
        "installing collected packages",
        "successfully installed",
        "using cached ",
        "reading package lists",
        "building dependency tree",
        "reading state information",
        "selecting previously unselected package",
        "preparing to unpack",
        "unpacking ",
        "processing triggers for",
        "go: downloading ",
        "npm warn deprecated",
        "pulling fs layer",
        "pull complete",
        "verifying checksum",
        "download complete",
        "digest: sha256:",
        "status: downloaded newer image",
    ];
    if PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    if matches!(
        low.as_str(),
        "hint:" | "branch 'main' set up to track 'origin/main'."
    ) {
        return true;
    }
    // `Received 1234 of 5678 (21.7%), 1.2 MBs/sec`, `Get:12 http://...`,
    // `Hit:3 http://...`, `branch 'x' set up to track 'origin/x'.`
    (low.starts_with("received ") && low.contains(" of ") && low.contains("mbs/sec"))
        || ((low.starts_with("get:") || low.starts_with("hit:") || low.starts_with("ign:"))
            && low.contains("http"))
        || (low.starts_with("branch '") && low.contains("set up to track"))
}

/// Dominant chip vendor of the baselines and of the bad log, when they
/// differ clearly: each side has its own vendor in at least 0.2% of entries
/// (and 10 entries), and shows the other side's vendor at under a tenth of
/// that rate. Counted from tags and template patterns.
fn platform_split(goods: &[Side], bad: &Side, drain: &Drain) -> Option<(Platform, Platform)> {
    let score = |sides: &[&Side]| -> ([f64; 4], usize) {
        let mut c = [0usize; 4];
        let mut entries = 0;
        for s in sides {
            entries += s.entries();
            for (m, &(n, _)) in &s.modules {
                if let Some(p) = Platform::of_text(m) {
                    c[p as usize] += n;
                }
            }
            for (&t, tc) in &s.counts {
                if let Some(p) = Platform::of_text(drain.template_pattern(t)) {
                    c[p as usize] += tc.count;
                }
            }
        }
        let e = entries.max(1) as f64;
        (c.map(|x| x as f64 / e), entries)
    };
    let (g, ge) = score(&goods.iter().collect::<Vec<_>>());
    let (b, be) = score(&[bad]);
    let dominant = |r: &[f64; 4], entries: usize| -> Option<usize> {
        let (i, &v) = r.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1))?;
        (v >= 0.002 && v * entries as f64 >= 10.0).then_some(i)
    };
    let (gi, bi) = (dominant(&g, ge)?, dominant(&b, be)?);
    if gi == bi || g[bi] * 10.0 > b[bi] || b[gi] * 10.0 > g[gi] {
        return None;
    }
    Some((Platform::ALL[gi], Platform::ALL[bi]))
}

/// Last entry of template `t` inside `range`, when the file keeps positions.
fn last_in_range(f: &IndexedLogFile, t: u32, (s, e): EntryRange) -> Option<usize> {
    if f.meta.low_memory {
        return None;
    }
    let pos = f.template_index.get(&t)?;
    let hi = pos.partition_point(|&p| (p as usize) < e);
    pos[..hi].last().map(|&p| p as usize).filter(|&p| p >= s)
}

/// Multiplier for a one-sided template when the two sides run on different
/// chip platforms (`split`): lines from the vendor's own tags or drivers
/// (`mtk_charger`, `vendor.qti.*`, `kgsl`), and lines from a tag that only
/// this side has, is steady over its whole log and is spread over time,
/// move down. Platform-neutral tags (framework, runtime, crash reports,
/// telephony) and error-level lines keep their weight, except vendor errors
/// that repeat steadily from the first to the last quarter of the log
/// (background complaints of that BSP, not the failure).
#[allow(clippy::too_many_arguments)]
fn platform_noise_mul(
    split: (Platform, Platform),
    t: u32,
    category: &DiffCategory,
    pattern: &str,
    goods: &[Side],
    good_files: &[&IndexedLogFile],
    bad: &Side,
    bad_file: &IndexedLogFile,
) -> f32 {
    let (own, file, others): (&Side, &IndexedLogFile, Vec<&Side>) = match category {
        DiffCategory::OnlyInBad => (bad, bad_file, goods.iter().collect()),
        DiffCategory::OnlyInGood => {
            let Some(i) = goods.iter().position(|g| g.count(t) > 0) else {
                return 1.0;
            };
            (&goods[i], good_files[i], vec![bad])
        }
        _ => return 1.0,
    };
    let Some(tc) = own.counts.get(&t) else {
        return 1.0;
    };
    let first = tc.first;
    let module = file.entry_modules.get(first);
    if module.is_some_and(domain::is_platform_neutral_tag) {
        return 1.0;
    }
    let vendor = module
        .and_then(Platform::of_text)
        .or_else(|| Platform::of_text(pattern))
        .is_some_and(|p| p == split.0 || p == split.1);
    let single_module = module.is_some_and(|m| {
        others.iter().all(|o| !o.modules.contains_key(m))
            && own
                .modules
                .get(m)
                .is_some_and(|&(n, h)| n >= 5 && h > 0 && h < n)
    });
    if !vendor && !single_module {
        return 1.0;
    }
    let (s, e) = own.range;
    let len = e - s;
    let last = last_in_range(file, t, own.range);
    let spread = tc.count >= 2 && first < s + len / 2 && last.is_some_and(|l| l >= s + len / 2);
    let whole = tc.count >= 5 && first < s + len / 4 && last.is_some_and(|l| l >= e - len / 4);
    let err_level = indexer::read_entry_text(file, first).is_ok_and(|txt| {
        matches!(
            record_level(txt.lines().next().unwrap_or("")),
            Some(RecordLevel::Error | RecordLevel::Fatal)
        )
    });
    if err_level || looks_like_error(pattern) || looks_like_code_crash(pattern) {
        return if vendor && whole { PLATFORM_MUL } else { 1.0 };
    }
    if vendor || spread { PLATFORM_MUL } else { 1.0 }
}

/// How many top-ranked items get the level / content-free second pass.
const LEVEL_PASS_ITEMS: usize = 500;
const TERMINAL_MUL: f32 = 1.5;
const TAIL_ERROR_MUL: f32 = 1.5;
const CONFIG_DUMP_MUL: f32 = 0.25;

/// A multi-line record that is a settings dump: at least 4 lines after the
/// first, 80% of them `Key: value`, `Key:` or `{}`, the first line without a
/// log level, and no terminal failure in the other lines.
fn looks_like_config_dump(record: &str) -> bool {
    let mut lines = record.lines().filter(|l| !l.trim().is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    if record_level(first).is_some() {
        return false;
    }
    let (mut n, mut kv) = (0usize, 0usize);
    for l in lines {
        n += 1;
        let t = l.trim();
        let key = match t.find(": ") {
            Some(i) => &t[..i],
            None => t.strip_suffix(':').unwrap_or(""),
        };
        let key_ok = !key.is_empty()
            && key.len() <= 60
            && key.starts_with(|c: char| c.is_alphabetic())
            && key
                .chars()
                .all(|c| c.is_alphanumeric() || " _.()/%+-".contains(c));
        if key_ok || t == "{}" || t == "[]" {
            kv += 1;
        } else if looks_like_terminal_failure(&t.to_ascii_lowercase()) {
            return false;
        }
    }
    n >= 4 && kv * 5 >= n * 4
}

/// Lines that end a run: failed assertions, fatal signals, uncaught
/// exceptions, a build step's final error. Narrower than
/// `looks_like_code_crash` (no bare "exception" / "fatal"), so headers such as
/// `Exception :` or thread names like `Crashlytics Exception Handler` miss.
/// `low` is the record's first line, lower-cased.
fn looks_like_terminal_failure(low: &str) -> bool {
    const MARKERS: &[&str] = &[
        "segmentation fault",
        "core dumped",
        "crashed by signal",
        "fatal exception",
        "access violation",
        "terminated due to fatal",
        "exception type:",
        "returned 1 exit status",
        "panic:",
        "traceback (most recent",
        "uncaught exception",
        "unhandled exception",
        "stacktrace has been written",
        "stack trace has been written",
        "error in build",
        "sigsegv",
        "sigabrt",
    ];
    if MARKERS.iter().any(|m| low.contains(m)) {
        return true;
    }
    let after = |w: &str, then: &str| {
        low.find(w)
            .is_some_and(|i| low[i + w.len()..].contains(then))
    };
    after("assertion", "failed")
        || (after("fatal", "error") && !low.contains("non-fatal"))
        || ["signal 11", "signal: 11"].iter().any(|m| {
            low.match_indices(m)
                .any(|(i, _)| !low[i + m.len()..].starts_with(|c: char| c.is_ascii_digit()))
        })
        || low.trim_start().starts_with("fatal:")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordLevel {
    Fatal,
    Error,
    Warn,
    Low,
}

/// Log level written in the first ~120 bytes of a record's first line
/// (logcat `E/`, ` E `, `[ERR]`, `ERROR`, `level=...` style), if any.
fn record_level(line: &str) -> Option<RecordLevel> {
    let mut end = line.len().min(120);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let head = &line[..end];
    let b = head.as_bytes();
    let is_open = |i: usize| i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'[' | b'|' | b'(' | b'=');
    let is_close =
        |j: usize| j == b.len() || matches!(b[j], b' ' | b'\t' | b']' | b'|' | b')' | b':' | b'/');
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() && is_open(i) {
            let mut j = i;
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
            let word = &head[i..j];
            let prev = if i == 0 { 0 } else { b[i - 1] };
            let next = b.get(j).copied().unwrap_or(0);
            // Single letters only where logcat / bracketed formats put them:
            // `E/Tag`, `[E]`, or after the numeric pid/tid columns.
            let single_ok = word.len() == 1
                && (next == b'/'
                    || (prev == b'[' && next == b']')
                    || (prev == b' ' && {
                        let before = head[..i].trim_end();
                        let tok = before.rsplit(' ').next().unwrap_or("");
                        !tok.is_empty() && tok.bytes().all(|c| c.is_ascii_digit())
                    }));
            // Lowercase words only as `level=error`, `[error]` or the
            // compiler / git style `error: ...` prefix.
            let lower_ok = word.bytes().all(|c| c.is_ascii_lowercase())
                && (matches!(prev, b'=' | b'[') || (next == b':' && b.get(j + 1) == Some(&b' ')));
            let upper_ok = word.len() > 1 && word.bytes().all(|c| c.is_ascii_uppercase());
            if is_close(j) && (single_ok || lower_ok || upper_ok) {
                let lv = match word {
                    "F" | "A" | "FTL" | "FATAL" | "PANIC" | "CRIT" | "CRITICAL" | "fatal"
                    | "critical" | "panic" => Some(RecordLevel::Fatal),
                    "E" | "ERR" | "ERROR" | "SEVERE" | "error" | "err" => Some(RecordLevel::Error),
                    "W" | "WRN" | "WARN" | "WARNING" | "warn" | "warning" => {
                        Some(RecordLevel::Warn)
                    }
                    "V" | "D" | "I" | "T" | "TRC" | "DBG" | "INF" | "TRACE" | "DEBUG" | "INFO"
                    | "NOTICE" | "VERBOSE" | "debug" | "info" | "trace" | "notice" => {
                        Some(RecordLevel::Low)
                    }
                    _ => None,
                };
                if lv.is_some() {
                    return lv;
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    None
}

fn level_weight(l: Option<RecordLevel>) -> f32 {
    match l {
        Some(RecordLevel::Fatal) => 1.3,
        Some(RecordLevel::Error) => 1.15,
        Some(RecordLevel::Warn) | None => 1.0,
        Some(RecordLevel::Low) => 0.75,
    }
}

/// Lines that carry no event: separators (`=====`, `*****`), lone braces,
/// progress dots, bare section headers (`Details:`), `nohup: ignoring input`.
fn looks_content_free(pattern: &str) -> bool {
    let p = pattern.replace("<*>", "");
    let p = p.trim();
    if p.is_empty() {
        return true;
    }
    let letters = p.chars().filter(|c| c.is_alphabetic()).count();
    if letters < 3 || (letters as f32) < 0.3 * p.chars().count() as f32 {
        return true;
    }
    if let Some(head) = p.strip_suffix(':')
        && head.len() <= 40
        && head
            .chars()
            .all(|c| c.is_alphanumeric() || " ._()/-".contains(c))
    {
        return true;
    }
    matches!(
        p.to_ascii_lowercase().as_str(),
        "nohup: ignoring input" | "done" | "ok" | "success" | "..."
    )
}

fn looks_like_milestone(pattern: &str) -> bool {
    if pattern.len() > 120 {
        return false;
    }
    const WORDS: &[&str] = &[
        "ready",
        "completed",
        "finished",
        "succeeded",
        "booted",
        "listening",
        "shutdown",
        "stopped",
    ];
    pattern
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| WORDS.contains(&w))
}

fn looks_like_code_crash(pattern: &str) -> bool {
    const CRASH_WORDS: &[&str] = &[
        "exception",
        "traceback",
        "fatal",
        "panic",
        "caused by:",
        "nullpointerexception",
        "outofmemoryerror",
        "segfault",
        "segmentation fault",
        "sigsegv",
        "sigabrt",
        "sigbus",
        "sigfpe",
        "sigill",
        "sigkill",
        "received signal",
        "core dumped",
        "bus error",
        "floating point exception",
        "stack overflow",
        "double free",
        "use-after-free",
        "heap-buffer-overflow",
        "addresssanitizer",
        "undefinedbehaviorsanitizer",
        "threadsanitizer",
        "leaksanitizer",
        "assertion",
        "assert(",
        "deadlock",
        "hung_task",
        "kernel panic",
        "call trace:",
        "general protection fault",
        "oops:",
        "bug: unable to handle",
        "out of memory",
        "oom-killer",
        "vk_error_",
        "device_lost",
        "error_device_lost",
        "gpu hang",
        "gpu reset",
        "shader compilation",
        "gl_invalid",
        "dxgi_error",
        "nvlddmkm",
        "amdgpu: ring",
        "econnrefused",
        "econnreset",
        "etimedout",
        "enospc",
        "eacces",
        "enomem",
        "no space left",
        "broken pipe",
        "too many open files",
        "shutting down",
        "error opening",
        "connection refused",
    ];
    let p = pattern.to_ascii_lowercase();
    CRASH_WORDS.iter().any(|w| p.contains(w))
}

fn looks_like_comment_or_config(pattern: &str) -> bool {
    let trimmed = pattern.trim_start();
    // `##[error]` / `##[warning]` are GitHub Actions annotations, not comments.
    if trimmed.starts_with("##[") {
        return false;
    }
    if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with(';') {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("<regex>:") {
        return true;
    }
    // Shell prompt lines like `phone@phone:~ $ sudo mmcli -m 0`
    if let Some(idx) = trimmed.find(" $ ") {
        let prefix = &trimmed[..idx];
        if prefix.contains('@') || prefix.contains(':') || prefix.contains('~') {
            return true;
        }
    }
    // Pure env/version assignment lines like `VERSION=<*>` or `KEY=<*>`
    if let Some((lhs, rhs)) = trimmed.split_once('=')
        && !lhs.is_empty()
        && !lhs.contains(' ')
        && lhs
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !rhs.trim().contains(' ')
    {
        return true;
    }
    // Inline YAML/config comment (including multi-line merged config blocks): `key: val # explanation`
    trimmed.contains(": ") && trimmed.contains(" # ")
}

fn looks_like_env_or_banner_noise(pattern: &str) -> bool {
    const NOISE_MARKERS: &[&str] = &[
        "compile-time info",
        "compiled with",
        "built with",
        "built on",
        "compiler:",
        "bit width:",
        "running on ",
        "operating system:",
        "command line:",
        "cmdline:",
        "git commit",
        "git clone",
        "build_id",
        "build date",
        "vulkan instance",
        "vk_khr_",
        "vk_ext_",
        "gl_ext_",
        "gl_arb_",
        "opengl vendor",
        "opengl renderer",
        "gl_extensions",
        "available extensions",
        "device extensions",
        "physical device",
        "driver version:",
        "scheduler metrics:",
        "total_dl_brate",
        "nof_prbs=",
        "cell scheduler",
        "slot print_timing:",
        "prompt processing,",
        "eval time =",
        "ru_ofh:",
        "cell_metrics",
        "<regex>:",
    ];
    let trimmed = pattern.trim_start();
    if trimmed.starts_with("# ") || trimmed.starts_with("$ ") {
        return true;
    }
    let p = trimmed.to_ascii_lowercase();
    NOISE_MARKERS.iter().any(|m| p.contains(m))
}

fn looks_like_error(pattern: &str) -> bool {
    const WORDS: &[&str] = &[
        "error",
        "fail",
        "fatal",
        "timeout",
        "timed out",
        "exception",
        "denied",
        "refused",
        "reject",
        "abort",
        "crash",
        "panic",
        "invalid",
        "unable",
        "cannot",
        "lost",
        "disconnect",
        "killed",
        "oom",
        "unreachable",
    ];
    let p = pattern.to_ascii_lowercase();
    if WORDS.iter().any(|w| p.contains(w)) {
        return true;
    }
    let toks: Vec<&str> = p.split_ascii_whitespace().collect();
    let has_http_method = toks.iter().any(|&tok| {
        matches!(
            tok.trim_matches(|c: char| "\"',;()[]".contains(c)),
            "get" | "post" | "put" | "delete" | "patch" | "head" | "options"
        )
    });
    for (i, &tok) in toks.iter().enumerate() {
        if has_http_method {
            let code = tok.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
            if code.len() == 3
                && let Ok(n) = code.parse::<u16>()
                && (400..=599).contains(&n)
            {
                return true;
            }
        }
        if tok
            .trim_matches(|c: char| "\"',;()[]".contains(c))
            .starts_with("http/")
            && let Some(next) = toks.get(i + 1)
        {
            let code = next.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
            if let Ok(n) = code.parse::<u16>()
                && (400..=599).contains(&n)
            {
                return true;
            }
        }
        if let Some((k, v)) = tok.split_once('=') {
            let v = v.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
            if matches!(
                k,
                "http"
                    | "http_status"
                    | "http_code"
                    | "status"
                    | "status_code"
                    | "statuscode"
                    | "resp_code"
                    | "response_code"
            ) {
                if let Ok(n) = v.parse::<u16>()
                    && (400..=599).contains(&n)
                {
                    return true;
                }
            } else if matches!(
                k,
                "rc" | "ret"
                    | "retval"
                    | "code"
                    | "err"
                    | "errno"
                    | "errcode"
                    | "error_code"
                    | "exit"
                    | "exitcode"
                    | "exit_code"
                    | "result_code"
            ) {
                if let Ok(n) = v.parse::<i32>()
                    && n != 0
                    && !(100..=399).contains(&n)
                {
                    return true;
                }
                if let Some(hex) = v.strip_prefix("0x")
                    && let Ok(n) = u32::from_str_radix(hex, 16)
                    && n != 0
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drain::DrainConfig;
    use crate::testutil::mock_file;

    type E<'a> = (Option<i64>, Option<&'a str>, &'a str);

    #[test]
    fn terminal_failure_markers() {
        for yes in [
            "assertion ((action) != rrc_reestablish_complete) failed!",
            "segmentation fault (core dumped)",
            "1:s 28 feb 03:47:31.574 # redis 8.4.0 crashed by signal: 11, si_code: 1",
            "11-24 11:57:43.121 27510 31141 e androidruntime: fatal exception: main",
            "collect2: error: ld returned 1 exit status",
            "fatal: not a git repository",
        ] {
            assert!(looks_like_terminal_failure(yes), "{yes}");
        }
        for no in [
            "exception             :",
            "\"crashlytics exception handler1\" tid=24 waiting",
            "assertion count: 3",
            "non-fatal error while parsing",
            "rsrp signal 110 dbm",
        ] {
            assert!(!looks_like_terminal_failure(no), "{no}");
        }
    }

    #[test]
    fn config_dump_records() {
        let yes = "Miscellaneous:\n  Automatically start games after boot: true\n  Exit RPCS3 when process finishes: false\n  Show fatal error hints: false\n  GDB Server: 127.0.0.1:2345\n  Enable GameMode: false\n";
        assert!(looks_like_config_dump(yes));
        for no in [
            "java.lang.IllegalStateException: boom\n\tat a.B.c(B.java:1)\n\tat a.B.d(B.java:2)\n\tat a.B.e(B.java:3)\n\tat a.B.f(B.java:4)",
            "Traceback (most recent call last):\n  File \"a.py\", line 1, in <module>\n  File \"b.py\", line 2, in f\n  File \"c.py\", line 3, in g\nValueError: x",
            "E/AndroidRuntime: FATAL EXCEPTION: main\nProcess: a, PID: 1\nType: crash\nReason: x\nCause: y",
            "Video:\n  Renderer: Vulkan",
        ] {
            assert!(!looks_like_config_dump(no), "{no}");
        }
    }

    #[test]
    fn record_level_reads_common_formats() {
        use RecordLevel::*;
        let cases = [
            (
                "08-03 19:25:48.979 25875 29377 W MediaScanner: prescan",
                Some(Warn),
            ),
            (
                "08-04 11:41:19.170 32476 32476 E termux-api: java.lang.Null",
                Some(Error),
            ),
            (
                "12-10 09:03:47.405 24415 24415 D RecorderInCallService: x",
                Some(Low),
            ),
            (
                "[2026-06-14 18:29:55.707][ERR][Px90409][Tx8400] wait failed",
                Some(Error),
            ),
            (
                "2024-02-06 10:29:40,586 14452 [DEBUG] - Configuration: x",
                Some(Low),
            ),
            ("F/libc    ( 1234): Fatal signal 11 (SIGSEGV)", Some(Fatal)),
            (
                "2024-11-09 19:13:31.069 ERROR (MainThread) [x] Unexpected",
                Some(Error),
            ),
            ("time=\"x\" level=warn msg=\"slow\"", Some(Warn)),
            (
                "Assertion ((action) != RRC_REESTABLISH_COMPLETE) failed!",
                None,
            ),
            ("Every Ionic App starts here", None),
            (
                "bmp280 1-0076: probe with driver bmp280 failed with error -110",
                None,
            ),
            ("A detailed walkthrough of the error, its code path", None),
            ("I think the INFO is wrong", Some(Low)),
            (
                "[2026-01-01 10:00:00] [error] upstream timed out",
                Some(Error),
            ),
        ];
        for (line, want) in cases {
            assert_eq!(record_level(line), want, "{line}");
        }
    }

    #[test]
    fn content_free_lines() {
        for p in [
            "<*> ==============================",
            "*****",
            "{",
            "Miscellaneous:",
            "Exception             :",
            "nohup: ignoring input",
            "<*> . . . . . . <*>",
        ] {
            assert!(looks_content_free(p), "{p}");
        }
        for p in [
            "Assertion ((action) != RRC_REESTABLISH_COMPLETE) failed!",
            "java.lang.NullPointerException: Attempt to invoke <*>",
            "Redis <*> crashed by signal: <*> si_code: <*>",
            "Build FAILED.",
        ] {
            assert!(!looks_content_free(p), "{p}");
        }
    }

    fn normal_flow(t0: i64, pid: u32, n: usize) -> Vec<(Option<i64>, Option<String>, String)> {
        let mut v = Vec::new();
        let mut t = t0;
        v.push((Some(t), Some("main".into()), format!("app start pid={pid}")));
        for i in 0..n {
            t += 100;
            v.push((
                Some(t),
                Some("net".into()),
                format!("connect to 10.0.0.{} port 443", i % 9),
            ));
            t += 20;
            v.push((
                Some(t),
                Some("net".into()),
                format!("handshake done in {}ms", 15 + i % 7),
            ));
            t += 5;
            v.push((Some(t), Some("ui".into()), format!("render frame {} ok", i)));
        }
        v
    }

    fn file(
        d: &mut Drain,
        idx: usize,
        rows: &[(Option<i64>, Option<String>, String)],
    ) -> IndexedLogFile {
        let e: Vec<E<'_>> = rows
            .iter()
            .map(|(t, m, s)| (*t, m.as_deref(), s.as_str()))
            .collect();
        mock_file(&format!("f{idx}"), idx, &e, d)
    }

    fn drain() -> Drain {
        Drain::new(DrainConfig::default())
    }

    #[test]
    fn identical_flow_with_shifted_time_and_pid_has_no_diff() {
        let mut d = drain();
        let g = file(&mut d, 0, &normal_flow(1_000, 111, 50));
        let b = file(&mut d, 1, &normal_flow(9_999_000, 222, 50));
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        assert!(s.items.is_empty(), "{:#?}", s.items);
        assert!(s.timing_anomalies.is_empty());
        assert_eq!(s.first_divergence_bad_entry, None);
    }

    #[test]
    fn bad_only_error_ranks_first_and_marks_divergence() {
        let mut d = drain();
        let g = file(&mut d, 0, &normal_flow(0, 1, 50));
        let mut rows = normal_flow(0, 2, 50);
        rows.insert(
            40,
            (
                Some(4_000),
                Some("net".into()),
                "TLS handshake failed: certificate expired".into(),
            ),
        );
        // A rare but harmless new line much later.
        rows.push((
            Some(99_000),
            Some("ui".into()),
            "theme changed to dark".into(),
        ));
        let b = file(&mut d, 1, &rows);
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        assert_eq!(s.first_divergence_bad_entry, Some(40));
        assert_eq!(s.items[0].category, DiffCategory::OnlyInBad);
        assert!(
            s.items[0].template.pattern.contains("failed"),
            "{}",
            s.items[0].template.pattern
        );
        assert_eq!(s.items[0].template.first_bad_entry, Some(40));
        assert!(s.items[0].severity_score > s.items[1].severity_score);
    }

    #[test]
    fn frequency_spike_and_drop() {
        let mut d = drain();
        let mut g_rows = normal_flow(0, 1, 100);
        for i in 0..3 {
            g_rows.push((Some(50_000 + i), Some("net".into()), "retry connect".into()));
        }
        let g = file(&mut d, 0, &g_rows);
        let mut b_rows = normal_flow(0, 1, 100);
        for i in 0..60 {
            b_rows.push((Some(50_000 + i), Some("net".into()), "retry connect".into()));
        }
        // Drop: handshake lines mostly missing.
        b_rows.retain(|r| !r.2.starts_with("handshake") || r.0.unwrap() % 7 == 0);
        let b = file(&mut d, 1, &b_rows);
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        let cat = |p: &str| {
            s.items
                .iter()
                .find(|i| i.template.pattern.starts_with(p))
                .map(|i| i.category.clone())
        };
        assert_eq!(cat("retry"), Some(DiffCategory::FreqSpike));
        assert_eq!(cat("handshake"), Some(DiffCategory::FreqDrop));
        // No OnlyInBad here, so divergence comes from the spike.
        assert!(s.first_divergence_bad_entry.is_some());
    }

    #[test]
    fn few_varied_values_need_a_clear_jump() {
        // One value per run: the baselines disagree (60 vs 70 ms), so a bad
        // 104 ms is within normal variation; a state that is always 4 and
        // becomes 1 is a real change.
        let mut d = drain();
        let one = |ms: i64, state: i64| -> Vec<(Option<i64>, Option<String>, String)> {
            vec![
                (Some(0), Some("ui".into()), format!("startup took {ms} ms")),
                (
                    Some(10),
                    Some("net".into()),
                    format!("set connection state {state}"),
                ),
            ]
        };
        let g0 = file(&mut d, 0, &one(60, 4));
        let g1 = file(&mut d, 1, &one(70, 4));
        let b = file(&mut d, 2, &one(104, 1));
        let s = diff(&[g0, g1], &b, &d, &DiffConfig::default());
        let pats: Vec<_> = s
            .items
            .iter()
            .map(|i| i.template.pattern.as_str())
            .collect();
        assert_eq!(pats, ["set connection state <*>"], "{pats:?}");
        // A jump far outside the baseline range still counts.
        let mut d = drain();
        let g0 = file(&mut d, 0, &one(60, 4));
        let g1 = file(&mut d, 1, &one(70, 4));
        let b = file(&mut d, 2, &one(400, 4));
        let s = diff(&[g0, g1], &b, &d, &DiffConfig::default());
        assert_eq!(s.items.len(), 1);
        assert!(s.items[0].template.pattern.starts_with("startup took"));
        // Object hashes: three runs, three unrelated values.
        let mut d = drain();
        let h = |v: i64| vec![(Some(0), Some("sv".into()), format!("{v} window lost"))];
        let g0 = file(&mut d, 0, &h(88_447_009));
        let g1 = file(&mut d, 1, &h(1_444_246));
        let b = file(&mut d, 2, &h(229_848_741));
        assert!(
            diff(&[g0, g1], &b, &d, &DiffConfig::default())
                .items
                .is_empty()
        );
    }

    #[test]
    fn numeric_drift_points_at_where_the_values_change() {
        let mut d = drain();
        let mk = |drop_at: usize| -> Vec<(Option<i64>, Option<String>, String)> {
            (0..200)
                .map(|i| {
                    let rssi = if i >= drop_at { 85 } else { 40 } + (i as i64 % 5);
                    (
                        Some(i as i64 * 10),
                        Some("wifi".into()),
                        format!("scan rssi=-{rssi} ch 6"),
                    )
                })
                .collect()
        };
        let g = file(&mut d, 0, &mk(usize::MAX));
        let b = file(&mut d, 1, &mk(120));
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        let it = s
            .items
            .iter()
            .find(|it| it.category == DiffCategory::NumericDrift)
            .expect("drift item");
        // Not the first line (0): the first one with the low signal.
        assert_eq!(it.template.first_bad_entry, Some(120));
        assert!(it.template.sample_bad_entries.contains(&120));
    }

    #[test]
    fn numeric_drift_detected_and_ids_ignored() {
        let mut d = drain();
        let mk = |rssi: i64, base: usize| -> Vec<(Option<i64>, Option<String>, String)> {
            (0..200)
                .map(|i| {
                    (
                        Some(i as i64 * 10),
                        Some("wifi".into()),
                        format!("scan seq={} rssi=-{} ch 6", base + i, rssi + (i as i64 % 5)),
                    )
                })
                .collect()
        };
        let g = file(&mut d, 0, &mk(40, 0));
        let b = file(&mut d, 1, &mk(85, 100_000));
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        assert_eq!(s.items.len(), 1, "{:#?}", s.items);
        let it = &s.items[0];
        assert_eq!(it.category, DiffCategory::NumericDrift);
        assert_eq!(it.template.numeric_drifts.len(), 1, "seq must not drift");
        let nd = &it.template.numeric_drifts[0];
        assert_eq!(nd.slot_index, 2);
        assert!(nd.bad_mean < nd.good_mean);
    }

    #[test]
    fn fractional_burst_numeric_drift_detected_in_json_metrics() {
        let mut d = drain();
        let mut g_rows = Vec::new();
        for i in 0..50 {
            g_rows.push((
                Some(i as i64 * 1000),
                Some("metricbeat".into()),
                format!(
                    r#"{{"host":{{"cpu":{{"pct":{:.4}}}}},"system":{{"cpu":{{"total":{{"pct":{:.4}}}}}}}}}"#,
                    0.05 + (i % 4) as f64 * 0.01,
                    0.05 + (i % 4) as f64 * 0.01
                ),
            ));
        }
        let mut b_rows = g_rows.clone();
        // Brief 5-line CPU spike (e.g. password cracking burst) out of 55 lines.
        for i in 0..5 {
            b_rows.push((
                Some((50 + i) as i64 * 1000),
                Some("metricbeat".into()),
                r#"{"host":{"cpu":{"pct":0.88}},"system":{"cpu":{"total":{"pct":0.88}}}}"#.into(),
            ));
        }
        let g = file(&mut d, 0, &g_rows);
        let b = file(&mut d, 1, &b_rows);
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        assert_eq!(s.items.len(), 1, "{:#?}", s.items);
        assert_eq!(s.items[0].category, DiffCategory::NumericDrift);
        assert!(
            s.items[0].template.numeric_drifts.len() >= 2,
            "both host.cpu.pct and depth-4 system.cpu.total.pct should drift"
        );
    }

    #[test]
    fn timing_regression_found() {
        let mut d = drain();
        let g = file(&mut d, 0, &normal_flow(0, 1, 30));
        let mut rows = normal_flow(0, 1, 30);
        // Make one connect -> handshake take 5 s.
        for r in rows.iter_mut().skip(41) {
            r.0 = r.0.map(|t| t + 5_000);
        }
        assert!(rows[41].2.starts_with("handshake"), "{}", rows[41].2);
        let b = file(&mut d, 1, &rows);
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        let a = &s.timing_anomalies[0];
        assert!(a.from_pattern.starts_with("connect"), "{a:?}");
        assert!(a.to_pattern.starts_with("handshake"));
        assert_eq!(a.bad_entry_pair, (40, 41));
        assert!(a.bad_delta_ms >= 5_000 && a.good_delta_ms <= 20);
    }

    #[test]
    fn minority_baseline_noise_is_not_only_in_good() {
        let mut d = drain();
        let mut noisy = normal_flow(0, 1, 20);
        noisy.push((
            Some(9_000),
            Some("sys".into()),
            "battery saver toggled".into(),
        ));
        let mut majority = normal_flow(0, 1, 20);
        majority.push((Some(9_000), Some("sys".into()), "sync finished".into()));
        let g0 = file(&mut d, 0, &noisy);
        let g1 = file(&mut d, 1, &majority);
        let g2 = file(&mut d, 2, &majority);
        let b = file(&mut d, 3, &normal_flow(0, 1, 20));
        let s = diff(&[g0, g1, g2], &b, &d, &DiffConfig::default());
        assert_eq!(s.items.len(), 1, "{:#?}", s.items);
        assert_eq!(s.items[0].category, DiffCategory::OnlyInGood);
        assert!(s.items[0].template.pattern.starts_with("sync"));
        assert_eq!(s.items[0].template.good_file_coverage, 2);
        assert_eq!(s.items[0].template.good_total_files, 3);
    }

    #[test]
    fn ci_noise_lines() {
        for yes in [
            "Secret source: None",
            "Note: switching to 'refs/remotes/pull/<*>/merge'.",
            "You are in 'detached HEAD' state. You can look around, make experimental",
            "::group::Getting Git version info",
            "##[group]Run actions/checkout@v4",
            "/usr/bin/git -c protocol.version=<*> fetch --prune --progress",
            "HEAD is now at <*> Merge branch 'develop'",
            "Received <*> of <*> (<*>%), <*> MBs/sec",
            "Requirement already satisfied: numpy in /opt/x",
            "echo \"::error file=a.py::lint failed\"",
            "if [ \"$STATUS\" != \"ok\" ]; then",
            "fi",
            "exit <*>",
            "shell: /usr/bin/bash -e <*>",
            "for f in *.log; do",
            "Get:<*> http://azure.archive.ubuntu.com/ubuntu jammy InRelease",
        ] {
            assert!(looks_like_ci_noise(yes), "{yes}");
        }
        for no in [
            "##[error]Process completed with exit code <*>",
            "Error: Cannot find module 'x'",
            "npm ERR! code ELIFECYCLE",
            "Collecting foo failed: connection refused",
            "AssertionError: expected 1 got 2",
            "FAIL github.com/a/b <*>",
            "error[E0308]: mismatched types",
            "exit status 1 from step",
            "fixed a bug",
            "for the record",
        ] {
            assert!(!looks_like_ci_noise(no), "{no}");
        }
    }

    #[test]
    fn ci_boilerplate_ranks_below_the_real_error() {
        let mut d = drain();
        let g = file(&mut d, 0, &normal_flow(0, 1, 40));
        let mut rows = normal_flow(0, 1, 40);
        let at = |i: usize| Some(10 + i as i64);
        for (i, l) in [
            "Secret source: None",
            "Note: switching to 'refs/remotes/pull/42/merge'.",
            "You are in 'detached HEAD' state. You can look around, make experimental",
            "echo \"::error file=a.py::lint failed\"",
        ]
        .iter()
        .enumerate()
        {
            rows.insert(1 + i, (at(i), None, (*l).into()));
        }
        rows.push((
            Some(9_000),
            None,
            "##[error]Process completed with exit code 1".into(),
        ));
        let b = file(&mut d, 1, &rows);
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        assert!(
            s.items[0].template.pattern.starts_with("##[error]"),
            "{:#?}",
            s.items
        );
        assert_eq!(s.items.len(), 5, "boilerplate stays listed");
        assert_eq!(s.first_divergence_bad_entry, Some(rows.len() - 1));
    }

    /// Rows of a phone log: app flow plus vendor background on `tags`.
    fn device_rows(tags: &[&str], n: usize) -> Vec<(Option<i64>, Option<String>, String)> {
        let mut rows = normal_flow(0, 1, n);
        let len = rows.len();
        for (k, i) in (0..len)
            .step_by(4)
            .enumerate()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let tag = tags[k % tags.len()];
            rows.insert(
                i + 1,
                (
                    Some(i as i64 * 60 + 1),
                    Some(tag.into()),
                    format!("{tag} periodic report value={k}"),
                ),
            );
        }
        rows
    }

    #[test]
    fn vendor_lines_move_down_only_across_platforms() {
        let fault = (
            Some(5_000),
            Some("net".into()),
            "socket reset by peer".to_string(),
        );
        let score = |good_tags: &[&str]| {
            let mut d = drain();
            let g = file(&mut d, 0, &device_rows(good_tags, 60));
            let mut rows = device_rows(&["mtk_charger", "mtkpower@impl", "ccci_fsd"], 60);
            let mid = rows.len() / 2;
            rows.insert(mid, fault.clone());
            let b = file(&mut d, 1, &rows);
            let s = diff(&[g], &b, &d, &DiffConfig::default());
            let vendor = s
                .items
                .iter()
                .find(|it| it.template.pattern.starts_with("mtk_charger"))
                .map(|it| it.severity_score)
                .expect("vendor line stays listed");
            (
                s.items[0].template.pattern.clone(),
                vendor,
                s.first_divergence_bad_entry,
                mid,
            )
        };
        // Qualcomm baseline vs MediaTek bad log: vendor lines move down.
        let (top, cross, first, mid) = score(&["vendor.qti.hardware.perf", "kgsl", "cnss-daemon"]);
        assert_eq!(top, "socket reset by peer");
        assert_eq!(first, Some(mid));
        // Baseline without any vendor tags: no platform split, no demotion.
        let (_, same, ..) = score(&["sensors", "thermal", "battery"]);
        assert!(cross < same * 0.5, "cross {cross} same {same}");
    }

    #[test]
    fn muted_templates_are_skipped() {
        let mut d = drain();
        let g = file(&mut d, 0, &normal_flow(0, 1, 10));
        let mut rows = normal_flow(0, 1, 10);
        rows.push((Some(1), None, "debug dump enabled".into()));
        let b = file(&mut d, 1, &rows);
        let t = *b.entry_templates.last().unwrap();
        let cfg = DiffConfig {
            muted_templates: vec![t],
            ..Default::default()
        };
        let s = diff(&[g], &b, &d, &cfg);
        assert!(s.items.is_empty());
        assert_eq!(s.first_divergence_bad_entry, None);
    }

    #[test]
    fn local_diff_on_ranges() {
        let mut d = drain();
        let g = file(&mut d, 0, &normal_flow(0, 1, 30));
        let mut rows = normal_flow(0, 1, 30);
        rows.insert(
            50,
            (
                Some(2_600),
                Some("net".into()),
                "socket reset by peer".into(),
            ),
        );
        let b = file(&mut d, 1, &rows);
        let r = diff_ranges(&g, 0, (40, 60), &b, (40, 61), &d, &DiffConfig::default());
        assert_eq!(r.items[0].category, DiffCategory::OnlyInBad);
        assert!(r.good_duration_ms.is_some());
        // Out-of-range input is clamped, not a panic.
        let r = diff_ranges(
            &g,
            0,
            (10, 10_000),
            &b,
            (500, 400),
            &d,
            &DiffConfig::default(),
        );
        assert_eq!(r.bad_range, (rows.len(), rows.len()));
    }

    /// `cargo test --release -p logveer-core --lib diff_engine -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn perf_three_files_500k() {
        let mut d = drain();
        let mk = |seed: u64, bad: bool| -> Vec<(Option<i64>, Option<String>, String)> {
            let mut t = 0i64;
            (0..500_000u64)
                .map(|i| {
                    t += 3 + ((i * seed) % 7) as i64;
                    let m = match i % 5 {
                        0 => format!("event seq={i} rssi=-{} latency={}ms", 40 + i % 30, i % 90),
                        1 => format!("handler dispatched msg {} to 0x{:x}", i % 97, i * 31),
                        2 => format!(
                            "user u{} opened session from 10.0.{}.{}",
                            i % 1000,
                            i % 255,
                            i % 7
                        ),
                        3 => format!("gc freed {}K in {}ms", i % 5000, i % 40),
                        _ if bad && i % 1000 == 4 => "io error: broken pipe".to_string(),
                        _ => format!("request {} completed status=200", i),
                    };
                    (
                        Some(t),
                        Some(["a", "b", "c"][(i % 3) as usize].to_string()),
                        m,
                    )
                })
                .collect()
        };
        let rows = [mk(3, false), mk(5, false), mk(7, true)];
        let t0 = std::time::Instant::now();
        let files: Vec<IndexedLogFile> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| file(&mut d, i, r))
            .collect();
        let t_assign = t0.elapsed();
        let t1 = std::time::Instant::now();
        let s = diff(&files[..2], &files[2], &d, &DiffConfig::default());
        let t_diff = t1.elapsed();
        println!(
            "1.5M entries: drain+mock {:.2?}, diff {:.2?}, templates={}, items={}, timing={}, first_div={:?}",
            t_assign,
            t_diff,
            d.template_count(),
            s.items.len(),
            s.timing_anomalies.len(),
            s.first_divergence_bad_entry
        );
        for it in s.items.iter().take(5) {
            println!(
                "  {:?} {:.2} {}",
                it.category, it.severity_score, it.template.pattern
            );
        }
    }

    #[test]
    fn early_abort_suppresses_unreached_tail_only_in_good_but_keeps_milestones() {
        let mut d = drain();
        let mut good_rows = Vec::new();
        for i in 0..300 {
            good_rows.push((
                Some(i as i64 * 10),
                Some("app".into()),
                format!("init step {i}"),
            ));
        }
        // Unreached tail items (including repeated ones and non-milestone substrings
        // like `awaitSetupComplete`) far past where bad aborts (entry 50)
        for w in ["alpha", "beta", "gamma", "delta", "epsilon"] {
            for _ in 0..4 {
                good_rows.push((
                    Some(5000),
                    Some("app".into()),
                    format!("tail_{w} extra_{w} module_{w}"),
                ));
            }
        }
        good_rows.push((
            Some(5500),
            Some("app".into()),
            "awaitSetupComplete set to false".into(),
        ));
        good_rows.push((Some(9000), Some("app".into()), "system ready".into()));

        let mut bad_rows = Vec::new();
        for i in 0..50 {
            bad_rows.push((
                Some(i as i64 * 10),
                Some("app".into()),
                format!("init step {i}"),
            ));
        }
        bad_rows.push((Some(600), Some("app".into()), "FATAL: crash at init".into()));

        let g = file(&mut d, 0, &good_rows);
        let b = file(&mut d, 1, &bad_rows);
        let s = diff(&[g], &b, &d, &DiffConfig::default());
        let pats: Vec<_> = s
            .items
            .iter()
            .map(|i| i.template.pattern.as_str())
            .collect();
        assert!(pats.contains(&"FATAL: crash at init"));
        assert!(
            pats.contains(&"system ready"),
            "milestone must be preserved: {pats:?}"
        );
        assert!(
            !pats.iter().any(|p| p.contains("tail_")),
            "unreached tail noise should be suppressed: {pats:?}"
        );
        assert!(
            !pats.iter().any(|p| p.contains("awaitSetupComplete")),
            "substring non-milestone in tail should be suppressed: {pats:?}"
        );
    }

    #[test]
    fn tight_baseline_detects_moderate_numeric_drift() {
        let mut d = drain();
        let mk = |secs: f64| {
            vec![(
                Some(0),
                Some("nova".into()),
                format!("Took {secs:.2} seconds to build instance"),
            )]
        };
        let g0 = file(&mut d, 0, &mk(20.92));
        let g1 = file(&mut d, 1, &mk(21.02));
        let g2 = file(&mut d, 2, &mk(22.86));
        // +40.4% shift on a tight 9% baseline spread: must detect.
        let b_slow = file(&mut d, 3, &mk(30.32));
        let s = diff(&[g0, g1, g2], &b_slow, &d, &DiffConfig::default());
        assert_eq!(s.items.len(), 1);
        assert_eq!(s.items[0].category, DiffCategory::NumericDrift);

        // +10% normal jitter: must not flag.
        let g0 = file(&mut d, 0, &mk(20.92));
        let g1 = file(&mut d, 1, &mk(21.02));
        let g2 = file(&mut d, 2, &mk(22.86));
        let b_ok = file(&mut d, 3, &mk(23.50));
        let s_ok = diff(&[g0, g1, g2], &b_ok, &d, &DiffConfig::default());
        assert!(
            s_ok.items.is_empty(),
            "normal jitter flagged: {:?}",
            s_ok.items
        );
    }

    #[test]
    fn five_baselines_require_four_for_only_in_good_and_suppress_post_div_flood() {
        let mut d = drain();
        let mut gs = Vec::new();
        for fi in 0..5 {
            let mut rows = normal_flow(0, 1, 10);
            if fi < 3 {
                rows.push((
                    Some(500),
                    Some("dfs".into()),
                    "optional three of five".into(),
                ));
            }
            if fi < 4 {
                rows.push((Some(600), Some("dfs".into()), "core four of five".into()));
            }
            gs.push(file(&mut d, fi, &rows));
        }
        let b = file(&mut d, 5, &normal_flow(0, 1, 10));
        let s = diff(&gs, &b, &d, &DiffConfig::default());
        let pats: Vec<_> = s
            .items
            .iter()
            .map(|i| i.template.pattern.as_str())
            .collect();
        assert!(!pats.contains(&"optional three of five"), "{pats:?}");
        assert!(pats.contains(&"core four of five"), "{pats:?}");

        // Post-divergence singleton OnlyInGood flood even when bad is longer than good.
        let mut d2 = drain();
        let mut g_rows = Vec::new();
        for i in 0..300 {
            g_rows.push((Some(i), Some("ci".into()), format!("step {i}")));
        }
        for i in 0..250 {
            g_rows.push((
                Some(400 + i),
                Some("ci".into()),
                format!("unique_doc_{}", (b'a' + (i % 26) as u8) as char)
                    + &format!("_part_{}", (b'a' + ((i / 26) % 26) as u8) as char),
            ));
        }
        let mut b_rows = Vec::new();
        for i in 0..40 {
            b_rows.push((Some(i), Some("ci".into()), format!("step {i}")));
        }
        for i in 0..500 {
            b_rows.push((
                Some(100 + i),
                Some("ci".into()),
                "FATAL: boot loop error".into(),
            ));
        }
        let gf = file(&mut d2, 0, &g_rows);
        let bf = file(&mut d2, 1, &b_rows);
        let s2 = diff(&[gf], &bf, &d2, &DiffConfig::default());
        let oig_cnt = s2
            .items
            .iter()
            .filter(|i| i.category == DiffCategory::OnlyInGood)
            .count();
        assert!(oig_cnt <= 20, "OnlyInGood flood not suppressed: {oig_cnt}");
        assert!(
            s2.items
                .iter()
                .any(|i| i.template.pattern.contains("FATAL: boot loop error"))
        );
    }

    #[test]
    fn crash_ranks_above_compile_banner_and_skips_banner_divergence() {
        let mut d = Drain::new(DrainConfig::default());
        let mut g_rows: Vec<(Option<i64>, Option<String>, String)> = vec![(
            Some(0),
            None,
            "Compile-time info: Bit width: 64-bit Compiler: GCC 12".into(),
        )];
        let mut b_rows: Vec<(Option<i64>, Option<String>, String)> = vec![(
            Some(0),
            None,
            "Compile-time info: Bit width: 64-bit Compiler: GCC 13".into(),
        )];
        for i in 1..400 {
            let row = (Some(i), None, format!("frame {i} rendered ok"));
            g_rows.push(row.clone());
            b_rows.push(row);
        }
        b_rows.push((
            Some(400),
            None,
            "Thread 1 received signal SIGABRT, Aborted at VK_ERROR_DEVICE_LOST".into(),
        ));
        let gf = file(&mut d, 0, &g_rows);
        let bf = file(&mut d, 1, &b_rows);
        let s = diff(&[gf], &bf, &d, &DiffConfig::default());
        assert_eq!(s.first_divergence_bad_entry, Some(400));
        assert!(
            s.items[0].template.pattern.contains("SIGABRT"),
            "expected SIGABRT #1, got {:?}",
            s.items[0].template.pattern
        );
    }

    #[test]
    fn comment_config_and_periodic_timing_rank_below_real_errors() {
        let mut d = Drain::new(DrainConfig::default());
        let g_rows: Vec<(Option<i64>, Option<String>, String)> = vec![
            (Some(0), None, "service initialized ok".into()),
            (Some(1), None, "serving requests".into()),
        ];
        let b_rows: Vec<(Option<i64>, Option<String>, String)> = vec![
            (
                Some(0),
                None,
                "# (supported: EIA0 (rejected by most UEs), EIA1 (default))".into(),
            ),
            (
                Some(1),
                None,
                "I slot print_timing: id 1 | task 2 | prompt processing, n_tokens = 100".into(),
            ),
            (Some(2), None, "phone@phone:~ $ sudo mmcli -m 0".into()),
            (Some(3), None, "VERSION=1.2.3".into()),
            (
                Some(4),
                None,
                "ru_ofh: ru_bandwidth_MHz: 100 # RU instantaneous bandwidth".into(),
            ),
            (Some(5), None, "service initialized ok".into()),
            (
                Some(6),
                None,
                "ERROR connection refused to upstream db".into(),
            ),
        ];
        let gf = file(&mut d, 0, &g_rows);
        let bf = file(&mut d, 1, &b_rows);
        let s = diff(&[gf], &bf, &d, &DiffConfig::default());
        assert_eq!(s.first_divergence_bad_entry, Some(6));
        assert!(
            s.items[0].template.pattern.contains("connection refused"),
            "expected real error #1, got {:?}",
            s.items[0].template.pattern
        );
    }
}
