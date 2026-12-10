//! Clue pack: a few regions of the bad log, with the lines around them and
//! the most similar part of a good log, sized to paste into an AI prompt.
//!
//! Logveer does not try to name the root cause. It says where to look; an
//! engineer hands that to an AI together with a one-sentence problem
//! description. A region list beats the per-template ranking for that: one
//! failure usually shows up as several neighbouring differences (an error,
//! its stack trace, the retry that follows), which the ranking spreads over
//! several places while a reader wants them together and once.
//!
//! # How a pack is built
//!
//! 1. **Points.** Each of the first [`ClueOptions::candidates`] differences
//!    contributes the bad entries where it occurs (its samples, first and
//!    last occurrence), weighted by its rank (`1 / (1 + 0.35 · rank)`).
//!    Lines missing from the bad log are placed where the matching good
//!    region lands in the bad log ([`Analysis::find_similar`]); the top
//!    timing regressions add their slow step.
//! 2. **Regions.** Points closer than [`ClueOptions::merge_gap`] entries
//!    merge into one region (at most [`ClueOptions::max_span`] entries
//!    long). A region scores its best point plus 0.35 × the others, each
//!    difference counted once.
//! 3. **Problem description.** A region near the reported time, or whose
//!    lines contain words of the description, scores higher and says why.
//!    When nothing matches nothing changes: no region is forced in.
//! 4. **Diversity.** Regions are picked greedily; a region whose
//!    differences were already shown, that sits next to a picked one, or in
//!    the same bundle member as others, is pushed down. One region = one
//!    place in the list.
//! 5. **Detail.** Each picked region gets its lines with context, the
//!    timing and order anomalies inside it, and the most similar good region
//!    (searched with the region and its context, so it works for lines that
//!    exist only in the bad log).
//! 6. **Budget.** Text is redacted ([`Redactor`]) and the Markdown is
//!    rendered at decreasing levels of detail until it fits
//!    [`ClueOptions::budget_bytes`]; only then are the lowest regions
//!    dropped.
//!
//! Only entries near the regions are read from disk, so a pack costs a few
//! milliseconds on top of an existing analysis, whatever the file size.

use crate::Result;
use crate::analysis::{Analysis, FileRef};
use crate::hint::{self, ProblemHint};
use crate::indexer;
use crate::models::{DiffCategory, DiffSummary, IndexedLogFile};
use crate::redactor::{Redactor, RedactorConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::time::Instant;

/// Language of the Markdown text (the JSON is the same in every language).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Zh,
    Ja,
}

impl Lang {
    pub fn from_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" | "en-us" | "en-gb" | "english" => Some(Self::En),
            "zh" | "zh-cn" | "zh-hans" | "cn" | "chinese" => Some(Self::Zh),
            "ja" | "ja-jp" | "jp" | "japanese" => Some(Self::Ja),
            _ => None,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh",
            Self::Ja => "ja",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClueOptions {
    /// Most regions in the pack.
    pub max_regions: usize,
    /// Upper bound on the Markdown size in bytes (header and questions
    /// included). Detail is reduced first, then regions are dropped.
    pub budget_bytes: usize,
    /// Entries of context shown before and after a region at full detail.
    pub context_lines: usize,
    /// Differences at most this many entries apart form one region.
    pub merge_gap: usize,
    /// A region spans at most this many entries.
    pub max_span: usize,
    /// Differences (in rank order) that may place a region.
    pub candidates: usize,
    /// The user's problem description and approximate time.
    pub hint: Option<ProblemHint>,
    /// Mask IPs, e-mails, tokens etc. (on by default).
    pub redact: bool,
    pub lang: Lang,
    /// Look up the most similar good region for each region.
    pub good_match: bool,
    /// End the Markdown with questions for the AI.
    pub questions: bool,
}

impl Default for ClueOptions {
    fn default() -> Self {
        Self {
            max_regions: 5,
            budget_bytes: 4096,
            context_lines: 5,
            merge_gap: 12,
            max_span: 60,
            candidates: 60,
            hint: None,
            redact: true,
            lang: Lang::En,
            good_match: true,
            questions: true,
        }
    }
}

/// The clue pack. Serialized as the `--json` output of `logveer clues`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CluePack {
    pub version: u32,
    pub n_good: usize,
    pub bad_path: String,
    pub bad_total_lines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<ProblemHint>,
    /// Whether any region matched the description or time (`None` without
    /// a hint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint_matched: Option<bool>,
    /// Best first.
    pub regions: Vec<ClueRegion>,
    /// Lines of the good log missing from the bad log that no region shows.
    #[serde(default)]
    pub missing: Vec<ClueItem>,
    /// Regions found but left out (limit or budget).
    pub omitted_regions: usize,
    pub total_differences: usize,
    pub redacted: bool,
    pub budget_bytes: usize,
    /// Size of [`CluePack::markdown`].
    pub markdown_bytes: usize,
    /// Time to build the pack on top of the analysis and diff.
    pub elapsed_ms: u64,
    /// The rendered prompt text.
    #[serde(skip)]
    pub markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClueRegion {
    /// 1-based place in the pack.
    pub rank: usize,
    /// First and last raw line (1-based, inclusive) of the differences in
    /// the bad log; the shown lines (`bad_excerpt`) extend around them.
    pub bad_start_line: usize,
    pub bad_end_line: usize,
    /// Raw line ranges of the bad log the excerpt shows, inclusive.
    pub shown_ranges: Vec<(usize, usize)>,
    /// Bundle member (folder / archive input) holding the region, and the
    /// line number inside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_line: Option<usize>,
    pub score: f32,
    pub items: Vec<ClueItem>,
    pub bad_excerpt: Vec<ClueLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub good_match: Option<GoodMatch>,
    #[serde(default)]
    pub timing: Vec<ClueTiming>,
    #[serde(default)]
    pub order: Vec<ClueOrder>,
    pub reasons: Vec<ClueReason>,
    /// The reasons as one English sentence.
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClueItem {
    pub template_id: u32,
    pub category: DiffCategory,
    /// 1-based place in the diff ranking.
    pub diff_rank: usize,
    pub good_count: usize,
    pub bad_count: usize,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hint_reasons: Vec<String>,
}

/// One shown line. `line_no == 0` marks skipped lines (`text` says how many
/// when known).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClueLine {
    pub line_no: usize,
    pub text: String,
    /// The line belongs to an entry that differs.
    #[serde(default)]
    pub marked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoodMatch {
    /// `good:N`.
    pub file: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub similarity: f32,
    pub excerpt: Vec<ClueLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClueTiming {
    pub from_pattern: String,
    pub to_pattern: String,
    pub good_ms: i64,
    pub bad_ms: i64,
    pub ratio: f32,
    pub bad_start_line: usize,
    pub bad_end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClueOrder {
    pub first_pattern: String,
    pub then_pattern: String,
    pub good_count: u64,
    pub bad_count: u64,
    pub bad_start_line: usize,
    pub bad_end_line: usize,
}

/// Why a region was picked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClueReason {
    TopDifference { rank: usize, category: DiffCategory },
    Cluster { count: usize },
    MissingNearby { count: usize },
    FirstDivergence,
    Timing { ratio: f32 },
    Order,
    HintTime { secs: i64 },
    HintWords { words: Vec<String> },
}

// ---------------------------------------------------------------------------
// Building

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Src {
    Item(usize),
    Missing(usize),
    Timing(usize),
}

#[derive(Clone, Copy, Debug)]
struct Point {
    entry: usize,
    src: Src,
    w: f32,
}

#[derive(Debug)]
struct Cluster {
    first: usize,
    last: usize,
    points: Vec<Point>,
    score: f32,
    hint_reasons: Vec<ClueReason>,
}

impl Cluster {
    fn srcs(&self) -> HashSet<Src> {
        self.points.iter().map(|p| p.src).collect()
    }
}

fn rank_weight(rank: usize) -> f32 {
    1.0 / (1.0 + 0.35 * rank as f32)
}

/// Build a clue pack from an analysis and its diff. Redacts with a fresh
/// [`Redactor`] when `opts.redact`.
pub fn build(an: &Analysis, diff: &DiffSummary, opts: &ClueOptions) -> Result<CluePack> {
    if opts.redact {
        let mut r = Redactor::new(RedactorConfig::default())?;
        build_with(an, diff, opts, Some(&mut r))
    } else {
        build_with(an, diff, opts, None)
    }
}

/// [`build`] with the caller's redactor (to restore placeholders in an AI
/// answer later, or to add patterns); `None` leaves the text as it is,
/// whatever `opts.redact` says.
pub fn build_with(
    an: &Analysis,
    diff: &DiffSummary,
    opts: &ClueOptions,
    mut redactor: Option<&mut Redactor>,
) -> Result<CluePack> {
    let t0 = Instant::now();
    let bad = an.bad();
    let n_bad = bad.entry_templates.len();
    let hint = opts.hint.clone().filter(|h| !h.is_empty());

    // 1. Points.
    let mut points = Vec::new();
    let n_cand = opts.candidates.min(diff.items.len());
    let mut missing_srcs = Vec::new();
    for (rank, it) in diff.items.iter().take(n_cand).enumerate() {
        let w = rank_weight(rank);
        match it.category {
            DiffCategory::Normal => {}
            DiffCategory::OnlyInGood => missing_srcs.push(rank),
            _ => {
                let t = &it.template;
                let mut es: Vec<usize> = t.sample_bad_entries.clone();
                es.extend(t.first_bad_entry);
                if !bad.meta.low_memory
                    && let Some(&last) = bad
                        .template_index
                        .get(&t.template_id)
                        .and_then(|v| v.last())
                {
                    es.push(last as usize);
                }
                es.sort_unstable();
                es.dedup();
                for e in es.into_iter().filter(|&e| e < n_bad) {
                    points.push(Point {
                        entry: e,
                        src: Src::Item(rank),
                        w,
                    });
                }
            }
        }
    }
    // Missing lines: where the good region around them lands in the bad log.
    for &rank in missing_srcs.iter().take(4) {
        let Some((fi, ge)) = diff.items[rank].template.first_good_entry else {
            continue;
        };
        let Ok(g) = an.file(FileRef::Good(fi)) else {
            continue;
        };
        let range = (ge.saturating_sub(8), (ge + 9).min(g.entry_templates.len()));
        let Ok(ms) = an.find_similar(FileRef::Good(fi), range, 4, false) else {
            continue;
        };
        if let Some(m) = ms
            .iter()
            .find(|m| m.target_file_idx == an.n_good() && m.similarity_score >= 0.2)
        {
            let e = (m.target_start_entry + (ge - range.0))
                .min(m.target_end_entry.saturating_sub(1))
                .min(n_bad.saturating_sub(1));
            points.push(Point {
                entry: e,
                src: Src::Missing(rank),
                w: rank_weight(rank) * 0.6,
            });
        }
    }
    for (k, tm) in diff.timing_anomalies.iter().take(3).enumerate() {
        if tm.bad_entry_pair.1 < n_bad {
            points.push(Point {
                entry: tm.bad_entry_pair.1,
                src: Src::Timing(k),
                w: rank_weight(4 + 2 * k),
            });
        }
    }

    // 2. Regions.
    points.sort_by_key(|p| p.entry);
    let mut clusters: Vec<Cluster> = Vec::new();
    for p in points {
        match clusters.last_mut() {
            Some(c) if p.entry - c.last <= opts.merge_gap && p.entry - c.first < opts.max_span => {
                c.last = p.entry;
                c.points.push(p);
            }
            _ => clusters.push(Cluster {
                first: p.entry,
                last: p.entry,
                points: vec![p],
                score: 0.0,
                hint_reasons: Vec::new(),
            }),
        }
    }
    for c in &mut clusters {
        let mut best: HashMap<Src, f32> = HashMap::new();
        for p in &c.points {
            let b = best.entry(p.src).or_insert(0.0);
            *b = b.max(p.w);
        }
        let mut ws: Vec<f32> = best.into_values().collect();
        ws.sort_by(|a, b| b.total_cmp(a));
        c.score = ws[0] + 0.35 * ws[1..].iter().sum::<f32>();
    }

    // 3. Problem description.
    let mut hint_matched = None;
    if let Some(h) = &hint {
        hint_matched = Some(apply_hint(an, diff, h, &mut clusters));
    }

    // 4. Diversity.
    let picked = pick_diverse(bad, &clusters, opts);
    let omitted = clusters.len() - picked.len();

    // 5. Detail.
    let mut regions = Vec::with_capacity(picked.len());
    for &ci in &picked {
        regions.push(detail(an, diff, &clusters[ci], opts)?);
    }
    let shown_missing: HashSet<usize> = regions
        .iter()
        .flat_map(|r| r.base.items.iter())
        .filter(|i| i.category == DiffCategory::OnlyInGood)
        .map(|i| i.diff_rank)
        .collect();
    let mut missing: Vec<ClueItem> = missing_srcs
        .iter()
        .filter(|&&r| !shown_missing.contains(&(r + 1)))
        .take(5)
        .map(|&r| clue_item(diff, r))
        .collect();

    // 6. Redact, then fit the budget.
    let mut hint_out = hint.clone();
    if let Some(r) = redactor.as_deref_mut() {
        for reg in &mut regions {
            redact_region(reg, r);
        }
        for m in &mut missing {
            m.pattern = r.redact(&m.pattern);
        }
        if let Some(h) = &mut hint_out {
            h.description = r.redact(&h.description);
        }
    }
    let mut pack = CluePack {
        version: 1,
        n_good: an.n_good(),
        bad_path: bad.meta.path.clone(),
        bad_total_lines: bad.meta.total_raw_lines,
        hint: hint_out,
        hint_matched,
        regions: Vec::new(),
        missing: Vec::new(),
        omitted_regions: omitted,
        total_differences: diff.items.len(),
        redacted: redactor.is_some(),
        budget_bytes: opts.budget_bytes,
        markdown_bytes: 0,
        elapsed_ms: 0,
        markdown: String::new(),
    };
    fit_budget(&mut pack, &regions, &missing, opts);
    pack.elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(pack)
}

/// Boost regions near the reported time or containing its words. Returns
/// whether any region matched.
fn apply_hint(
    an: &Analysis,
    diff: &DiffSummary,
    h: &ProblemHint,
    clusters: &mut [Cluster],
) -> bool {
    let bad = an.bad();
    let mut any = false;
    if let Some(target) = hint::resolve_time_hint(&h.approx_time, bad) {
        let window = h.time_window_secs.unwrap_or(60).max(5) as i64 * 1000;
        for c in clusters.iter_mut() {
            let ts: Vec<i64> = bad
                .entry_timestamps
                .range(c.first..c.last + 1)
                .flatten()
                .collect();
            let (Some(&lo), Some(&hi)) = (ts.iter().min(), ts.iter().max()) else {
                continue;
            };
            let d = if target < lo {
                lo - target
            } else if target > hi {
                target - hi
            } else {
                0
            };
            let mul = if d <= window {
                1.6
            } else if d <= 3 * window {
                1.2
            } else {
                continue;
            };
            c.score *= mul;
            c.hint_reasons.push(ClueReason::HintTime { secs: d / 1000 });
            any = true;
        }
    }
    let terms = hint::extract_hint_terms(&h.description);
    if terms.is_empty() {
        return any;
    }
    // Read only the best regions: the words decide among plausible places.
    let mut order: Vec<usize> = (0..clusters.len()).collect();
    order.sort_by(|&a, &b| clusters[b].score.total_cmp(&clusters[a].score));
    for &ci in order.iter().take(40) {
        let c = &mut clusters[ci];
        let end = (c.last + 1).min(c.first + 40);
        let mut text = indexer::read_entry_texts(bad, c.first, end)
            .map(|v| v.join("\n"))
            .unwrap_or_default();
        for p in &c.points {
            if let Src::Item(r) | Src::Missing(r) = p.src {
                text.push('\n');
                text.push_str(&diff.items[r].template.pattern);
            }
        }
        let (direct, syn) = terms.matches_in(&text);
        if direct.is_empty() && syn.is_empty() {
            continue;
        }
        c.score *= 1.0 + 0.6 * direct.len().min(3) as f32 + 0.15 * syn.len().min(3) as f32;
        let words: Vec<String> = direct
            .into_iter()
            .chain(syn.into_iter().map(str::to_owned))
            .take(4)
            .collect();
        c.hint_reasons.push(ClueReason::HintWords { words });
        any = true;
    }
    any
}

fn member_idx(f: &IndexedLogFile, entry: usize) -> Option<usize> {
    let line = f.line_no(entry);
    if f.meta.members.is_empty() {
        return None;
    }
    let i = f.meta.members.partition_point(|m| m.start_line <= line);
    i.checked_sub(1)
}

/// Greedy pick: best adjusted score first, pushing down regions that
/// repeat shown differences, sit next to a picked region or crowd one
/// bundle member.
fn pick_diverse(bad: &IndexedLogFile, clusters: &[Cluster], opts: &ClueOptions) -> Vec<usize> {
    let mut picked: Vec<usize> = Vec::new();
    let mut shown: HashSet<Src> = HashSet::new();
    let mut members: HashMap<usize, usize> = HashMap::new();
    let near = 2 * (opts.context_lines + opts.merge_gap);
    let srcs: Vec<HashSet<Src>> = clusters.iter().map(Cluster::srcs).collect();
    let mids: Vec<Option<usize>> = clusters.iter().map(|c| member_idx(bad, c.first)).collect();
    while picked.len() < opts.max_regions {
        let mut best: Option<(usize, f32)> = None;
        for (i, c) in clusters.iter().enumerate() {
            if picked.contains(&i) {
                continue;
            }
            let s = &srcs[i];
            let repeated = s.iter().filter(|x| shown.contains(x)).count();
            // Nothing new here (only more occurrences of shown differences):
            // skip, unless it is near the reported time. (Description words
            // would only match the same repeated lines again.)
            let near_time = c
                .hint_reasons
                .iter()
                .any(|r| matches!(r, ClueReason::HintTime { .. }));
            if repeated == s.len() && !near_time {
                continue;
            }
            let overlap = repeated as f32 / s.len() as f32;
            let mut adj = c.score * (1.0 - 0.75 * overlap);
            if picked.iter().any(|&p| {
                let q = &clusters[p];
                c.first <= q.last + near && q.first <= c.last + near
            }) {
                adj *= 0.5;
            }
            if let Some(m) = mids[i] {
                adj *= 0.85f32.powi(members.get(&m).copied().unwrap_or(0) as i32);
            }
            if best.is_none_or(|(_, b)| adj > b) {
                best = Some((i, adj));
            }
        }
        let Some((i, adj)) = best else { break };
        if adj <= 0.0 {
            break;
        }
        picked.push(i);
        shown.extend(srcs[i].iter().copied());
        if let Some(m) = mids[i] {
            *members.entry(m).or_insert(0) += 1;
        }
    }
    picked
}

fn clue_item(diff: &DiffSummary, rank: usize) -> ClueItem {
    let it = &diff.items[rank];
    ClueItem {
        template_id: it.template.template_id,
        category: it.category.clone(),
        diff_rank: rank + 1,
        good_count: it.template.good_count,
        bad_count: it.template.bad_count,
        pattern: truncate_chars(&it.template.pattern, 300),
        hint_reasons: it.hint_reasons.clone(),
    }
}

/// One entry of a region at full detail; shaped later to fit the budget.
#[derive(Debug, Clone)]
struct Ent {
    line_no: usize,
    lines: Vec<String>,
    /// Weight of the strongest difference at this entry (0 = context).
    w: f32,
    /// That difference.
    src: Option<Src>,
}

/// A region at full detail.
#[derive(Debug, Clone)]
struct FullRegion {
    base: ClueRegion,
    ents: Vec<Ent>,
    good: Option<(GoodMatch, Vec<Ent>, f32)>,
}

const MAX_ENTRY_LINES: usize = 12;
const MAX_LINE_CHARS: usize = 400;

fn ents_of(f: &IndexedLogFile, start: usize, end: usize) -> Result<Vec<Ent>> {
    let texts = indexer::read_entry_texts(f, start, end)?;
    Ok(texts
        .into_iter()
        .enumerate()
        .map(|(k, t)| Ent {
            line_no: f.line_no(start + k),
            lines: t
                .lines()
                .take(MAX_ENTRY_LINES + 1)
                .map(|l| truncate_chars(l.trim_end(), MAX_LINE_CHARS))
                .collect(),
            w: 0.0,
            src: None,
        })
        .collect())
}

fn detail(
    an: &Analysis,
    diff: &DiffSummary,
    c: &Cluster,
    opts: &ClueOptions,
) -> Result<FullRegion> {
    let bad = an.bad();
    let n = bad.entry_templates.len();
    let ctx_start = c.first.saturating_sub(opts.context_lines);
    let ctx_end = (c.last + 1 + opts.context_lines).min(n);
    let mut ents = ents_of(bad, ctx_start, ctx_end)?;
    for p in &c.points {
        let e = &mut ents[p.entry - ctx_start];
        if p.w > e.w {
            e.w = p.w;
            e.src = Some(p.src);
        }
    }

    let mut ranks: Vec<usize> = c
        .points
        .iter()
        .filter_map(|p| match p.src {
            Src::Item(r) | Src::Missing(r) => Some(r),
            Src::Timing(_) => None,
        })
        .collect();
    ranks.sort_unstable();
    ranks.dedup();
    let items: Vec<ClueItem> = ranks.iter().map(|&r| clue_item(diff, r)).collect();

    let in_ctx = |(a, b): (usize, usize)| a < ctx_end && b >= ctx_start;
    let timing: Vec<ClueTiming> = diff
        .timing_anomalies
        .iter()
        .take(50)
        .filter(|t| in_ctx(t.bad_entry_pair))
        .take(2)
        .map(|t| ClueTiming {
            from_pattern: truncate_chars(&t.from_pattern, 160),
            to_pattern: truncate_chars(&t.to_pattern, 160),
            good_ms: t.good_delta_ms,
            bad_ms: t.bad_delta_ms,
            ratio: t.ratio,
            bad_start_line: bad.line_no(t.bad_entry_pair.0.min(n - 1)),
            bad_end_line: bad.line_no(t.bad_entry_pair.1.min(n - 1)),
        })
        .collect();
    let order: Vec<ClueOrder> = diff
        .order_anomalies
        .iter()
        .take(50)
        .filter(|o| in_ctx(o.bad_entry_pair))
        .take(2)
        .map(|o| ClueOrder {
            first_pattern: truncate_chars(&o.from_pattern, 160),
            then_pattern: truncate_chars(&o.to_pattern, 160),
            good_count: o.good_count,
            bad_count: o.bad_count,
            bad_start_line: bad.line_no(o.bad_entry_pair.0.min(n - 1)),
            bad_end_line: bad.line_no(o.bad_entry_pair.1.min(n - 1)),
        })
        .collect();

    let mut reasons = Vec::new();
    if let Some(&r) = ranks
        .iter()
        .find(|&&r| diff.items[r].category != DiffCategory::OnlyInGood)
        .or(ranks.first())
    {
        reasons.push(ClueReason::TopDifference {
            rank: r + 1,
            category: diff.items[r].category.clone(),
        });
    }
    if ranks.len() >= 2 {
        reasons.push(ClueReason::Cluster { count: ranks.len() });
    }
    let n_missing = items
        .iter()
        .filter(|i| i.category == DiffCategory::OnlyInGood)
        .count();
    if n_missing > 0 {
        reasons.push(ClueReason::MissingNearby { count: n_missing });
    }
    if diff
        .first_divergence_bad_entry
        .is_some_and(|e| e >= c.first.saturating_sub(2) && e <= c.last + 2)
    {
        reasons.push(ClueReason::FirstDivergence);
    }
    if let Some(t) = timing.first() {
        reasons.push(ClueReason::Timing { ratio: t.ratio });
    }
    if !order.is_empty() {
        reasons.push(ClueReason::Order);
    }
    reasons.extend(c.hint_reasons.iter().cloned());

    let (member, member_line) = bad
        .meta
        .member_for_line(bad.line_no(c.first))
        .map_or((None, None), |(m, l)| (Some(m.rel_path.clone()), Some(l)));

    let good = if opts.good_match {
        good_match(an, ctx_start, ctx_end, c.first)?
    } else {
        None
    };

    let last_ent = &ents[c.last - ctx_start];
    let base = ClueRegion {
        rank: 0,
        bad_start_line: bad.line_no(c.first),
        bad_end_line: last_ent.line_no + last_ent.lines.len().saturating_sub(1),
        shown_ranges: Vec::new(),
        member,
        member_line,
        score: c.score,
        items,
        bad_excerpt: Vec::new(),
        good_match: None,
        timing,
        order,
        why: reasons_text(&reasons, Lang::En),
        reasons,
    };
    Ok(FullRegion { base, ents, good })
}

/// Most similar good region for bad entries `start..end`, with its entries
/// and where the region's first difference falls inside it (0..1).
fn good_match(
    an: &Analysis,
    start: usize,
    end: usize,
    first: usize,
) -> Result<Option<(GoodMatch, Vec<Ent>, f32)>> {
    let ms = an.find_similar(FileRef::Bad, (start, end), 1, false)?;
    let Some(m) = ms.into_iter().find(|m| m.similarity_score >= 0.15) else {
        return Ok(None);
    };
    if m.target_file_idx >= an.n_good() {
        return Ok(None);
    }
    let g = an.file(FileRef::Good(m.target_file_idx))?;
    let e1 = m.target_end_entry.min(m.target_start_entry + 60);
    let ents = ents_of(g, m.target_start_entry, e1)?;
    let focus = (first - start) as f32 / (end - start).max(1) as f32;
    Ok(Some((
        GoodMatch {
            file: format!("good:{}", m.target_file_idx),
            path: g.meta.path.clone(),
            member: g
                .meta
                .member_for_line(m.target_start_line)
                .map(|(mm, _)| mm.rel_path.clone()),
            start_line: m.target_start_line,
            end_line: m.target_end_line,
            similarity: m.similarity_score,
            excerpt: Vec::new(),
        },
        ents,
        focus,
    )))
}

fn redact_region(r: &mut FullRegion, red: &mut Redactor) {
    for e in &mut r.ents {
        for l in &mut e.lines {
            *l = red.redact(l);
        }
    }
    if let Some((gm, ents, _)) = &mut r.good {
        gm.path = red.redact(&gm.path);
        for e in ents {
            for l in &mut e.lines {
                *l = red.redact(l);
            }
        }
    }
    for i in &mut r.base.items {
        i.pattern = red.redact(&i.pattern);
    }
    for t in &mut r.base.timing {
        t.from_pattern = red.redact(&t.from_pattern);
        t.to_pattern = red.redact(&t.to_pattern);
    }
    for o in &mut r.base.order {
        o.first_pattern = red.redact(&o.first_pattern);
        o.then_pattern = red.redact(&o.then_pattern);
    }
}

// ---------------------------------------------------------------------------
// Budget

/// One level of detail.
#[derive(Debug, Clone, Copy)]
struct Level {
    /// Context entries before and after the differences.
    ctx: usize,
    /// Most differing entries shown.
    core: usize,
    /// Lines shown per entry.
    ent_lines: usize,
    /// Good entries shown.
    good: usize,
    /// Characters per line.
    chars: usize,
    /// Differences listed per region.
    items: usize,
    /// Missing lines listed for the whole pack.
    missing: usize,
    /// Timing and order anomalies listed per region.
    anomalies: usize,
}

const LEVELS: [Level; 9] = [
    Level {
        ctx: 5,
        core: 12,
        ent_lines: 6,
        good: 10,
        chars: 240,
        items: 4,
        missing: 3,
        anomalies: 2,
    },
    Level {
        ctx: 4,
        core: 10,
        ent_lines: 5,
        good: 8,
        chars: 200,
        items: 4,
        missing: 3,
        anomalies: 2,
    },
    Level {
        ctx: 3,
        core: 8,
        ent_lines: 4,
        good: 6,
        chars: 200,
        items: 3,
        missing: 2,
        anomalies: 1,
    },
    Level {
        ctx: 2,
        core: 6,
        ent_lines: 3,
        good: 4,
        chars: 160,
        items: 3,
        missing: 2,
        anomalies: 1,
    },
    Level {
        ctx: 2,
        core: 5,
        ent_lines: 2,
        good: 3,
        chars: 140,
        items: 2,
        missing: 1,
        anomalies: 1,
    },
    Level {
        ctx: 1,
        core: 4,
        ent_lines: 2,
        good: 2,
        chars: 120,
        items: 2,
        missing: 1,
        anomalies: 1,
    },
    Level {
        ctx: 1,
        core: 3,
        ent_lines: 1,
        good: 2,
        chars: 110,
        items: 1,
        missing: 0,
        anomalies: 1,
    },
    Level {
        ctx: 0,
        core: 3,
        ent_lines: 1,
        good: 1,
        chars: 100,
        items: 1,
        missing: 0,
        anomalies: 0,
    },
    Level {
        ctx: 0,
        core: 2,
        ent_lines: 1,
        good: 0,
        chars: 90,
        items: 1,
        missing: 0,
        anomalies: 0,
    },
];

fn fit_budget(pack: &mut CluePack, full: &[FullRegion], missing: &[ClueItem], opts: &ClueOptions) {
    let mut n = full.len();
    loop {
        let mut last = None;
        for lvl in LEVELS {
            pack.regions = full[..n]
                .iter()
                .enumerate()
                .map(|(k, r)| shape(r, k + 1, lvl))
                .collect();
            pack.missing = missing.iter().take(lvl.missing).cloned().collect();
            let md = render_markdown(pack, opts);
            let fits = md.len() <= opts.budget_bytes;
            last = Some(md);
            if fits {
                break;
            }
        }
        let md = last.unwrap_or_default();
        if md.len() <= opts.budget_bytes || n <= 1 {
            pack.omitted_regions += full.len() - n;
            pack.markdown_bytes = md.len();
            pack.markdown = md;
            return;
        }
        n -= 1;
    }
}

fn shape(r: &FullRegion, rank: usize, lvl: Level) -> ClueRegion {
    let mut out = r.base.clone();
    out.rank = rank;
    out.items.truncate(lvl.items);
    for i in &mut out.items {
        i.pattern = truncate_chars(&i.pattern, lvl.chars);
    }
    out.timing.truncate(lvl.anomalies);
    out.order.truncate(lvl.anomalies.saturating_sub(1));
    for t in &mut out.timing {
        t.from_pattern = truncate_chars(&t.from_pattern, lvl.chars / 2);
        t.to_pattern = truncate_chars(&t.to_pattern, lvl.chars / 2);
    }
    for o in &mut out.order {
        o.first_pattern = truncate_chars(&o.first_pattern, lvl.chars / 2);
        o.then_pattern = truncate_chars(&o.then_pattern, lvl.chars / 2);
    }
    out.bad_excerpt = shape_ents(&r.ents, lvl, None);
    out.shown_ranges = ranges_of(&out.bad_excerpt);
    out.good_match = match &r.good {
        Some((gm, ents, focus)) if lvl.good > 0 && !ents.is_empty() => {
            let mut gm = gm.clone();
            // Centre the shown good lines on where the differences fall.
            let centre = ((ents.len() as f32 * focus) as usize).min(ents.len() - 1);
            let s = centre
                .saturating_sub(lvl.good / 3)
                .min(ents.len().saturating_sub(lvl.good));
            let e = (s + lvl.good).min(ents.len());
            gm.excerpt = shape_ents(
                &ents[s..e],
                Level {
                    ent_lines: lvl.ent_lines.min(3),
                    ..lvl
                },
                Some(()),
            );
            Some(gm)
        }
        Some((gm, _, _)) => Some(GoodMatch {
            excerpt: Vec::new(),
            ..gm.clone()
        }),
        None => None,
    };
    out
}

/// Pick entries to show: the strongest differing entries (at most
/// `lvl.core`), small holes between them, and `lvl.ctx` entries around.
/// `all` shows every entry given (good side).
fn shape_ents(ents: &[Ent], lvl: Level, all: Option<()>) -> Vec<ClueLine> {
    let mut keep = vec![all.is_some(); ents.len()];
    if all.is_none() {
        // First occurrence of each difference (strongest first), then the
        // other occurrences: a region shows all its differences before it
        // repeats one.
        let mut marked: Vec<usize> = (0..ents.len()).filter(|&i| ents[i].w > 0.0).collect();
        let mut seen = HashSet::new();
        let (mut firsts, mut rest): (Vec<usize>, Vec<usize>) =
            marked.iter().partition(|&&i| seen.insert(ents[i].src));
        let by_w = |v: &mut Vec<usize>| {
            v.sort_by(|&a, &b| ents[b].w.total_cmp(&ents[a].w).then(a.cmp(&b)))
        };
        by_w(&mut firsts);
        by_w(&mut rest);
        marked = firsts.into_iter().chain(rest).collect();
        marked.truncate(lvl.core.max(1));
        marked.sort_unstable();
        let (Some(&lo), Some(&hi)) = (marked.first(), marked.last()) else {
            return Vec::new();
        };
        for &i in &marked {
            keep[i] = true;
        }
        for w in marked.windows(2) {
            if w[1] - w[0] <= 2 {
                keep[w[0]..w[1]].iter_mut().for_each(|k| *k = true);
            }
        }
        for k in keep.iter_mut().take(lo).skip(lo.saturating_sub(lvl.ctx)) {
            *k = true;
        }
        for k in keep
            .iter_mut()
            .take((hi + 1 + lvl.ctx).min(ents.len()))
            .skip(hi + 1)
        {
            *k = true;
        }
    }
    let mut out = Vec::new();
    let mut prev: Option<usize> = None;
    for (i, e) in ents.iter().enumerate() {
        if !keep[i] {
            continue;
        }
        if let Some(p) = prev
            && i > p + 1
        {
            let skipped: usize = ents[p + 1..i].iter().map(|e| e.lines.len().max(1)).sum();
            out.push(ClueLine {
                line_no: 0,
                text: format!("… {skipped}"),
                marked: false,
            });
        }
        prev = Some(i);
        let marked = e.w > 0.0;
        for (k, l) in e.lines.iter().take(lvl.ent_lines).enumerate() {
            out.push(ClueLine {
                line_no: e.line_no + k,
                text: truncate_chars(l, lvl.chars),
                marked,
            });
        }
        if e.lines.len() > lvl.ent_lines {
            out.push(ClueLine {
                line_no: 0,
                text: format!("… {}", e.lines.len() - lvl.ent_lines),
                marked: false,
            });
        }
    }
    out
}

fn ranges_of(lines: &[ClueLine]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for l in lines.iter().filter(|l| l.line_no > 0) {
        match out.last_mut() {
            Some((_, e)) if l.line_no <= *e + 1 => *e = (*e).max(l.line_no),
            _ => out.push((l.line_no, l.line_no)),
        }
    }
    out
}

fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_owned(),
        Some((i, _)) => format!("{}…", &s[..i]),
    }
}

// ---------------------------------------------------------------------------
// Markdown

struct Words {
    title: &'static str,
    intro: &'static str,
    masked: &'static str,
    problem: &'static str,
    time: &'static str,
    no_match: &'static str,
    none: &'static str,
    region: &'static str,
    line_of: &'static str,
    why: &'static str,
    diffs: &'static str,
    counts: &'static str,
    slower: &'static str,
    order: &'static str,
    failing: &'static str,
    good: &'static str,
    similarity: &'static str,
    no_good: &'static str,
    missing: &'static str,
    more: &'static str,
    questions: &'static str,
    q: [&'static str; 3],
}

fn words(lang: Lang) -> &'static Words {
    const EN: Words = Words {
        title: "# Logveer clues: failing log vs {n} good log(s)",
        intro: "Regions where the failing log differs from the good run, found offline by Logveer. They show where to look, not the cause. `>` marks lines that differ; `…` marks skipped lines.",
        masked: " Values like <IP_1> are masked.",
        problem: "Problem description",
        time: "Approximate time",
        no_match: "(No region matched the description; regions are ranked by the differences alone.)",
        none: "No differences found between the logs.",
        region: "Failing log",
        line_of: "line",
        why: "Why",
        diffs: "Differences",
        counts: "good {g}, failing {b}",
        slower: "Slower step",
        order: "Order reversed",
        failing: "Failing log",
        good: "Good log",
        similarity: "similarity",
        no_good: "Good log: no similar region found.",
        missing: "Lines only in the good log",
        more: "more region(s) left out to fit the size limit",
        questions: "Questions",
        q: [
            "Which region most likely shows the failure, and what is the root cause?",
            "What does the good log do at the same point that the failing log does not?",
            "What should I check or collect next to confirm it?",
        ],
    };
    const ZH: Words = Words {
        title: "# Logveer 线索：异常日志 vs {n} 份正常日志",
        intro: "以下是 Logveer 在本机离线对比出的、异常日志与正常日志不同的区域。它们只指出该看哪里，不是结论。`>` 标出有差异的行，`…` 表示省略。",
        masked: "形如 <IP_1> 的值已脱敏。",
        problem: "问题描述",
        time: "大致时间",
        no_match: "（描述中的词在各区域都没有出现，区域只按差异排序。）",
        none: "两份日志没有找到差异。",
        region: "异常日志",
        line_of: "行",
        why: "入选原因",
        diffs: "差异",
        counts: "正常 {g}，异常 {b}",
        slower: "变慢的步骤",
        order: "顺序反转",
        failing: "异常日志",
        good: "正常日志",
        similarity: "相似度",
        no_good: "正常日志：没有找到相似片段。",
        missing: "只在正常日志里出现的行",
        more: "个区域因篇幅限制未列出",
        questions: "请回答",
        q: [
            "哪个区域最可能是故障所在？根因是什么？",
            "在同一位置，正常日志做了什么而异常日志没有？",
            "为确认结论，下一步该检查或收集什么？",
        ],
    };
    const JA: Words = Words {
        title: "# Logveer 手がかり：異常ログ vs 正常ログ {n} 件",
        intro: "Logveer がローカル・オフラインで比較し、異常ログが正常ログと異なる箇所を抜き出したものです。見るべき場所を示すだけで、結論ではありません。`>` は差分のある行、`…` は省略です。",
        masked: "<IP_1> のような値はマスク済みです。",
        problem: "問題の説明",
        time: "おおよその時刻",
        no_match: "（説明の語はどの領域にも見つからず、差分のみで順位付けしています。）",
        none: "2 つのログに差分は見つかりませんでした。",
        region: "異常ログ",
        line_of: "行目",
        why: "選んだ理由",
        diffs: "差分",
        counts: "正常 {g}、異常 {b}",
        slower: "遅くなった処理",
        order: "順序の逆転",
        failing: "異常ログ",
        good: "正常ログ",
        similarity: "類似度",
        no_good: "正常ログ：類似箇所は見つかりませんでした。",
        missing: "正常ログにだけある行",
        more: "件の領域はサイズ制限のため省略",
        questions: "質問",
        q: [
            "障害が最も現れているのはどの領域で、根本原因は何ですか？",
            "同じ箇所で、正常ログは何をしていて異常ログはしていませんか？",
            "確認のため、次に何を調べ・集めるべきですか？",
        ],
    };
    match lang {
        Lang::En => &EN,
        Lang::Zh => &ZH,
        Lang::Ja => &JA,
    }
}

fn category_text(c: &DiffCategory, lang: Lang) -> &'static str {
    use DiffCategory::*;
    match (lang, c) {
        (Lang::En, OnlyInBad) => "new",
        (Lang::En, OnlyInGood) => "missing",
        (Lang::En, FreqSpike) => "more often",
        (Lang::En, FreqDrop) => "less often",
        (Lang::En, NumericDrift) => "numbers changed",
        (Lang::En, Normal) => "same",
        (Lang::Zh, OnlyInBad) => "仅异常有",
        (Lang::Zh, OnlyInGood) => "异常中缺失",
        (Lang::Zh, FreqSpike) => "异常中暴涨",
        (Lang::Zh, FreqDrop) => "异常中骤减",
        (Lang::Zh, NumericDrift) => "数值漂移",
        (Lang::Zh, Normal) => "相同",
        (Lang::Ja, OnlyInBad) => "異常のみ",
        (Lang::Ja, OnlyInGood) => "異常で欠落",
        (Lang::Ja, FreqSpike) => "異常で急増",
        (Lang::Ja, FreqDrop) => "異常で急減",
        (Lang::Ja, NumericDrift) => "数値の変化",
        (Lang::Ja, Normal) => "同じ",
    }
}

fn reason_text(r: &ClueReason, lang: Lang) -> String {
    use ClueReason::*;
    match (lang, r) {
        (Lang::En, TopDifference { rank, category }) => {
            format!("#{rank} difference ({})", category_text(category, lang))
        }
        (Lang::En, Cluster { count }) => format!("{count} differences close together"),
        (Lang::En, MissingNearby { count }) => {
            format!("{count} good-log line(s) missing here")
        }
        (Lang::En, FirstDivergence) => "where the logs first diverge".into(),
        (Lang::En, Timing { ratio }) => format!("a step is {ratio:.1}× slower"),
        (Lang::En, Order) => "steps run in a different order".into(),
        (Lang::En, HintTime { secs }) => format!("{secs}s from the reported time"),
        (Lang::En, HintWords { words }) => {
            format!("matches the description: {}", words.join(", "))
        }
        (Lang::Zh, TopDifference { rank, category }) => {
            format!("第 {rank} 名差异（{}）", category_text(category, lang))
        }
        (Lang::Zh, Cluster { count }) => format!("{count} 条差异挨在一起"),
        (Lang::Zh, MissingNearby { count }) => format!("正常日志的 {count} 行在这里缺失"),
        (Lang::Zh, FirstDivergence) => "两份日志开始分叉的地方".into(),
        (Lang::Zh, Timing { ratio }) => format!("有一步慢了 {ratio:.1} 倍"),
        (Lang::Zh, Order) => "执行顺序不同".into(),
        (Lang::Zh, HintTime { secs }) => format!("距所报时间 {secs} 秒"),
        (Lang::Zh, HintWords { words }) => format!("与问题描述吻合：{}", words.join("、")),
        (Lang::Ja, TopDifference { rank, category }) => {
            format!("差分 {rank} 位（{}）", category_text(category, lang))
        }
        (Lang::Ja, Cluster { count }) => format!("差分 {count} 件が近接"),
        (Lang::Ja, MissingNearby { count }) => format!("正常ログの {count} 行がここで欠落"),
        (Lang::Ja, FirstDivergence) => "2 つのログが分岐し始める箇所".into(),
        (Lang::Ja, Timing { ratio }) => format!("処理が {ratio:.1} 倍遅い"),
        (Lang::Ja, Order) => "実行順序が異なる".into(),
        (Lang::Ja, HintTime { secs }) => format!("報告時刻から {secs} 秒"),
        (Lang::Ja, HintWords { words }) => format!("説明と一致：{}", words.join("、")),
    }
}

/// The reasons as one sentence.
pub fn reasons_text(rs: &[ClueReason], lang: Lang) -> String {
    let sep = if lang == Lang::En { "; " } else { "；" };
    rs.iter()
        .map(|r| reason_text(r, lang))
        .collect::<Vec<_>>()
        .join(sep)
}

/// Fence longer than any backtick run in the lines.
fn fence(lines: &[ClueLine]) -> String {
    let mut longest = 0;
    for l in lines {
        let mut run = 0;
        for c in l.text.chars() {
            run = if c == '`' { run + 1 } else { 0 };
            longest = longest.max(run);
        }
    }
    "`".repeat((longest + 1).max(3))
}

fn code_block(out: &mut String, lines: &[ClueLine], mark: bool) {
    let f = fence(lines);
    let width = lines
        .iter()
        .map(|l| l.line_no)
        .max()
        .unwrap_or(0)
        .to_string()
        .len();
    let _ = writeln!(out, "{f}text");
    for l in lines {
        let m = if !mark {
            ""
        } else if l.marked {
            "> "
        } else {
            "  "
        };
        if l.line_no == 0 {
            let _ = writeln!(out, "{m}{:>width$} {}", "", l.text);
        } else {
            let _ = writeln!(out, "{m}{:>width$} {}", l.line_no, l.text);
        }
    }
    let _ = writeln!(out, "{f}");
}

/// Inline code span that survives backticks in the pattern.
fn code_span(s: &str) -> String {
    let s = s.replace('\n', " ");
    if s.contains('`') {
        format!("`` {s} ``")
    } else {
        format!("`{s}`")
    }
}

/// Render the pack as a Markdown prompt (also stored in
/// [`CluePack::markdown`] by [`build`]).
pub fn render_markdown(p: &CluePack, opts: &ClueOptions) -> String {
    let lang = opts.lang;
    let w = words(lang);
    let colon = if lang == Lang::En { ": " } else { "：" };
    let mut o = String::with_capacity(opts.budget_bytes + 256);
    let _ = writeln!(o, "{}\n", w.title.replace("{n}", &p.n_good.to_string()));
    o.push_str(w.intro);
    if p.redacted {
        o.push_str(w.masked);
    }
    o.push_str("\n\n");
    if let Some(h) = &p.hint {
        if !h.description.trim().is_empty() {
            let _ = writeln!(o, "- {}{colon}{}", w.problem, h.description.trim());
        }
        if !h.approx_time.trim().is_empty() {
            let _ = writeln!(o, "- {}{colon}{}", w.time, h.approx_time.trim());
        }
        if p.hint_matched == Some(false) {
            let _ = writeln!(o, "- {}", w.no_match);
        }
        o.push('\n');
    }
    if p.regions.is_empty() {
        let _ = writeln!(o, "{}\n", w.none);
    }
    for r in &p.regions {
        let _ = write!(
            o,
            "## {}. {} L{}–L{}",
            r.rank, w.region, r.bad_start_line, r.bad_end_line
        );
        if let (Some(m), Some(l)) = (&r.member, r.member_line) {
            let _ = write!(o, " · {m} {} {l}", w.line_of);
        }
        o.push('\n');
        let _ = writeln!(o, "{}{colon}{}", w.why, reasons_text(&r.reasons, lang));
        if !r.items.is_empty() {
            let _ = writeln!(o, "{}{}", w.diffs, colon.trim_end());
            for i in &r.items {
                let counts = w
                    .counts
                    .replace("{g}", &i.good_count.to_string())
                    .replace("{b}", &i.bad_count.to_string());
                let _ = writeln!(
                    o,
                    "- {} {} ({counts})",
                    category_text(&i.category, lang),
                    code_span(&i.pattern)
                );
            }
        }
        for t in &r.timing {
            let _ = writeln!(
                o,
                "{}{colon}{} → {}: {} ms → {} ms",
                w.slower,
                code_span(&t.from_pattern),
                code_span(&t.to_pattern),
                t.good_ms,
                t.bad_ms
            );
        }
        for x in &r.order {
            let _ = writeln!(
                o,
                "{}{colon}{} → {} ({})",
                w.order,
                code_span(&x.first_pattern),
                code_span(&x.then_pattern),
                w.counts
                    .replace("{g}", &x.good_count.to_string())
                    .replace("{b}", &x.bad_count.to_string()),
            );
        }
        if !r.bad_excerpt.is_empty() {
            let _ = writeln!(o, "{}{}", w.failing, colon.trim_end());
            code_block(&mut o, &r.bad_excerpt, true);
        }
        match &r.good_match {
            Some(g) if !g.excerpt.is_empty() => {
                let _ = writeln!(
                    o,
                    "{} ({} L{}–L{}, {} {:.2}){}",
                    w.good,
                    g.file,
                    g.start_line,
                    g.end_line,
                    w.similarity,
                    g.similarity,
                    colon.trim_end()
                );
                code_block(&mut o, &g.excerpt, false);
            }
            Some(g) => {
                let _ = writeln!(
                    o,
                    "{} ({} L{}–L{}, {} {:.2})",
                    w.good, g.file, g.start_line, g.end_line, w.similarity, g.similarity
                );
            }
            None if opts.good_match => {
                let _ = writeln!(o, "{}", w.no_good);
            }
            None => {}
        }
        o.push('\n');
    }
    if !p.missing.is_empty() {
        let _ = writeln!(o, "## {}", w.missing);
        for m in &p.missing {
            let _ = writeln!(
                o,
                "- {} ({})",
                code_span(&m.pattern),
                w.counts
                    .replace("{g}", &m.good_count.to_string())
                    .replace("{b}", &m.bad_count.to_string())
            );
        }
        o.push('\n');
    }
    if p.omitted_regions > 0 && !p.regions.is_empty() {
        let _ = writeln!(o, "({} {})\n", p.omitted_regions, w.more);
    }
    if opts.questions {
        let _ = writeln!(o, "## {}", w.questions);
        for (k, q) in w.q.iter().enumerate() {
            let _ = writeln!(o, "{}. {q}", k + 1);
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{AnalysisOptions, Input};
    use crate::diff_engine::DiffConfig;

    fn input(name: &str, s: &str) -> Input {
        Input::Bytes {
            name: name.into(),
            bytes: s.as_bytes().to_vec(),
        }
    }

    fn log(lines: &[String]) -> String {
        let mut s = String::new();
        for (i, l) in lines.iter().enumerate() {
            let _ = writeln!(
                s,
                "2025-01-01 10:{:02}:{:02}.000 INFO [svc] {l}",
                i / 60 % 60,
                i % 60
            );
        }
        s
    }

    /// 400 lines of routine work; the bad run has a burst of errors at
    /// `at` and an unrelated new line near the end.
    fn pair(at: usize) -> (String, String) {
        let routine = |i: usize| format!("worker {} processed batch {} ok", i % 4, i);
        let good: Vec<String> = (0..400).map(routine).collect();
        let mut bad: Vec<String> = (0..400).map(routine).collect();
        bad.insert(at, "ERROR connection reset by peer 10.1.2.3".into());
        bad.insert(at + 1, "ERROR retry 1 failed: connection refused".into());
        bad.insert(at + 2, "ERROR giving up on upstream db-primary".into());
        bad.insert(380, "cache warmup took longer than expected".into());
        (log(&good), log(&bad))
    }

    fn analysis(g: &str, b: &str) -> Analysis {
        Analysis::open(
            vec![input("good.log", g)],
            input("bad.log", b),
            &AnalysisOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn neighbouring_differences_form_one_region() {
        let (g, b) = pair(200);
        let an = analysis(&g, &b);
        let d = an.diff(&DiffConfig::default());
        let p = build(&an, &d, &ClueOptions::default()).unwrap();
        assert!(!p.regions.is_empty());
        let r = &p.regions[0];
        // The three errors are lines 201..=203.
        assert!(r.bad_start_line <= 201 && r.bad_end_line >= 203, "{r:?}");
        assert!(r.items.len() >= 3, "{:?}", r.items);
        assert!(r.reasons.contains(&ClueReason::Cluster {
            count: r.items.len()
        }));
        // The errors appear in only one region.
        let with_err = p
            .regions
            .iter()
            .filter(|r| {
                r.bad_excerpt
                    .iter()
                    .any(|l| l.marked && l.text.contains("ERROR"))
            })
            .count();
        assert_eq!(with_err, 1);
        // Redacted by default.
        assert!(p.redacted);
        assert!(!p.markdown.contains("10.1.2.3"), "{}", p.markdown);
        assert!(p.markdown_bytes <= 4096);
        assert_eq!(p.markdown_bytes, p.markdown.len());
        // The good side shows the same routine flow.
        let gm = r.good_match.as_ref().expect("good match");
        assert!(
            gm.excerpt
                .iter()
                .any(|l| l.text.contains("processed batch"))
        );
        let lines: Vec<usize> = r.shown_ranges.iter().flat_map(|&(a, b)| a..=b).collect();
        assert!(lines.contains(&201) && lines.contains(&203));
    }

    #[test]
    fn budget_is_respected_and_detail_shrinks_first() {
        let (g, b) = pair(100);
        let an = analysis(&g, &b);
        let d = an.diff(&DiffConfig::default());
        let full = build(&an, &d, &ClueOptions::default()).unwrap();
        let small = build(
            &an,
            &d,
            &ClueOptions {
                budget_bytes: 1200,
                ..ClueOptions::default()
            },
        )
        .unwrap();
        assert!(small.markdown_bytes <= 1200, "{}", small.markdown);
        assert!(!small.regions.is_empty());
        assert!(small.markdown_bytes < full.markdown_bytes);
        // The top region keeps its differing lines.
        assert!(small.regions[0].bad_excerpt.iter().any(|l| l.marked));
    }

    #[test]
    fn hint_words_lift_the_matching_region() {
        let (g, b) = pair(200);
        let an = analysis(&g, &b);
        let hint = ProblemHint {
            description: "cache warmup is slow after deploy".into(),
            ..ProblemHint::default()
        };
        let d = an.diff(&DiffConfig {
            hint: Some(hint.clone()),
            ..DiffConfig::default()
        });
        let p = build(
            &an,
            &d,
            &ClueOptions {
                hint: Some(hint),
                ..ClueOptions::default()
            },
        )
        .unwrap();
        assert_eq!(p.hint_matched, Some(true));
        let r = &p.regions[0];
        assert!(
            r.bad_excerpt
                .iter()
                .any(|l| l.text.contains("cache warmup")),
            "{}",
            p.markdown
        );
        assert!(
            r.reasons
                .iter()
                .any(|x| matches!(x, ClueReason::HintWords { words } if words.iter().any(|w| w == "cache" || w == "warmup")))
        );
    }

    #[test]
    fn unmatched_hint_changes_nothing() {
        let (g, b) = pair(200);
        let an = analysis(&g, &b);
        let d = an.diff(&DiffConfig::default());
        let plain = build(&an, &d, &ClueOptions::default()).unwrap();
        let hinted = build(
            &an,
            &d,
            &ClueOptions {
                hint: Some(ProblemHint {
                    description: "bluetooth pairing dialog never appears".into(),
                    ..ProblemHint::default()
                }),
                ..ClueOptions::default()
            },
        )
        .unwrap();
        assert_eq!(hinted.hint_matched, Some(false));
        let starts = |p: &CluePack| {
            p.regions
                .iter()
                .map(|r| r.bad_start_line)
                .collect::<Vec<_>>()
        };
        assert_eq!(starts(&plain), starts(&hinted));
        assert!(hinted.markdown.contains("No region matched"));
    }

    #[test]
    fn markdown_in_three_languages() {
        let (g, b) = pair(50);
        let an = analysis(&g, &b);
        let d = an.diff(&DiffConfig::default());
        for (lang, needle) in [
            (Lang::En, "Questions"),
            (Lang::Zh, "请回答"),
            (Lang::Ja, "質問"),
        ] {
            let p = build(
                &an,
                &d,
                &ClueOptions {
                    lang,
                    ..ClueOptions::default()
                },
            )
            .unwrap();
            assert!(p.markdown.contains(needle), "{lang:?}: {}", p.markdown);
            assert!(p.markdown_bytes <= 4096);
        }
        assert_eq!(Lang::from_id("zh-CN"), Some(Lang::Zh));
        assert_eq!(Lang::from_id("fr"), None);
    }

    #[test]
    fn identical_logs_give_an_empty_pack() {
        let (g, _) = pair(10);
        let an = analysis(&g, &g);
        let d = an.diff(&DiffConfig::default());
        let p = build(&an, &d, &ClueOptions::default()).unwrap();
        assert!(p.regions.is_empty());
        assert!(p.markdown.contains("No differences"));
    }

    #[test]
    fn fences_survive_backticks() {
        let lines = vec![ClueLine {
            line_no: 3,
            text: "run ```x```".into(),
            marked: true,
        }];
        let mut s = String::new();
        code_block(&mut s, &lines, true);
        assert!(s.starts_with("````text\n"), "{s}");
        assert_eq!(code_span("a`b"), "`` a`b ``");
    }

    #[test]
    fn json_round_trip_keeps_regions() {
        let (g, b) = pair(120);
        let an = analysis(&g, &b);
        let d = an.diff(&DiffConfig::default());
        let p = build(&an, &d, &ClueOptions::default()).unwrap();
        let v = serde_json::to_value(&p).unwrap();
        assert!(v["regions"][0]["bad_start_line"].as_u64().is_some());
        assert!(v["regions"][0]["shown_ranges"].is_array());
        assert!(v.get("markdown").is_none());
        let back: CluePack = serde_json::from_value(v).unwrap();
        assert_eq!(back.regions.len(), p.regions.len());
    }
}
