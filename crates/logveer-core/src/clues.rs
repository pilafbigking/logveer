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
use crate::incidents::{self, Incident, IncidentExcerpt, IncidentKind, IncidentOptions, TargetApp};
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
    /// Target app (Android package); `None` or `"auto"` finds it from the
    /// problem description, the latest crash / ANR or the last foreground
    /// app.
    pub app: Option<String>,
    /// List crashes, ANRs, kills and restarts of the failing log
    /// ([`incidents`]) and show the most relevant ones first.
    pub incidents: bool,
    /// Device facts for the header (model, OS build, chip platform, capture
    /// time), e.g. from a bugreport's header; when empty, a `Build
    /// fingerprint` near the top of each log is used.
    pub devices: Vec<DeviceContext>,
}

/// Facts about the device that wrote one log.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceContext {
    /// `bad` or `good:N`.
    pub file: String,
    /// Label and value, in display order (`model`, `android`, `build`,
    /// `platform`, `kernel`, ...).
    pub fields: Vec<(String, String)>,
    /// When the log was captured (same clock as the log's timestamps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_time_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_time_ms: Option<i64>,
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
            app: None,
            incidents: true,
            devices: Vec::new(),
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
    /// The app the pack is about, and how it was chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_app: Option<TargetApp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceContext>,
    /// Incidents of the failing log, best first (at most 20); those shown
    /// as regions carry the same data in [`ClueRegion::incident`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incidents: Vec<Incident>,
    /// Incidents first, then regions where the logs differ; best first.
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
    /// Incidents not shown as regions listed in the Markdown (set per level
    /// of detail).
    #[serde(skip)]
    list_others: usize,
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
    /// The region is this incident's record (crash, ANR, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<Incident>,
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
    TopDifference {
        rank: usize,
        category: DiffCategory,
    },
    Cluster {
        count: usize,
    },
    MissingNearby {
        count: usize,
    },
    FirstDivergence,
    Timing {
        ratio: f32,
    },
    Order,
    HintTime {
        secs: i64,
    },
    HintWords {
        words: Vec<String>,
    },
    Incident {
        incident: IncidentKind,
        target: bool,
        occurrences: usize,
    },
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
    /// The difference's first line in the bad log (its anchor, the line a
    /// ranked difference list points at).
    anchor: bool,
}

#[derive(Debug)]
struct Cluster {
    first: usize,
    last: usize,
    points: Vec<Point>,
    score: f32,
    hint_reasons: Vec<ClueReason>,
    /// Inside an incident of another app than the target (pushed down).
    other_app: bool,
}

impl Cluster {
    fn srcs(&self) -> HashSet<Src> {
        self.points.iter().map(|p| p.src).collect()
    }

    /// Ranks of the differences whose first bad line is here.
    fn anchors(&self) -> HashSet<usize> {
        self.points
            .iter()
            .filter(|p| p.anchor)
            .filter_map(|p| match p.src {
                Src::Item(r) => Some(r),
                _ => None,
            })
            .collect()
    }
}

/// Differences ranked this high keep a region of their own (where their
/// first bad line is) and their anchor lines in it.
const ANCHOR_RANKS: usize = 5;
/// Anchors of differences ranked this high are always shown in their region.
const SHOWN_ANCHOR_RANKS: usize = 10;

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

    // 0. Incidents and the target app.
    let scan = if opts.incidents {
        incidents::scan(
            an,
            &IncidentOptions {
                app: opts.app.clone(),
                hint: hint.clone(),
                capture_time_ms: opts
                    .devices
                    .iter()
                    .find(|d| d.file == "bad")
                    .and_then(|d| d.capture_time_ms),
            },
        )?
    } else {
        incidents::IncidentScan::default()
    };
    let target = scan.target.clone();
    let shown_inc = pick_incidents(&scan, opts.max_regions);
    let mut inc_regions: Vec<FullRegion> = Vec::with_capacity(shown_inc.len());
    let mut inc_spans: Vec<(usize, usize)> = Vec::new();
    for &i in &shown_inc {
        let inc = &scan.incidents[i];
        let ex = incidents::excerpt(bad, inc, target.as_ref().map(|t| t.package.as_str()))?;
        if matches!(
            inc.kind,
            IncidentKind::ProcessDied | IncidentKind::LowMemoryKill
        ) {
            // A bare death line: its context is a guess, keep the
            // differences around it as regions of their own.
        } else {
            inc_spans.push((ex.first_entry, ex.end_entry.saturating_sub(1)));
            inc_spans.extend(inc.entries.iter().map(|&e| (e, e + 30)));
        }
        inc_regions.push(incident_region(an, inc, ex, hint.as_ref()));
    }
    // Spans of incidents not shown, about other apps: differences there
    // are pushed down when the target app is known.
    let other_spans: Vec<(usize, usize)> = if target.is_some() {
        scan.incidents
            .iter()
            .enumerate()
            .filter(|(i, inc)| !shown_inc.contains(i) && !inc.target)
            .flat_map(|(_, inc)| inc.entries.iter().map(|&e| (e, e + 40)))
            .collect()
    } else {
        Vec::new()
    };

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
                        anchor: t.first_bad_entry == Some(e),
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
                anchor: false,
            });
        }
    }
    for (k, tm) in diff.timing_anomalies.iter().take(3).enumerate() {
        if tm.bad_entry_pair.1 < n_bad {
            points.push(Point {
                entry: tm.bad_entry_pair.1,
                src: Src::Timing(k),
                w: rank_weight(4 + 2 * k),
                anchor: false,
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
                other_app: false,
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
    // Differences inside a shown incident belong to it; those inside other
    // apps' incidents count less.
    let overlaps = |c: &Cluster, spans: &[(usize, usize)]| {
        spans.iter().any(|&(a, b)| c.first <= b && a <= c.last)
    };
    if !inc_spans.is_empty() {
        let mut kept = Vec::with_capacity(clusters.len());
        for c in clusters {
            if !overlaps(&c, &inc_spans) {
                kept.push(c);
                continue;
            }
            if let Some(r) = inc_regions.iter_mut().find(|r| {
                r.inc
                    .as_ref()
                    .is_some_and(|x| c.first <= x.end_entry && x.first_entry <= c.last)
            }) {
                for p in &c.points {
                    if let Src::Item(rank) | Src::Missing(rank) = p.src
                        && !r.base.items.iter().any(|i| i.diff_rank == rank + 1)
                    {
                        r.base.items.push(clue_item(diff, rank));
                    }
                }
            }
        }
        clusters = kept;
    }
    if !other_spans.is_empty() {
        for c in &mut clusters {
            if overlaps(c, &other_spans) {
                c.score *= 0.4;
                c.other_app = true;
            }
        }
    }
    for r in &mut inc_regions {
        r.base.items.sort_by_key(|i| i.diff_rank);
    }

    // 3. Problem description.
    let mut hint_matched = None;
    if let Some(h) = &hint {
        let mut m = apply_hint(an, diff, h, &mut clusters);
        for r in &inc_regions {
            m |= r.base.reasons.iter().any(|x| {
                matches!(
                    x,
                    ClueReason::HintWords { .. } | ClueReason::HintTime { .. }
                )
            });
        }
        hint_matched = Some(m);
    }

    // 4. Diversity.
    let limit = opts.max_regions.saturating_sub(inc_regions.len());
    let picked = pick_diverse(bad, &clusters, opts, limit);
    let omitted = clusters.len() - picked.len();

    // 5. Detail.
    let mut regions = inc_regions;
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
    let mut inc_list: Vec<Incident> = scan.incidents.iter().take(20).cloned().collect();
    let mut devices = if opts.devices.is_empty() {
        sniff_devices(an)
    } else {
        opts.devices.clone()
    };

    // 6. Redact, then fit the budget.
    let mut hint_out = hint.clone();
    if let Some(r) = redactor.as_deref_mut() {
        for reg in &mut regions {
            redact_region(reg, r);
        }
        for m in &mut missing {
            m.pattern = r.redact(&m.pattern);
        }
        for i in &mut inc_list {
            i.headline = r.redact(&i.headline);
        }
        for d in &mut devices {
            for (_, v) in &mut d.fields {
                *v = r.redact(v);
            }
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
        target_app: target,
        devices,
        incidents: inc_list,
        regions: Vec::new(),
        missing: Vec::new(),
        omitted_regions: omitted,
        total_differences: diff.items.len(),
        redacted: redactor.is_some(),
        budget_bytes: opts.budget_bytes,
        markdown_bytes: 0,
        elapsed_ms: 0,
        markdown: String::new(),
        list_others: 0,
    };
    fit_budget(&mut pack, &regions, &missing, opts);
    pack.elapsed_ms = t0.elapsed().as_millis() as u64;
    Ok(pack)
}

/// Incidents shown as regions: the target app's (two at most), one system
/// restart, and without a target app the two best others. Together at most
/// three, leaving room for regions where the logs differ.
fn pick_incidents(scan: &incidents::IncidentScan, max_regions: usize) -> Vec<usize> {
    let cap = if max_regions >= 4 {
        3
    } else {
        max_regions.saturating_sub(1).max(1)
    };
    let showable = |i: &Incident| {
        !matches!(
            i.kind,
            IncidentKind::ProcessDied | IncidentKind::LowMemoryKill
        ) || i.target
    };
    let mut out: Vec<usize> = Vec::new();
    // The target's crashes and ANRs; its kills and exits only without them.
    let of_target = |primary: bool| {
        (0..scan.incidents.len())
            .filter(move |&i| {
                let x = &scan.incidents[i];
                x.target && x.kind != IncidentKind::SystemRestart && showable(x) && {
                    let p = !matches!(
                        x.kind,
                        IncidentKind::ProcessDied | IncidentKind::LowMemoryKill
                    );
                    p == primary
                }
            })
            .take(2)
            .collect::<Vec<usize>>()
    };
    let mut target_ix = of_target(true);
    if target_ix.is_empty() {
        target_ix = of_target(false);
    }
    // A second incident of the target only when it is not much weaker
    // (an old copy without time is not worth a region).
    if let [a, b] = target_ix[..]
        && scan.incidents[b].score < 0.35 * scan.incidents[a].score
    {
        target_ix.truncate(1);
    }
    let restart =
        (0..scan.incidents.len()).find(|&i| scan.incidents[i].kind == IncidentKind::SystemRestart);
    out.extend(target_ix.iter().copied());
    if let Some(r) = restart {
        out.push(r);
    }
    if target_ix.is_empty() {
        let others = (0..scan.incidents.len())
            .filter(|i| !out.contains(i))
            .filter(|&i| {
                let x = &scan.incidents[i];
                showable(x) && x.kind != IncidentKind::SystemRestart
            })
            .take(if scan.target.is_some() { 1 } else { 2 });
        out.extend(others.collect::<Vec<_>>());
    }
    // Best first, the system restart kept when the cap bites.
    out.sort_by(|&a, &b| scan.incidents[b].score.total_cmp(&scan.incidents[a].score));
    while out.len() > cap {
        let drop = out
            .iter()
            .rposition(|&i| scan.incidents[i].kind != IncidentKind::SystemRestart)
            .unwrap_or(out.len() - 1);
        out.remove(drop);
    }
    out
}

/// A region showing an incident's record.
fn incident_region(
    an: &Analysis,
    inc: &Incident,
    ex: IncidentExcerpt,
    hint: Option<&ProblemHint>,
) -> FullRegion {
    let bad = an.bad();
    let mut reasons = vec![ClueReason::Incident {
        incident: inc.kind,
        target: inc.target,
        occurrences: inc.occurrences,
    }];
    if let Some(h) = hint {
        let (d, syn) = hint::extract_hint_terms(&h.description).matches_in(&format!(
            "{} {}",
            inc.process.as_deref().unwrap_or(""),
            inc.headline
        ));
        if !d.is_empty() {
            let words = d
                .into_iter()
                .chain(syn.into_iter().map(str::to_owned))
                .take(4)
                .collect();
            reasons.push(ClueReason::HintWords { words });
        }
    }
    let (member, member_line) = bad
        .meta
        .member_for_line(inc.start_line)
        .map_or((None, None), |(m, l)| (Some(m.rel_path.clone()), Some(l)));
    let mut inc = inc.clone();
    inc.end_line = ex.end_line;
    let base = ClueRegion {
        rank: 0,
        bad_start_line: inc.start_line,
        bad_end_line: ex.end_line,
        shown_ranges: Vec::new(),
        member,
        member_line,
        score: inc.score,
        incident: Some(inc),
        items: Vec::new(),
        bad_excerpt: Vec::new(),
        good_match: None,
        timing: Vec::new(),
        order: Vec::new(),
        why: reasons_text(&reasons, Lang::En),
        reasons,
    };
    FullRegion {
        base,
        ents: Vec::new(),
        good: None,
        inc: Some(ex),
    }
}

/// `Build fingerprint` / `Build:` near the top of each log (bugreports and
/// tombstones start with them).
fn sniff_devices(an: &Analysis) -> Vec<DeviceContext> {
    let mut out = Vec::new();
    for (k, r) in (0..an.n_good())
        .map(FileRef::Good)
        .chain([FileRef::Bad])
        .enumerate()
    {
        let Ok(f) = an.file(r) else { continue };
        let n = f.entry_templates.len().min(300);
        let Ok(texts) = indexer::read_entry_texts(f, 0, n) else {
            continue;
        };
        let mut fields = Vec::new();
        for t in texts.iter().flat_map(|t| t.lines()) {
            let t = t.trim();
            let (key, val) = if let Some(v) = t.strip_prefix("Build fingerprint: ") {
                ("fingerprint", v.trim_matches('\''))
            } else if let Some(v) = t.strip_prefix("Build: ") {
                ("build", v)
            } else {
                continue;
            };
            if !fields.iter().any(|(k, _): &(String, String)| k == key) {
                fields.push((key.to_owned(), truncate_chars(val, 120)));
            }
            if fields.len() >= 2 {
                break;
            }
        }
        if !fields.is_empty() {
            out.push(DeviceContext {
                file: if k == an.n_good() {
                    "bad".into()
                } else {
                    format!("good:{k}")
                },
                fields,
                capture_time_ms: None,
                boot_time_ms: None,
            });
        }
    }
    // Failing device first.
    out.sort_by_key(|d| d.file != "bad");
    out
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
/// bundle member. Then each of the top [`ANCHOR_RANKS`]
/// differences whose anchor is in no picked region gets that region (unless
/// it lies in another app's incident), in place of the weakest pick that
/// holds no anchor of the top [`SHOWN_ANCHOR_RANKS`] and no match with the
/// problem description (a region of the next ranks is often the fault
/// itself, while the top ones repeat a noisy line family).
fn pick_diverse(
    bad: &IndexedLogFile,
    clusters: &[Cluster],
    opts: &ClueOptions,
    limit: usize,
) -> Vec<usize> {
    let mut picked: Vec<usize> = Vec::new();
    let mut shown: HashSet<Src> = HashSet::new();
    let mut members: HashMap<usize, usize> = HashMap::new();
    let near = 2 * (opts.context_lines + opts.merge_gap);
    let srcs: Vec<HashSet<Src>> = clusters.iter().map(Cluster::srcs).collect();
    let anchors: Vec<HashSet<usize>> = clusters.iter().map(Cluster::anchors).collect();
    let mids: Vec<Option<usize>> = clusters.iter().map(|c| member_idx(bad, c.first)).collect();
    while picked.len() < limit {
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
    // The top differences' own regions.
    let keeps = |i: usize| {
        anchors[i].iter().any(|&r| r < SHOWN_ANCHOR_RANKS) || !clusters[i].hint_reasons.is_empty()
    };
    for r in 0..ANCHOR_RANKS {
        if picked.iter().any(|&p| anchors[p].contains(&r)) {
            continue;
        }
        let Some(i) =
            (0..clusters.len()).find(|&i| anchors[i].contains(&r) && !clusters[i].other_app)
        else {
            continue;
        };
        if picked.len() < limit {
            picked.push(i);
        } else if let Some(k) = (0..picked.len()).rev().find(|&k| !keeps(picked[k])) {
            picked.remove(k);
            picked.push(i);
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
    /// Best rank of a difference whose first bad line this is.
    anchor: Option<usize>,
}

/// A region at full detail.
#[derive(Debug, Clone)]
struct FullRegion {
    base: ClueRegion,
    ents: Vec<Ent>,
    good: Option<(GoodMatch, Vec<Ent>, f32)>,
    /// Incident record (then `ents` is empty).
    inc: Option<IncidentExcerpt>,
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
            anchor: None,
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
        // Anchors in another app's incident are not worth room.
        if let (true, false, Src::Item(r)) = (p.anchor, c.other_app, p.src) {
            e.anchor = Some(e.anchor.map_or(r, |a| a.min(r)));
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
        incident: None,
        items,
        bad_excerpt: Vec::new(),
        good_match: None,
        timing,
        order,
        why: reasons_text(&reasons, Lang::En),
        reasons,
    };
    Ok(FullRegion {
        base,
        ents,
        good,
        inc: None,
    })
}

/// A good region less similar than this is not shown: at 0.3 it is a
/// different part of the log and misleads more than it helps.
const GOOD_MATCH_MIN: f32 = 0.5;

/// Most similar good region for bad entries `start..end`, with its entries
/// and where the region's first difference falls inside it (0..1).
fn good_match(
    an: &Analysis,
    start: usize,
    end: usize,
    first: usize,
) -> Result<Option<(GoodMatch, Vec<Ent>, f32)>> {
    let ms = an.find_similar(FileRef::Bad, (start, end), 1, false)?;
    let Some(m) = ms
        .into_iter()
        .find(|m| m.similarity_score >= GOOD_MATCH_MIN)
    else {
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
    if let Some(x) = &mut r.inc {
        for l in &mut x.lines {
            l.text = red.redact(&l.text);
        }
    }
    if let Some(i) = &mut r.base.incident {
        i.headline = red.redact(&i.headline);
    }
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
    /// Incident lines shown: those of priority up to this
    /// ([`incidents::ExLine::prio`]).
    inc_prio: u8,
    /// Other incidents listed in one line each.
    others: usize,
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
        inc_prio: 3,
        others: 6,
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
        inc_prio: 3,
        others: 5,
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
        inc_prio: 3,
        others: 4,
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
        inc_prio: 3,
        others: 3,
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
        inc_prio: 2,
        others: 2,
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
        inc_prio: 2,
        others: 2,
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
        inc_prio: 1,
        others: 0,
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
        inc_prio: 1,
        others: 0,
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
        inc_prio: 0,
        others: 0,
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
            pack.list_others = lvl.others;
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
    if let Some(x) = &r.inc {
        out.bad_excerpt = shape_incident(x, lvl);
        out.shown_ranges = ranges_of(&out.bad_excerpt);
        return out;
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

/// Pick entries to show: first the anchors of the region's top-ranked
/// differences (their first bad lines, with a line or two around them when
/// the level has context), then the strongest other differing entries (at
/// most `lvl.core` in all), small holes between them, and `lvl.ctx`
/// entries around. `all` shows every entry given (good side).
fn shape_ents(ents: &[Ent], lvl: Level, all: Option<()>) -> Vec<ClueLine> {
    let mut keep = vec![all.is_some(); ents.len()];
    if all.is_none() {
        let mut anchors: Vec<usize> = (0..ents.len())
            .filter(|&i| ents[i].anchor.is_some_and(|r| r < SHOWN_ANCHOR_RANKS))
            .collect();
        anchors.sort_by_key(|&i| (ents[i].anchor, i));
        // Then the first occurrence of each other difference (strongest
        // first), then the other occurrences: a region shows all its
        // differences before it repeats one.
        let mut seen: HashSet<Option<Src>> = anchors.iter().map(|&i| ents[i].src).collect();
        let others: Vec<usize> = (0..ents.len())
            .filter(|&i| ents[i].w > 0.0 && !anchors.contains(&i))
            .collect();
        let (mut firsts, mut rest): (Vec<usize>, Vec<usize>) =
            others.iter().partition(|&&i| seen.insert(ents[i].src));
        let by_w = |v: &mut Vec<usize>| {
            v.sort_by(|&a, &b| ents[b].w.total_cmp(&ents[a].w).then(a.cmp(&b)))
        };
        by_w(&mut firsts);
        by_w(&mut rest);
        let room = lvl.core.max(1).saturating_sub(anchors.len());
        let mut marked: Vec<usize> = firsts.into_iter().chain(rest).take(room).collect();
        let pad = lvl.ctx.min(2);
        for &i in &anchors {
            let hi = (i + pad + 1).min(ents.len());
            keep[i.saturating_sub(pad)..hi].fill(true);
        }
        marked.extend(anchors);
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

/// Incident lines up to the level's priority, with `…` for gaps.
fn shape_incident(x: &IncidentExcerpt, lvl: Level) -> Vec<ClueLine> {
    let mut out = Vec::new();
    let mut prev: Option<usize> = None;
    for l in x.lines.iter().filter(|l| l.prio <= lvl.inc_prio) {
        if let Some(p) = prev
            && l.line_no > p + 1
        {
            out.push(ClueLine {
                line_no: 0,
                text: format!("… {}", l.line_no - p - 1),
                marked: false,
            });
        }
        prev = Some(l.line_no);
        // The record's key lines (exception, signal, abort message) keep
        // more of their text.
        let chars = if l.prio == 0 {
            lvl.chars + 80
        } else {
            lvl.chars
        };
        out.push(ClueLine {
            line_no: l.line_no,
            text: truncate_chars(&l.text, chars),
            marked: l.marked,
        });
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
        (
            _,
            Incident {
                incident,
                target,
                occurrences,
            },
        ) => incident_reason(lang, *incident, *target, *occurrences),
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

fn kind_text(k: IncidentKind, lang: Lang) -> &'static str {
    use IncidentKind::*;
    match (lang, k) {
        (Lang::En, JavaCrash) => "Java crash",
        (Lang::En, NativeCrash) => "native crash",
        (Lang::En, Anr) => "ANR (app not responding)",
        (Lang::En, CrashEvent) => "crash (event log)",
        (Lang::En, LowMemoryKill) => "killed by the low-memory killer",
        (Lang::En, ProcessDied) => "process died",
        (Lang::En, SystemRestart) => "system restart",
        (Lang::Zh, JavaCrash) => "Java 崩溃",
        (Lang::Zh, NativeCrash) => "原生崩溃",
        (Lang::Zh, Anr) => "ANR（应用无响应）",
        (Lang::Zh, CrashEvent) => "崩溃（事件日志）",
        (Lang::Zh, LowMemoryKill) => "被低内存回收杀掉",
        (Lang::Zh, ProcessDied) => "进程退出",
        (Lang::Zh, SystemRestart) => "系统重启",
        (Lang::Ja, JavaCrash) => "Java クラッシュ",
        (Lang::Ja, NativeCrash) => "ネイティブクラッシュ",
        (Lang::Ja, Anr) => "ANR（応答なし）",
        (Lang::Ja, CrashEvent) => "クラッシュ（イベントログ）",
        (Lang::Ja, LowMemoryKill) => "低メモリキラーによる終了",
        (Lang::Ja, ProcessDied) => "プロセス終了",
        (Lang::Ja, SystemRestart) => "システム再起動",
    }
}

fn incident_reason(lang: Lang, k: IncidentKind, target: bool, n: usize) -> String {
    let kind = kind_text(k, lang);
    let whose = match (lang, target || k == IncidentKind::SystemRestart) {
        (_, true) if k == IncidentKind::SystemRestart => String::new(),
        (Lang::En, true) => " of the target app".into(),
        (Lang::En, false) => " of another process".into(),
        (Lang::Zh, true) => "目标 App 的".into(),
        (Lang::Zh, false) => "其他进程的".into(),
        (Lang::Ja, true) => "対象アプリの".into(),
        (Lang::Ja, false) => "他プロセスの".into(),
    };
    let times = match (lang, n) {
        (_, 0 | 1) => String::new(),
        (Lang::En, n) => format!(", {n} times"),
        (Lang::Zh, n) => format!("，共 {n} 次"),
        (Lang::Ja, n) => format!("、{n} 回"),
    };
    match lang {
        Lang::En => format!("{kind}{whose}{times}"),
        _ => format!("{whose}{kind}{times}"),
    }
}

struct IncWords {
    intro: &'static str,
    target: &'static str,
    given: &'static str,
    described: &'static str,
    latest: &'static str,
    foreground: &'static str,
    bad_device: &'static str,
    good_device: &'static str,
    lines: &'static str,
    in_good: &'static str,
    others: &'static str,
}

fn inc_words(lang: Lang) -> &'static IncWords {
    const EN: IncWords = IncWords {
        intro: " Incidents (crashes, ANRs, restarts) of the failing log come first, then regions where it differs.",
        target: "Target app",
        given: "given",
        described: "named in the problem description",
        latest: "guessed: app of the latest crash / ANR",
        foreground: "guessed: last app in the foreground",
        bad_device: "Failing device",
        good_device: "Good device",
        lines: "Seen at",
        in_good: "The same incident also occurs in a good log.",
        others: "Other incidents in the failing log",
    };
    const ZH: IncWords = IncWords {
        intro: "异常日志里的事故（崩溃、ANR、重启）排在前面，之后是两份日志不同的区域。",
        target: "目标 App",
        given: "用户指定",
        described: "问题描述中提到",
        latest: "自动推断：最近一次崩溃 / ANR 所属的 App",
        foreground: "自动推断：最后在前台的 App",
        bad_device: "异常设备",
        good_device: "正常设备",
        lines: "出现位置",
        in_good: "正常日志里也有同样的事故。",
        others: "异常日志中的其他事故",
    };
    const JA: IncWords = IncWords {
        intro: "異常ログのインシデント（クラッシュ、ANR、再起動）を先に、その後に差分のある箇所を示します。",
        target: "対象アプリ",
        given: "指定",
        described: "問題の説明に記載",
        latest: "推定：直近のクラッシュ / ANR のアプリ",
        foreground: "推定：最後に前面にあったアプリ",
        bad_device: "異常端末",
        good_device: "正常端末",
        lines: "出現箇所",
        in_good: "同じインシデントは正常ログにもあります。",
        others: "異常ログのその他のインシデント",
    };
    match lang {
        Lang::En => &EN,
        Lang::Zh => &ZH,
        Lang::Ja => &JA,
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

fn render_incident(o: &mut String, r: &ClueRegion, inc: &Incident, lang: Lang) {
    let w = words(lang);
    let iw = inc_words(lang);
    let colon = if lang == Lang::En { ": " } else { "：" };
    let _ = write!(o, "## {}. {}", r.rank, kind_text(inc.kind, lang));
    if let Some(p) = &inc.process {
        let _ = write!(o, " · {}", code_span(p));
    }
    let _ = write!(
        o,
        " · {} L{}–L{}",
        w.region, r.bad_start_line, r.bad_end_line
    );
    if let (Some(m), Some(l)) = (&r.member, r.member_line) {
        let _ = write!(o, " · {m} {} {l}", w.line_of);
    }
    o.push('\n');
    let _ = writeln!(o, "{}{colon}{}", w.why, reasons_text(&r.reasons, lang));
    if inc.lines.len() > 1 {
        let ls: Vec<String> = inc.lines.iter().take(6).map(|l| format!("L{l}")).collect();
        let more = if inc.lines.len() > 6 { ", …" } else { "" };
        let _ = writeln!(o, "{}{colon}{}{more}", iw.lines, ls.join(", "));
    }
    if inc.in_good {
        let _ = writeln!(o, "{}", iw.in_good);
    }
    // The differences inside the record (in the JSON) would repeat its
    // lines here.
    if !r.bad_excerpt.is_empty() {
        code_block(o, &r.bad_excerpt, true);
    }
    o.push('\n');
}

/// Render the pack as a Markdown prompt (also stored in
/// [`CluePack::markdown`] by [`build`]).
pub fn render_markdown(p: &CluePack, opts: &ClueOptions) -> String {
    let lang = opts.lang;
    let w = words(lang);
    let colon = if lang == Lang::En { ": " } else { "：" };
    let mut o = String::with_capacity(opts.budget_bytes + 256);
    let _ = writeln!(o, "{}\n", w.title.replace("{n}", &p.n_good.to_string()));
    let iw = inc_words(lang);
    o.push_str(w.intro);
    if p.regions.iter().any(|r| r.incident.is_some()) {
        o.push_str(iw.intro);
    }
    if p.redacted {
        o.push_str(w.masked);
    }
    o.push_str("\n\n");
    let mut facts = false;
    if let Some(t) = &p.target_app {
        let src = match t.source {
            incidents::TargetSource::Given => iw.given,
            incidents::TargetSource::Description => iw.described,
            incidents::TargetSource::LatestCrash => iw.latest,
            incidents::TargetSource::Foreground => iw.foreground,
        };
        let _ = writeln!(o, "- {}{colon}`{}` ({src})", iw.target, t.package);
        facts = true;
    }
    for d in &p.devices {
        let label = if d.file == "bad" {
            iw.bad_device.to_owned()
        } else {
            format!("{} ({})", iw.good_device, d.file)
        };
        let vals: Vec<String> = d.fields.iter().map(|(k, v)| format!("{k} {v}")).collect();
        let _ = writeln!(o, "- {label}{colon}{}", vals.join(" · "));
        facts = true;
    }
    if facts && p.hint.is_none() {
        o.push('\n');
    }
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
        if let Some(inc) = &r.incident {
            render_incident(&mut o, r, inc, lang);
            continue;
        }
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
    let others: Vec<&Incident> = p
        .incidents
        .iter()
        .filter(|i| {
            !p.regions.iter().any(|r| {
                r.incident
                    .as_ref()
                    .is_some_and(|x| x.start_line == i.start_line && x.kind == i.kind)
            })
        })
        .filter(|i| !matches!(i.kind, IncidentKind::ProcessDied))
        .take(p.list_others)
        .collect();
    if !others.is_empty() {
        let _ = writeln!(o, "## {}", iw.others);
        for i in others {
            let times = if i.occurrences > 1 {
                format!(" ×{}", i.occurrences)
            } else {
                String::new()
            };
            let _ = writeln!(
                o,
                "- L{} {} {}{times}: {}",
                i.start_line,
                kind_text(i.kind, lang),
                code_span(i.process.as_deref().unwrap_or("?")),
                truncate_chars(&i.headline, 110)
            );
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

    fn ent(line_no: usize, w: f32, src: Option<Src>, anchor: Option<usize>) -> Ent {
        Ent {
            line_no,
            lines: vec![format!("line {line_no}")],
            w,
            src,
            anchor,
        }
    }

    #[test]
    fn anchor_lines_are_always_shown() {
        // 30 entries: strong repeats of difference 0 everywhere, and the
        // first bad lines of differences 1 and 3 (weaker) at 7 and 22.
        let mut ents: Vec<Ent> = (0..30)
            .map(|i| {
                if i % 3 == 0 {
                    ent(100 + i, 1.0, Some(Src::Item(0)), None)
                } else {
                    ent(100 + i, 0.0, None, None)
                }
            })
            .collect();
        ents[7] = ent(107, 0.4, Some(Src::Item(1)), Some(1));
        ents[22] = ent(122, 0.3, Some(Src::Item(3)), Some(3));
        for lvl in LEVELS {
            let lines = shape_ents(&ents, lvl, None);
            let shown = |n: usize| lines.iter().any(|l| l.line_no == n);
            assert!(shown(107) && shown(122), "{lvl:?}");
            if lvl.ctx >= 1 {
                assert!(
                    shown(106) && shown(108) && shown(121) && shown(123),
                    "{lvl:?}"
                );
            }
        }
        // At the tightest level the anchors take the room before repeats.
        let lines = shape_ents(&ents, LEVELS[LEVELS.len() - 1], None);
        let marked: Vec<usize> = lines
            .iter()
            .filter(|l| l.marked)
            .map(|l| l.line_no)
            .collect();
        assert_eq!(marked, vec![107, 122]);
    }

    #[test]
    fn first_bad_line_of_a_top_difference_gets_a_region() {
        // Difference A first appears alone early, then again next to B;
        // the region at A's first line must still be picked.
        let mut g = Vec::new();
        let mut b = Vec::new();
        for i in 0..400 {
            g.push(format!("worker {} step {i} ok", i % 4));
            b.push(g[i].clone());
        }
        b[50] = "cache shard lost peer 7 during resync".into();
        b[300] = "cache shard lost peer 9 during resync".into();
        b[302] = "scheduler gave up retrying the queue".into();
        let an = analysis(&log(&g), &log(&b));
        let d = an.diff(&DiffConfig::default());
        let p = build(&an, &d, &ClueOptions::default()).unwrap();
        let covered = |n: usize| {
            p.regions
                .iter()
                .any(|r| r.shown_ranges.iter().any(|&(s, e)| s <= n && n <= e))
        };
        for it in d.items.iter().take(ANCHOR_RANKS) {
            if let Some(e) = it.template.first_bad_entry {
                assert!(covered(an.bad().line_no(e)), "{}", p.markdown);
            }
        }
        assert!(covered(51), "{}", p.markdown);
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
        // A good match is shown only when it is similar enough; then it
        // shows the same routine flow.
        if let Some(gm) = r.good_match.as_ref() {
            assert!(gm.similarity >= GOOD_MATCH_MIN, "{gm:?}");
            assert!(
                gm.excerpt
                    .iter()
                    .any(|l| l.text.contains("processed batch"))
            );
        }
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
