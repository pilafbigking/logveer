//! Comparability of a good / bad input pair, structure-aware pairing of
//! bundle members into logical streams, and the per-stream diff.
//!
//! - Every file or bundle member is classified ([`bundle::classify_sample`]):
//!   only text logs are compared; scripts, documents and binaries are listed
//!   as skipped with the reason.
//! - Single inputs (one log each side) get one verdict. When it is
//!   `not_comparable` the diff runs in single-file mode (the bad log against
//!   an empty baseline) and says so; otherwise the diff is exactly the
//!   classic whole-file diff.
//! - Bundles (folders / archives with several log members) are split into
//!   logical streams: members of one side with the same normalized name
//!   (rotations, daily shards) form one group; groups are paired across the
//!   two sides by log kind, file name, template overlap, tag set and time
//!   span; groups attached to the same counterpart merge (one-to-many). Each
//!   stream is diffed on its own and the results are merged by severity.
//!   Bad-side groups without a counterpart run in single-file mode.

use crate::bundle::{self, Classification, InputClass, LogKind};
use crate::diff_engine::{self, DiffConfig};
use crate::drain::Drain;
use crate::indexer;
use crate::models::{
    BundleMemberPair, DiffSummary, FileIndexMeta, FxBuild, IndexedLogFile, Tags, Timestamps,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Overall or per-stream verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    NotComparable,
    Partial,
    Comparable,
}

/// How the diff was computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMode {
    /// Classic whole-file diff of the bad file against the good file(s).
    Pairwise,
    /// Bundles: each paired logical stream diffed on its own, merged.
    PerStream,
    /// Not a comparison: only the bad log, ranked by its own errors,
    /// terminal failures and tail (empty baseline).
    SingleFile,
}

/// One reason behind a verdict. `code` is stable (for UI translation),
/// `text` is English detail for humans / AI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    pub text: String,
}

fn reason(code: &str, text: impl Into<String>) -> Reason {
    Reason {
        code: code.to_owned(),
        text: text.into(),
    }
}

/// Classification of one file or bundle member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberInfo {
    /// `"good:N"` or `"bad"`.
    pub side: String,
    pub rel_path: String,
    #[serde(flatten)]
    pub classification: Classification,
    pub entries: usize,
    pub lines: usize,
}

/// A file or member not compared, with the reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedInfo {
    pub side: String,
    pub rel_path: String,
    /// `binary_extension`, `binary_content`, `too_many_files`, `script`,
    /// `document`, `empty`.
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// A good-side member of a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoodMemberRef {
    pub good_file_idx: usize,
    pub rel_path: String,
}

/// One logical stream: bad members compared with good members.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamReport {
    pub bad_members: Vec<String>,
    /// Empty for an unpaired (single-file) stream.
    pub good_members: Vec<GoodMemberRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_kind: Option<LogKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub good_kind: Option<LogKind>,
    /// `None` for an unpaired stream (single-file mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    pub mode: CompareMode,
    pub reasons: Vec<Reason>,
    /// Pairing score 0..1 and what it was based on.
    pub pair_score: f32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pair_evidence: Vec<String>,
    pub bad_entries: usize,
    pub good_entries: usize,
    /// Share of bad entries whose template also occurs on the good side.
    pub template_overlap: f32,
    /// Items this stream contributed to the merged diff.
    pub items: usize,
}

/// Whether the two inputs can be compared, and how the diff was done.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComparabilityReport {
    pub verdict: Verdict,
    pub mode: CompareMode,
    pub reasons: Vec<Reason>,
    pub members: Vec<MemberInfo>,
    pub skipped: Vec<SkippedInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<StreamReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unpaired_good: Vec<GoodMemberRef>,
}

// ---------------------------------------------------------------------------
// Per-member statistics

/// Lines classified per member (enough for a confident guess, cheap on GB).
const SAMPLE_ENTRIES: usize = 200;
const SAMPLE_LINES: usize = 300;

struct Member {
    rel_path: String,
    normalized: String,
    /// Entry range in the file.
    range: (usize, usize),
    lines: usize,
    bytes: u64,
    class: Classification,
    /// Template occurrences (for entry-weighted overlap).
    counts: HashMap<u32, u32, FxBuild>,
    tags: HashSet<u32, FxBuild>,
    first_ts: Option<i64>,
    last_ts: Option<i64>,
}

impl Member {
    fn entries(&self) -> usize {
        self.range.1 - self.range.0
    }
    fn is_log(&self) -> bool {
        self.class.is_log() && self.entries() > 0
    }
}

fn base_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned()
}

/// Members of a file (one virtual member for a plain file) with stats.
/// Templates with no literal word (only numbers / wildcards, e.g. a line of
/// coordinates or addresses): they match across unrelated files, so they do
/// not count toward template overlap.
fn informative(drain: &Drain, t: u32, cache: &mut HashMap<u32, bool, FxBuild>) -> bool {
    *cache.entry(t).or_insert_with(|| {
        drain
            .template_pattern(t)
            .split_whitespace()
            .any(|tok| tok != "<*>" && tok.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 2)
    })
}

fn members_of(
    file: &IndexedLogFile,
    drain: &Drain,
    tag_ids: &mut HashMap<String, u32>,
    info: &mut HashMap<u32, bool, FxBuild>,
) -> Vec<Member> {
    let n = file.entry_templates.len();
    let mut spans: Vec<(String, String, usize, usize, u64)> = Vec::new();
    if file.meta.members.is_empty() {
        let name = base_name(&file.meta.path);
        spans.push((
            name.clone(),
            bundle::normalize_member_name(&name),
            0,
            n,
            file.meta.size_bytes,
        ));
    } else {
        let ms = &file.meta.members;
        for (k, m) in ms.iter().enumerate() {
            let s = file
                .entry_raw_line_no
                .partition_point(|&l| (l as usize) < m.start_line);
            let e = match ms.get(k + 1) {
                Some(next) => file
                    .entry_raw_line_no
                    .partition_point(|&l| (l as usize) < next.start_line),
                None => n,
            };
            spans.push((
                m.rel_path.clone(),
                m.normalized_name.clone(),
                s,
                e.max(s),
                m.size_bytes,
            ));
        }
    }
    spans
        .into_iter()
        .enumerate()
        .map(|(k, (rel, norm, s, e, bytes))| {
            let lines = if file.meta.members.is_empty() {
                file.meta.total_raw_lines
            } else {
                file.meta.members[k].line_count
            };
            // Head, middle and tail: a long log can open with a header
            // (device info, settings) that alone looks like a document.
            let mut texts = Vec::new();
            let w = SAMPLE_ENTRIES / 3;
            let mut windows = vec![(s, e.min(s + w))];
            if e - s > 3 * w {
                let mid = s + (e - s) / 2;
                windows.push((mid, mid + w));
                windows.push((e - w, e));
            } else if e > s + w {
                windows.push((s + w, e.min(s + SAMPLE_ENTRIES)));
            }
            for (a, b) in windows {
                if b > a {
                    texts.extend(indexer::read_entry_texts(file, a, b).unwrap_or_default());
                }
            }
            let sample: Vec<&str> = texts
                .iter()
                .flat_map(|t| t.split('\n'))
                .take(SAMPLE_LINES)
                .collect();
            let container = if file.meta.members.is_empty() {
                file.meta.container_kind.as_str()
            } else {
                ""
            };
            let class = bundle::classify_member(&rel, container, &sample, e - s);
            let mut counts: HashMap<u32, u32, FxBuild> = HashMap::with_hasher(FxBuild);
            let mut local_tags: HashSet<&str, FxBuild> = HashSet::with_hasher(FxBuild);
            let mut last_tag: Option<&str> = None;
            for i in s..e {
                let t = file.entry_templates[i];
                if informative(drain, t, info) {
                    *counts.entry(t).or_default() += 1;
                }
                let tag = file.entry_modules.get(i);
                if let Some(tg) = tag
                    && tag != last_tag
                {
                    local_tags.insert(tg);
                    last_tag = tag;
                }
            }
            let mut tags = HashSet::with_hasher(FxBuild);
            for tg in local_tags {
                let next = tag_ids.len() as u32;
                tags.insert(*tag_ids.entry(tg.to_owned()).or_insert(next));
            }
            let first_ts = file.entry_timestamps.range(s..e).flatten().next();
            let last_ts = file.entry_timestamps.range(s..e).rev().flatten().next();
            Member {
                rel_path: rel,
                normalized: norm,
                range: (s, e),
                lines,
                bytes,
                class,
                counts,
                tags,
                first_ts,
                last_ts,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Groups (one side) and their aggregate stats

/// Members of one side merged into one logical stream.
#[derive(Clone)]
struct Group {
    members: Vec<usize>,
}

struct GroupStats {
    kind: Option<LogKind>,
    names: Vec<String>,
    entries: usize,
    bytes: u64,
    counts: HashMap<u32, u32, FxBuild>,
    tags: HashSet<u32, FxBuild>,
    span_ms: Option<i64>,
}

fn group_stats(ms: &[Member], g: &Group) -> GroupStats {
    let mut counts: HashMap<u32, u32, FxBuild> = HashMap::with_hasher(FxBuild);
    let mut tags = HashSet::with_hasher(FxBuild);
    let mut entries = 0;
    let mut bytes = 0;
    let mut span = 0i64;
    let mut any_span = false;
    let mut kinds: HashMap<LogKind, usize> = HashMap::new();
    let mut names = Vec::new();
    for &k in &g.members {
        let m = &ms[k];
        for (&t, &c) in &m.counts {
            *counts.entry(t).or_default() += c;
        }
        tags.extend(m.tags.iter().copied());
        entries += m.entries();
        bytes += m.bytes;
        if let (Some(a), Some(b)) = (m.first_ts, m.last_ts) {
            span += (b - a).max(0);
            any_span = true;
        }
        if let Some(kd) = m.class.kind {
            *kinds.entry(kd).or_default() += m.entries();
        }
        let key = bundle::stream_key(&m.normalized);
        if !names.contains(&key) {
            names.push(key);
        }
    }
    let kind = kinds
        .into_iter()
        .max_by_key(|(k, c)| (*c, std::cmp::Reverse(*k as u8)))
        .map(|(k, _)| k);
    GroupStats {
        kind,
        names,
        entries,
        bytes,
        counts,
        tags,
        span_ms: any_span.then_some(span),
    }
}

/// Group a side's log members by stream key (rotations / shards).
fn group_by_name(ms: &[Member]) -> Vec<Group> {
    let mut order: Vec<String> = Vec::new();
    let mut by: HashMap<String, Vec<usize>> = HashMap::new();
    for (k, m) in ms.iter().enumerate() {
        if !m.is_log() {
            continue;
        }
        let key = bundle::stream_key(&m.normalized);
        if !by.contains_key(&key) {
            order.push(key.clone());
        }
        by.entry(key).or_default().push(k);
    }
    order
        .into_iter()
        .map(|n| Group {
            members: by.remove(&n).unwrap_or_default(),
        })
        .collect()
}

/// (share of `a`'s entries whose template is in `b`, share of `a`'s
/// distinct templates in `b`).
fn coverage(a: &HashMap<u32, u32, FxBuild>, b: &HashMap<u32, u32, FxBuild>) -> (f32, f32) {
    let total: u64 = a.values().map(|&c| c as u64).sum();
    if total == 0 || a.is_empty() {
        return (0.0, 0.0);
    }
    let mut hit_e = 0u64;
    let mut hit_t = 0usize;
    for (t, &c) in a {
        if b.contains_key(t) {
            hit_e += c as u64;
            hit_t += 1;
        }
    }
    (hit_e as f32 / total as f32, hit_t as f32 / a.len() as f32)
}

fn jaccard(a: &HashSet<u32, FxBuild>, b: &HashSet<u32, FxBuild>) -> Option<f32> {
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let inter = a.iter().filter(|t| b.contains(t)).count();
    Some(inter as f32 / (a.len() + b.len() - inter) as f32)
}

fn name_similarity(a: &str, b: &str) -> f32 {
    if a == b {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    if a.contains(b) || b.contains(a) {
        return 0.7;
    }
    let ta: HashSet<&str> = a.split('_').filter(|s| s.len() > 1).collect();
    let tb: HashSet<&str> = b.split('_').filter(|s| s.len() > 1).collect();
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count();
    inter as f32 / ta.union(&tb).count().max(1) as f32
}

struct PairScore {
    score: f32,
    tpl: f32,
    name: f32,
    evidence: Vec<String>,
}

impl PairScore {
    /// Reason code of [`BundleMemberPair`] (as before streams existed).
    fn legacy_reason(&self) -> &'static str {
        match (self.name >= 0.7, self.tpl >= 0.25) {
            (true, true) => "name+templates",
            (true, false) => "name",
            (false, true) => "templates",
            (false, false) => "partial",
        }
    }
}

/// How well bad group `b` matches good group `g`; `None` when the kinds
/// cannot be compared.
fn pair_score(b: &GroupStats, g: &GroupStats) -> Option<PairScore> {
    if let (Some(kb), Some(kg)) = (b.kind, g.kind)
        && !bundle::kinds_compatible(kb, kg)
    {
        return None;
    }
    let name = b
        .names
        .iter()
        .flat_map(|x| g.names.iter().map(move |y| name_similarity(x, y)))
        .fold(0.0f32, f32::max);
    let (cb, _) = coverage(&b.counts, &g.counts);
    let (cg, _) = coverage(&g.counts, &b.counts);
    let tpl = (cb + cg) / 2.0;
    let tag = jaccard(&b.tags, &g.tags);
    let dur = match (b.span_ms, g.span_ms) {
        (Some(x), Some(y)) if x > 0 && y > 0 => Some(x.min(y) as f32 / x.max(y) as f32),
        _ => None,
    };
    let mut sum = 0.25 * name + 0.45 * tpl;
    let mut w = 0.7;
    let mut evidence = vec![format!("name {name:.2}"), format!("templates {tpl:.2}")];
    if let Some(t) = tag {
        sum += 0.2 * t;
        w += 0.2;
        evidence.push(format!("tags {t:.2}"));
    }
    if let Some(d) = dur {
        sum += 0.1 * d;
        w += 0.1;
        evidence.push(format!("span {d:.2}"));
    }
    let score = sum / w;
    if score < 0.2 || (tpl < 0.05 && name < 0.7) {
        return None;
    }
    Some(PairScore {
        score,
        tpl,
        name,
        evidence,
    })
}

// ---------------------------------------------------------------------------
// Verdicts

struct SideView<'a> {
    kind: Option<LogKind>,
    class: InputClass,
    class_reason: &'a str,
    entries: usize,
    bytes: u64,
    span_ms: Option<i64>,
    counts: &'a HashMap<u32, u32, FxBuild>,
}

/// Verdict for one bad stream against one good stream, with reasons and
/// the bad-side template overlap.
fn judge(bad: &SideView, good: &SideView, identical: bool) -> (Verdict, Vec<Reason>, f32) {
    let mut rs = Vec::new();
    let mut v = Verdict::Comparable;
    let mut worst = |nv: Verdict, r: Reason, rs: &mut Vec<Reason>| {
        v = v.min(nv);
        rs.push(r);
    };
    if bad.class != InputClass::Log {
        worst(
            Verdict::NotComparable,
            reason(
                "bad_not_log",
                format!("the bad input is not a log ({})", bad.class_reason),
            ),
            &mut rs,
        );
    }
    if good.class != InputClass::Log {
        worst(
            Verdict::NotComparable,
            reason(
                "good_not_log",
                format!("the good input is not a log ({})", good.class_reason),
            ),
            &mut rs,
        );
    }
    if bad.entries == 0 {
        worst(
            Verdict::NotComparable,
            reason("bad_empty", "the bad log is empty"),
            &mut rs,
        );
    }
    if good.entries == 0 {
        worst(
            Verdict::NotComparable,
            reason("good_empty", "the good log is empty"),
            &mut rs,
        );
    }
    if !rs.is_empty() {
        return (v, rs, 0.0);
    }
    if let (Some(kb), Some(kg)) = (bad.kind, good.kind)
        && !bundle::kinds_compatible(kb, kg)
    {
        worst(
            Verdict::NotComparable,
            reason(
                "kind_mismatch",
                format!(
                    "different kinds of log: bad is {}, good is {}",
                    kind_name(kb),
                    kind_name(kg)
                ),
            ),
            &mut rs,
        );
    }
    if identical {
        worst(
            Verdict::NotComparable,
            reason(
                "identical",
                "both inputs have identical content: there is no difference to find",
            ),
            &mut rs,
        );
    }
    let (lo, hi) = (bad.entries.min(good.entries), bad.entries.max(good.entries));
    // A much shorter log whose messages mostly occur in the longer one is a
    // run that stopped early (or started late): still comparable in part.
    let short_covered = if bad.entries <= good.entries {
        coverage(bad.counts, good.counts).0
    } else {
        coverage(good.counts, bad.counts).0
    } >= 0.5;
    if hi >= lo * 20 && lo < 200 && !short_covered {
        worst(
            Verdict::NotComparable,
            reason(
                "length_gap",
                format!(
                    "sizes differ too much: {} vs {} entries (bad vs good)",
                    bad.entries, good.entries
                ),
            ),
            &mut rs,
        );
    } else if hi >= lo * 10 {
        let why = if short_covered {
            "; the shorter one looks like a run that stopped early"
        } else {
            ""
        };
        worst(
            Verdict::Partial,
            reason(
                "length_gap",
                format!(
                    "sizes differ a lot: {} vs {} entries (bad vs good){why}",
                    bad.entries, good.entries
                ),
            ),
            &mut rs,
        );
    }
    if let (Some(a), Some(b)) = (bad.span_ms, good.span_ms)
        && a > 0
        && b > 0
        && lo >= 20
    {
        let (lo, hi) = (a.min(b), a.max(b));
        if hi >= 60_000 && hi / lo >= 50 {
            worst(
                Verdict::Partial,
                reason(
                    "span_gap",
                    format!(
                        "time spans differ a lot: {} vs {} (bad vs good)",
                        human_ms(a),
                        human_ms(b)
                    ),
                ),
                &mut rs,
            );
        }
    }
    let (cov_e, cov_t) = coverage(bad.counts, good.counts);
    if cov_e < 0.05 && cov_t < 0.05 {
        worst(
            Verdict::NotComparable,
            reason(
                "low_template_overlap",
                format!(
                    "almost no message templates in common ({:.0}% of bad entries)",
                    cov_e * 100.0
                ),
            ),
            &mut rs,
        );
    } else if cov_e < 0.3 {
        worst(
            Verdict::Partial,
            reason(
                "low_template_overlap",
                format!(
                    "few message templates in common ({:.0}% of bad entries)",
                    cov_e * 100.0
                ),
            ),
            &mut rs,
        );
    }
    let _ = (bad.bytes, good.bytes);
    (v, rs, cov_e)
}

/// Whether a pair is still diffed pairwise. Single-file mode is used only
/// when the good side contributes nothing usable (empty, not a log, another
/// kind of log, almost no shared messages) and the bad side is a log.
/// Identical inputs keep their (empty) diff; a non-log bad input (a broken
/// config next to a working one) keeps the pairwise diff, labelled.
fn diffable(v: Verdict, rs: &[Reason]) -> bool {
    if v != Verdict::NotComparable || rs.iter().any(|r| r.code == "bad_not_log") {
        return true;
    }
    !rs.iter().any(|r| {
        matches!(
            r.code.as_str(),
            "good_empty" | "good_not_log" | "kind_mismatch" | "length_gap" | "low_template_overlap"
        )
    })
}

pub(crate) fn kind_name(k: LogKind) -> &'static str {
    match k {
        LogKind::Logcat => "Android logcat",
        LogKind::Bugreport => "Android bugreport",
        LogKind::Kernel => "kernel log",
        LogKind::Syslog => "syslog",
        LogKind::IsoApp => "application log",
        LogKind::Ci => "CI / build output",
        LogKind::JunitXml => "JUnit XML report",
        LogKind::Modem3gpp => "3GPP / modem log",
        LogKind::WindowsEvent => "Windows event log",
        LogKind::Pcap => "network capture",
        LogKind::Generic => "timestamped log",
        LogKind::PlainText => "plain text",
    }
}

fn human_ms(ms: i64) -> String {
    let s = ms / 1000;
    if s < 120 {
        format!("{s} s")
    } else if s < 7200 {
        format!("{} min", s / 60)
    } else {
        format!("{:.1} h", s as f64 / 3600.0)
    }
}

fn same_content(
    a: &IndexedLogFile,
    ar: (usize, usize),
    b: &IndexedLogFile,
    br: (usize, usize),
) -> bool {
    let (la, lb) = (ar.1 - ar.0, br.1 - br.0);
    if la != lb || la == 0 {
        return false;
    }
    if a.entry_templates[ar.0..ar.1] != b.entry_templates[br.0..br.1] {
        return false;
    }
    let ts_a = a.entry_timestamps.range(ar.0..ar.1);
    let ts_b = b.entry_timestamps.range(br.0..br.1);
    if !ts_a.eq(ts_b) {
        return false;
    }
    let len = |f: &IndexedLogFile, r: (usize, usize)| -> u64 {
        f.entry_offsets[r.0..r.1]
            .iter()
            .map(|&(_, l)| l as u64)
            .sum()
    };
    if len(a, ar) != len(b, br) {
        return false;
    }
    // Same shape: compare the text of up to 64 spread-out entries.
    let step = (la / 64).max(1);
    (0..la).step_by(step).all(|k| {
        let x = indexer::read_entry_text(a, ar.0 + k).ok();
        let y = indexer::read_entry_text(b, br.0 + k).ok();
        x.is_some() && x == y
    })
}

// ---------------------------------------------------------------------------
// The plan: report + which ranges to diff

/// A stream to diff: bad entry ranges vs good entry ranges per good file.
pub(crate) struct StreamPlan {
    pub bad: Vec<(usize, usize)>,
    /// Per good file (all of them, possibly empty).
    pub good: Vec<Vec<(usize, usize)>>,
    pub paired: bool,
    /// Index into `report.streams`.
    pub report_idx: usize,
    /// Member pairs behind this stream (one per bad member).
    pub pairs: Vec<BundleMemberPair>,
}

pub(crate) struct Plan {
    pub report: ComparabilityReport,
    /// `None`: classic whole-file diff (or single-file mode when
    /// `report.mode` says so). `Some`: per-stream diff.
    pub streams: Option<Vec<StreamPlan>>,
}

fn side_label(i: Option<usize>) -> String {
    match i {
        Some(g) => format!("good:{g}"),
        None => "bad".to_owned(),
    }
}

/// Build the comparability report and the diff plan. `profile` (3gpp)
/// inputs are canonicalized for cross-platform comparison and never switch
/// to single-file mode automatically.
pub(crate) fn plan(
    goods: &[IndexedLogFile],
    bad: &IndexedLogFile,
    drain: &Drain,
    canonical: bool,
) -> Plan {
    let mut tag_ids = HashMap::new();
    let mut info = HashMap::with_hasher(FxBuild);
    let bad_ms = members_of(bad, drain, &mut tag_ids, &mut info);
    let good_ms: Vec<Vec<Member>> = goods
        .iter()
        .map(|g| members_of(g, drain, &mut tag_ids, &mut info))
        .collect();

    let mut members = Vec::new();
    let mut skipped = Vec::new();
    let mut list = |side: Option<usize>, f: &IndexedLogFile, ms: &[Member]| {
        for s in &f.meta.skipped_members {
            skipped.push(SkippedInfo {
                side: side_label(side),
                rel_path: s.rel_path.clone(),
                reason: s.reason.clone(),
                detail: String::new(),
            });
        }
        for m in ms {
            members.push(MemberInfo {
                side: side_label(side),
                rel_path: m.rel_path.clone(),
                classification: m.class.clone(),
                entries: m.entries(),
                lines: m.lines,
            });
            if !m.is_log() && f.meta.members.len() > 1 {
                let r = match m.class.class {
                    InputClass::Script => "script",
                    InputClass::Document => "document",
                    InputClass::Binary => "binary_content",
                    InputClass::Empty | InputClass::Log => "empty",
                };
                skipped.push(SkippedInfo {
                    side: side_label(side),
                    rel_path: m.rel_path.clone(),
                    reason: r.to_owned(),
                    detail: m.class.reason.clone(),
                });
            }
        }
    };
    for (i, (g, ms)) in goods.iter().zip(&good_ms).enumerate() {
        list(Some(i), g, ms);
    }
    list(None, bad, &bad_ms);

    let log_count = |ms: &[Member]| ms.iter().filter(|m| m.is_log()).count();
    let bundle_mode =
        !canonical && (log_count(&bad_ms) > 1 || good_ms.iter().any(|ms| log_count(ms) > 1));

    if bundle_mode {
        plan_bundle(goods, bad, &bad_ms, &good_ms, members, skipped)
    } else {
        plan_single(goods, bad, &bad_ms, &good_ms, members, skipped, canonical)
    }
}

/// Whole-file view of a file (plain file or bundle with ≤ 1 log member).
fn whole_view<'a>(
    f: &'a IndexedLogFile,
    ms: &'a [Member],
    counts: &'a HashMap<u32, u32, FxBuild>,
) -> SideView<'a> {
    // The log member decides the class; a lone non-log member decides it
    // otherwise.
    let main = ms
        .iter()
        .find(|m| m.is_log())
        .or_else(|| ms.iter().max_by_key(|m| m.entries()));
    let span = match (f.meta.start_timestamp_ms, f.meta.end_timestamp_ms) {
        (Some(a), Some(b)) => Some((b - a).max(0)),
        _ => None,
    };
    SideView {
        kind: main.and_then(|m| m.class.kind),
        class: main.map_or(InputClass::Empty, |m| {
            if m.entries() == 0 && m.class.class == InputClass::Log {
                InputClass::Empty
            } else {
                m.class.class
            }
        }),
        class_reason: main.map_or("empty", |m| m.class.reason.as_str()),
        entries: f.entry_templates.len(),
        bytes: f.meta.size_bytes,
        span_ms: span,
        counts,
    }
}

/// Template counts of a whole file, merged from its members' counts.
fn file_counts(ms: &[Member]) -> HashMap<u32, u32, FxBuild> {
    if ms.len() == 1 {
        return ms[0].counts.clone();
    }
    let mut c: HashMap<u32, u32, FxBuild> = HashMap::with_hasher(FxBuild);
    for m in ms {
        for (&t, &n) in &m.counts {
            *c.entry(t).or_default() += n;
        }
    }
    c
}

fn plan_single(
    goods: &[IndexedLogFile],
    bad: &IndexedLogFile,
    bad_ms: &[Member],
    good_ms: &[Vec<Member>],
    members: Vec<MemberInfo>,
    skipped: Vec<SkippedInfo>,
    canonical: bool,
) -> Plan {
    let bad_counts = file_counts(bad_ms);
    let bv = whole_view(bad, bad_ms, &bad_counts);
    let mut best: Option<(Verdict, Vec<Reason>)> = None;
    for (gi, (g, ms)) in goods.iter().zip(good_ms).enumerate() {
        let gc = file_counts(ms);
        let gv = whole_view(g, ms, &gc);
        let identical = same_content(
            bad,
            (0, bad.entry_templates.len()),
            g,
            (0, g.entry_templates.len()),
        );
        let (v, mut rs, _) = judge(&bv, &gv, identical);
        if goods.len() > 1 {
            for r in &mut rs {
                r.text = format!("good:{gi}: {}", r.text);
            }
        }
        if best.as_ref().is_none_or(|(bv0, _)| v > *bv0) {
            best = Some((v, rs));
        }
    }
    let (verdict, reasons) = best.unwrap_or((
        Verdict::NotComparable,
        vec![reason("good_empty", "no good baseline")],
    ));
    let mode = if !diffable(verdict, &reasons) && !canonical {
        CompareMode::SingleFile
    } else {
        CompareMode::Pairwise
    };
    Plan {
        report: ComparabilityReport {
            verdict,
            mode,
            reasons,
            members,
            skipped,
            streams: Vec::new(),
            unpaired_good: Vec::new(),
        },
        streams: None,
    }
}

fn ranges_of(ms: &[Member], g: &Group) -> Vec<(usize, usize)> {
    let mut r: Vec<(usize, usize)> = g.members.iter().map(|&k| ms[k].range).collect();
    r.sort_unstable();
    r
}

fn plan_bundle(
    goods: &[IndexedLogFile],
    bad: &IndexedLogFile,
    bad_ms: &[Member],
    good_ms: &[Vec<Member>],
    members: Vec<MemberInfo>,
    skipped: Vec<SkippedInfo>,
) -> Plan {
    let n_good = goods.len();
    let bad_groups = group_by_name(bad_ms);
    let good_groups: Vec<Vec<Group>> = good_ms.iter().map(|ms| group_by_name(ms)).collect();
    let bad_stats: Vec<GroupStats> = bad_groups.iter().map(|g| group_stats(bad_ms, g)).collect();
    let good_stats: Vec<Vec<GroupStats>> = good_groups
        .iter()
        .zip(good_ms)
        .map(|(gs, ms)| gs.iter().map(|g| group_stats(ms, g)).collect())
        .collect();

    // Edges: bad group -> (good file, good group, score).
    let mut edges: Vec<Vec<(usize, usize, PairScore)>> =
        (0..bad_groups.len()).map(|_| Vec::new()).collect();
    for (f, gstats_f) in good_stats.iter().enumerate() {
        let mut scores: Vec<Vec<Option<PairScore>>> = bad_stats
            .iter()
            .map(|b| gstats_f.iter().map(|g| pair_score(b, g)).collect())
            .collect();
        let mut taken = vec![false; gstats_f.len()];
        // Each bad group's best counterpart.
        for (bi, row) in scores.iter_mut().enumerate() {
            let best = row
                .iter()
                .enumerate()
                .filter_map(|(gi, s)| s.as_ref().map(|s| (gi, s.score)))
                .max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
            if let Some((gi, _)) = best
                && let Some(s) = row[gi].take()
            {
                taken[gi] = true;
                edges[bi].push((f, gi, s));
            }
        }
        // One-to-many: good groups nobody chose join the bad group they fit
        // best, when they clearly belong there (same messages).
        for gi in 0..gstats_f.len() {
            if taken[gi] {
                continue;
            }
            let best = (0..bad_stats.len())
                .filter_map(|bi| scores[bi][gi].as_ref().map(|s| (bi, s.score, s.tpl)))
                .max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
            if let Some((bi, sc, tpl)) = best
                && sc >= 0.35
                && tpl >= 0.2
                && let Some(s) = scores[bi][gi].take()
            {
                edges[bi].push((f, gi, s));
            }
        }
    }

    // Components: bad groups sharing a good group merge.
    let mut parent: Vec<usize> = (0..bad_groups.len()).collect();
    fn find(p: &mut [usize], x: usize) -> usize {
        let mut r = x;
        while p[r] != r {
            r = p[r];
        }
        let mut y = x;
        while p[y] != r {
            let nx = p[y];
            p[y] = r;
            y = nx;
        }
        r
    }
    let mut owner: HashMap<(usize, usize), usize> = HashMap::new();
    for (bi, es) in edges.iter().enumerate() {
        for (f, gi, _) in es {
            if let Some(&other) = owner.get(&(*f, *gi)) {
                let (a, b) = (find(&mut parent, bi), find(&mut parent, other));
                if a != b {
                    parent[a.max(b)] = a.min(b);
                }
            } else {
                owner.insert((*f, *gi), bi);
            }
        }
    }
    let mut comps: Vec<usize> = Vec::new();
    let mut comp_of = Vec::with_capacity(bad_groups.len());
    for bi in 0..bad_groups.len() {
        let r = find(&mut parent, bi);
        let pos = comps.iter().position(|&c| c == r).unwrap_or_else(|| {
            comps.push(r);
            comps.len() - 1
        });
        comp_of.push(pos);
    }

    let mut streams_rep = Vec::new();
    let mut plans = Vec::new();
    let mut used_good: HashSet<(usize, usize)> = HashSet::new();
    let bad_total: usize = bad_stats.iter().map(|s| s.entries).sum();
    let mut covered = [0usize; 3]; // entries by verdict: not, partial, comparable
    for c in 0..comps.len() {
        let bis: Vec<usize> = (0..bad_groups.len()).filter(|&b| comp_of[b] == c).collect();
        let merged_bad = Group {
            members: bis
                .iter()
                .flat_map(|&b| bad_groups[b].members.clone())
                .collect(),
        };
        let mut good_sel: Vec<Vec<usize>> = vec![Vec::new(); n_good];
        let mut score = 0.0f32;
        let mut evidence = Vec::new();
        for &b in &bis {
            for (f, gi, s) in &edges[b] {
                if !good_sel[*f].contains(gi) {
                    good_sel[*f].push(*gi);
                    used_good.insert((*f, *gi));
                }
                if s.score > score {
                    score = s.score;
                    evidence = s.evidence.clone();
                }
            }
        }
        let bstats = group_stats(bad_ms, &merged_bad);
        let bad_ranges = ranges_of(bad_ms, &merged_bad);
        let bad_members: Vec<String> = merged_bad
            .members
            .iter()
            .map(|&k| bad_ms[k].rel_path.clone())
            .collect();
        let paired = good_sel.iter().any(|v| !v.is_empty());
        if !paired {
            streams_rep.push(StreamReport {
                bad_members,
                good_members: Vec::new(),
                bad_kind: bstats.kind,
                good_kind: None,
                verdict: None,
                mode: CompareMode::SingleFile,
                reasons: vec![reason(
                    "unpaired",
                    "no matching log on the good side: ranked on its own (single-file mode)",
                )],
                pair_score: 0.0,
                pair_evidence: Vec::new(),
                bad_entries: bstats.entries,
                good_entries: 0,
                template_overlap: 0.0,
                items: 0,
            });
            plans.push(StreamPlan {
                bad: bad_ranges,
                good: vec![Vec::new(); n_good],
                paired: false,
                report_idx: streams_rep.len() - 1,
                pairs: Vec::new(),
            });
            continue;
        }
        // One member pair per bad member, shards matched by position.
        let start_of =
            |f: &IndexedLogFile, k: usize| f.meta.members.get(k).map_or(1, |m| m.start_line);
        let mut member_pairs = Vec::new();
        for &b in &bis {
            for (f, gi, sc) in &edges[b] {
                let gm = &good_groups[*f][*gi].members;
                let bm = &bad_groups[b].members;
                for (pos, &bk) in bm.iter().enumerate() {
                    let gk = gm[(pos * gm.len() / bm.len().max(1)).min(gm.len() - 1)];
                    member_pairs.push(BundleMemberPair {
                        good_file_idx: *f,
                        good_member: good_ms[*f][gk].rel_path.clone(),
                        bad_member: bad_ms[bk].rel_path.clone(),
                        good_start_line: start_of(&goods[*f], gk),
                        bad_start_line: start_of(bad, bk),
                        score: (sc.score * 100.0).round() / 100.0,
                        reason: sc.legacy_reason().to_owned(),
                    });
                }
            }
        }
        // Judge against the good file that has the most of this stream.
        let mut best_v: Option<(Verdict, Vec<Reason>, f32, GroupStats, usize)> = None;
        let mut good_members = Vec::new();
        let mut good_ranges: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n_good];
        for f in 0..n_good {
            if good_sel[f].is_empty() {
                continue;
            }
            let merged = Group {
                members: good_sel[f]
                    .iter()
                    .flat_map(|&gi| good_groups[f][gi].members.clone())
                    .collect(),
            };
            for &k in &merged.members {
                good_members.push(GoodMemberRef {
                    good_file_idx: f,
                    rel_path: good_ms[f][k].rel_path.clone(),
                });
            }
            good_ranges[f] = ranges_of(&good_ms[f], &merged);
            let gstats = group_stats(&good_ms[f], &merged);
            let identical = bad_ranges.len() == 1
                && good_ranges[f].len() == 1
                && same_content(bad, bad_ranges[0], &goods[f], good_ranges[f][0]);
            let bv = SideView {
                kind: bstats.kind,
                class: InputClass::Log,
                class_reason: "",
                entries: bstats.entries,
                bytes: bstats.bytes,
                span_ms: bstats.span_ms,
                counts: &bstats.counts,
            };
            let gv = SideView {
                kind: gstats.kind,
                class: InputClass::Log,
                class_reason: "",
                entries: gstats.entries,
                bytes: gstats.bytes,
                span_ms: gstats.span_ms,
                counts: &gstats.counts,
            };
            let (v, rs, cov) = judge(&bv, &gv, identical);
            if best_v.as_ref().is_none_or(|b| (v, cov) > (b.0, b.2)) {
                best_v = Some((v, rs, cov, gstats, f));
            }
        }
        let (v, rs, cov, gstats, _) = best_v.expect("paired stream has a good side");
        let pairwise = diffable(v, &rs);
        // Identical streams count as comparable coverage (nothing differs).
        covered[if pairwise { (v as usize).max(1) } else { 0 }] += bstats.entries;
        let mode = if pairwise {
            CompareMode::PerStream
        } else {
            CompareMode::SingleFile
        };
        streams_rep.push(StreamReport {
            bad_members,
            good_members,
            bad_kind: bstats.kind,
            good_kind: gstats.kind,
            verdict: Some(v),
            mode,
            reasons: rs,
            pair_score: (score * 100.0).round() / 100.0,
            pair_evidence: evidence,
            bad_entries: bstats.entries,
            good_entries: gstats.entries,
            template_overlap: (cov * 100.0).round() / 100.0,
            items: 0,
        });
        plans.push(StreamPlan {
            bad: bad_ranges,
            good: if pairwise {
                good_ranges
            } else {
                vec![Vec::new(); n_good]
            },
            paired: pairwise,
            report_idx: streams_rep.len() - 1,
            pairs: if pairwise { member_pairs } else { Vec::new() },
        });
    }

    if covered[1] + covered[2] == 0 && !plans.is_empty() {
        // Nothing paired: rank all bad-side logs together (one single-file
        // stream, no per-stream cap), as for a single file.
        let mut all: Vec<(usize, usize)> = plans.iter().flat_map(|p| p.bad.clone()).collect();
        all.sort_unstable();
        plans = vec![StreamPlan {
            bad: all,
            good: vec![Vec::new(); n_good],
            paired: false,
            report_idx: usize::MAX,
            pairs: Vec::new(),
        }];
    }

    let mut unpaired_good = Vec::new();
    for f in 0..n_good {
        for (gi, g) in good_groups[f].iter().enumerate() {
            if !used_good.contains(&(f, gi)) {
                for &k in &g.members {
                    unpaired_good.push(GoodMemberRef {
                        good_file_idx: f,
                        rel_path: good_ms[f][k].rel_path.clone(),
                    });
                }
            }
        }
    }

    let mut reasons = Vec::new();
    let unpaired_bad: usize = streams_rep.iter().filter(|s| s.verdict.is_none()).count();
    let comparable_share = covered[Verdict::Comparable as usize] as f32 / bad_total.max(1) as f32;
    let any_paired = covered[1] + covered[2] > 0;
    let verdict = if bad_total == 0 {
        reasons.push(reason("bad_empty", "the bad side has no log members"));
        Verdict::NotComparable
    } else if comparable_share >= 0.5 {
        Verdict::Comparable
    } else if any_paired {
        Verdict::Partial
    } else {
        reasons.push(reason(
            "no_paired_stream",
            "no log on the bad side has a comparable counterpart on the good side",
        ));
        Verdict::NotComparable
    };
    let paired_n = streams_rep
        .iter()
        .filter(|s| s.verdict.is_some_and(|v| v != Verdict::NotComparable))
        .count();
    if paired_n > 0 {
        reasons.push(reason(
            "streams_paired",
            format!(
                "{paired_n} of {} bad-side streams paired ({:.0}% of bad entries comparable)",
                streams_rep.len(),
                comparable_share * 100.0
            ),
        ));
    }
    if unpaired_bad > 0 {
        reasons.push(reason(
            "unpaired_bad_members",
            format!("{unpaired_bad} bad-side streams have no counterpart: ranked on their own"),
        ));
    }
    if !skipped.is_empty() {
        reasons.push(reason(
            "skipped_members",
            format!("{} files are not logs and were skipped", skipped.len()),
        ));
    }
    let mode = if any_paired {
        CompareMode::PerStream
    } else {
        CompareMode::SingleFile
    };
    Plan {
        report: ComparabilityReport {
            verdict,
            mode,
            reasons,
            members,
            skipped,
            streams: streams_rep,
            unpaired_good,
        },
        streams: Some(plans),
    }
}

// ---------------------------------------------------------------------------
// Per-stream diff

/// A copy of `file` restricted to `ranges` (entries renumbered from 0) and
/// the map from new to original entry indices. Line numbers, offsets and
/// the source are kept, so text reads and member lookups still work.
fn gather(file: &IndexedLogFile, ranges: &[(usize, usize)]) -> (IndexedLogFile, Vec<u32>) {
    let n: usize = ranges.iter().map(|r| r.1 - r.0).sum();
    let mut map = Vec::with_capacity(n);
    let mut offsets = Vec::with_capacity(n);
    let mut lines = Vec::with_capacity(n);
    let mut ts = Timestamps::default();
    let mut tpls = Vec::with_capacity(n);
    let mut tags = Tags::default();
    let mut index: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(s, e) in ranges {
        for i in s..e {
            let local = map.len() as u32;
            map.push(i as u32);
            offsets.push(file.entry_offsets[i]);
            lines.push(file.entry_raw_line_no[i]);
            ts.push(file.entry_timestamps.get(i));
            let t = file.entry_templates[i];
            tpls.push(t);
            tags.push(file.entry_modules.get(i));
            index.entry(t).or_default().push(local);
        }
    }
    let first = ts.iter().flatten().next();
    let last = ts.iter().rev().flatten().next();
    let meta = FileIndexMeta {
        total_entries: n,
        start_timestamp_ms: first,
        end_timestamp_ms: last,
        // Full template index is built above, so low-memory lookups are not
        // needed for the slice.
        low_memory: false,
        ..file.meta.clone()
    };
    (
        IndexedLogFile {
            meta,
            source: file.source.clone(),
            entry_offsets: offsets,
            entry_raw_line_no: lines,
            entry_timestamps: ts,
            entry_templates: tpls,
            entry_modules: tags,
            template_index: index,
        },
        map,
    )
}

/// The single range covering `ranges` when they are adjacent.
fn contiguous(ranges: &[(usize, usize)]) -> Option<(usize, usize)> {
    let mut r = ranges.to_vec();
    r.sort_unstable();
    let mut it = r.into_iter();
    let (s, mut e) = it.next()?;
    for (a, b) in it {
        if a != e {
            return None;
        }
        e = b;
    }
    Some((s, e))
}

/// New-to-original entry map of [`gather`] for `ranges`.
fn gather_map(ranges: &[(usize, usize)]) -> Vec<u32> {
    let mut r = ranges.to_vec();
    r.sort_unstable();
    r.into_iter()
        .flat_map(|(s, e)| (s as u32)..(e as u32))
        .collect()
}

/// Fallback for streams split over the merged index: diff copies.
fn gather_diff(
    goods: &[IndexedLogFile],
    bad: &IndexedLogFile,
    drain: &Drain,
    cfg: &DiffConfig,
    p: &StreamPlan,
) -> DiffSummary {
    let sorted = |r: &[(usize, usize)]| {
        let mut r = r.to_vec();
        r.sort_unstable();
        r
    };
    let (bslice, _) = gather(bad, &sorted(&p.bad));
    let gslices: Vec<IndexedLogFile> = goods
        .iter()
        .zip(&p.good)
        .map(|(g, r)| gather(g, &sorted(r)).0)
        .collect();
    diff_engine::diff(&gslices, &bslice, drain, cfg)
}

fn empty_like(file: &IndexedLogFile) -> IndexedLogFile {
    gather(file, &[]).0
}

/// Unpaired streams contribute at most this many items each.
const SINGLE_STREAM_ITEMS: usize = 20;
/// Weight of items from partially comparable / single-file streams.
const PARTIAL_WEIGHT: f32 = 0.85;
const SINGLE_WEIGHT: f32 = 0.85;
/// Caps matching `diff_engine`.
const MAX_TIMING: usize = 200;
const MAX_ORDER: usize = 50;

/// Diff the bad log alone (empty baselines): single-file mode.
pub(crate) fn diff_single_file(
    goods: &[IndexedLogFile],
    bad: &IndexedLogFile,
    drain: &Drain,
    cfg: &DiffConfig,
) -> DiffSummary {
    let empties: Vec<IndexedLogFile> = goods.iter().map(empty_like).collect();
    let mut s = diff_engine::diff(&empties, bad, drain, cfg);
    s.good_metas = goods.iter().map(|g| g.meta.clone()).collect();
    s
}

/// Run every stream's diff and merge the results.
pub(crate) fn diff_streams(
    goods: &[IndexedLogFile],
    bad: &IndexedLogFile,
    drain: &Drain,
    cfg: &DiffConfig,
    plans: &[StreamPlan],
    report: &mut ComparabilityReport,
) -> DiffSummary {
    let mut items = Vec::new();
    let mut timing = Vec::new();
    let mut order = Vec::new();
    let mut divergence: Option<(f32, usize)> = None;
    let mut hint_focus: Option<(f32, usize)> = None;
    let mut pairs = Vec::new();
    for p in plans {
        // Usual case: one contiguous range per side, diffed in place.
        let bad_r = contiguous(&p.bad);
        let good_r: Option<Vec<(usize, usize)>> = p
            .good
            .iter()
            .map(|r| {
                if r.is_empty() {
                    Some((0, 0))
                } else {
                    contiguous(r)
                }
            })
            .collect();
        let mut s = if let (Some(br), Some(gr)) = (bad_r, &good_r) {
            diff_engine::diff_in_ranges(goods, gr, bad, br, drain, cfg)
        } else {
            gather_diff(goods, bad, drain, cfg, p)
        };
        let (bmap, gmaps): (Vec<u32>, Vec<Vec<u32>>) = if bad_r.is_some() && good_r.is_some() {
            (Vec::new(), Vec::new())
        } else {
            (
                gather_map(&p.bad),
                p.good.iter().map(|r| gather_map(r)).collect(),
            )
        };
        // `usize::MAX`: all bad-side logs ranked together (nothing paired).
        let merged_all = p.report_idx == usize::MAX;
        let verdict = report.streams.get(p.report_idx).and_then(|r| r.verdict);
        let weight = match (p.paired, verdict) {
            (false, _) if merged_all => 1.0,
            (false, _) => SINGLE_WEIGHT,
            (true, Some(Verdict::Partial)) => PARTIAL_WEIGHT,
            _ => 1.0,
        };
        let bm = |e: usize| bmap.get(e).map_or(e, |&x| x as usize);
        let gm = |f: usize, e: usize| {
            gmaps
                .get(f)
                .and_then(|m| m.get(e))
                .map_or(e, |&x| x as usize)
        };
        if !p.paired && !merged_all {
            s.items.truncate(SINGLE_STREAM_ITEMS);
        }
        if let Some(rep) = report.streams.get_mut(p.report_idx) {
            rep.items = s.items.len();
        }
        let top = s.items.first().map_or(0.0, |i| i.severity_score * weight);
        for mut it in s.items {
            let t = &mut it.template;
            t.first_bad_entry = t.first_bad_entry.map(bm);
            t.sample_bad_entries = t.sample_bad_entries.iter().map(|&e| bm(e)).collect();
            t.first_good_entry = t.first_good_entry.map(|(f, e)| (f, gm(f, e)));
            t.sample_good_entries = t
                .sample_good_entries
                .iter()
                .map(|&(f, e)| (f, gm(f, e)))
                .collect();
            it.severity_score *= weight;
            items.push(it);
        }
        for mut a in s.timing_anomalies {
            a.bad_entry_pair = (bm(a.bad_entry_pair.0), bm(a.bad_entry_pair.1));
            a.good_entry_pair = (gm(0, a.good_entry_pair.0), gm(0, a.good_entry_pair.1));
            timing.push(a);
        }
        for mut o in s.order_anomalies {
            o.bad_entry_pair = (bm(o.bad_entry_pair.0), bm(o.bad_entry_pair.1));
            o.good_entry_pair = (gm(0, o.good_entry_pair.0), gm(0, o.good_entry_pair.1));
            order.push(o);
        }
        if p.paired
            && let Some(d) = s.first_divergence_bad_entry
            && divergence.is_none_or(|(sc, _)| top > sc)
        {
            divergence = Some((top, bm(d)));
        }
        if let Some(h) = s.hint_focus_bad_entry
            && hint_focus.is_none_or(|(sc, _)| top > sc)
        {
            hint_focus = Some((top, bm(h)));
        }
        pairs.extend(p.pairs.iter().cloned());
    }
    // Merge: highest score first; a template reported by several streams is
    // kept once (its strongest report).
    items.sort_by(|a, b| {
        b.severity_score
            .total_cmp(&a.severity_score)
            .then(a.template.template_id.cmp(&b.template.template_id))
    });
    let mut seen = HashSet::new();
    items.retain(|it| seen.insert(it.template.template_id));
    timing.sort_by(|a, b| {
        b.ratio
            .total_cmp(&a.ratio)
            .then(b.bad_delta_ms.cmp(&a.bad_delta_ms))
    });
    timing.truncate(MAX_TIMING);
    order.sort_by_key(|o| std::cmp::Reverse(o.bad_count));
    order.truncate(MAX_ORDER);
    DiffSummary {
        good_metas: goods.iter().map(|f| f.meta.clone()).collect(),
        bad_meta: bad.meta.clone(),
        elapsed_ms: 0,
        total_templates: drain.template_count(),
        first_divergence_bad_entry: divergence.map(|d| d.1),
        items,
        timing_anomalies: timing,
        order_anomalies: order,
        hint_focus_bad_entry: hint_focus.map(|h| h.1),
        member_pairs: pairs,
    }
}
