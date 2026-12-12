//! Compact, budgeted text views for coding agents (MCP tools and the
//! matching CLI commands): `overview`, `diff` pages, `count` (template
//! counts good vs bad, a grep over message templates) and `lines`.
//!
//! Every view is plain text with bad-log line numbers, capped at a byte
//! budget, and says how to get the next page when it was cut. Text from the
//! logs passes through the redactor.

use crate::report::{Scrub, file_label, first_line};
use logveer_core::analysis::{Analysis, FileRef};
use logveer_core::models::{DiffSummary, IndexedLogFile};
use std::collections::HashMap;
use std::fmt::Write as _;

/// Longest pattern / line text shown, in bytes.
const MAX_ITEM_TEXT: usize = 200;
pub const DEFAULT_BUDGET: usize = 4000;

/// Output capped at a byte budget: lines past it are dropped and counted.
pub struct Out {
    buf: String,
    max: usize,
    pub dropped: usize,
}

impl Out {
    pub fn new(max: usize) -> Self {
        Self {
            buf: String::new(),
            max: max.clamp(500, 64_000),
            dropped: 0,
        }
    }
    /// Appends a line if it fits; returns false (and counts it) otherwise.
    pub fn line(&mut self, s: &str) -> bool {
        if self.dropped > 0 || self.buf.len() + s.len() + 1 > self.max {
            self.dropped += 1;
            return false;
        }
        self.buf.push_str(s);
        self.buf.push('\n');
        true
    }
    /// Appends regardless of the budget (headers and paging footers).
    pub fn force(&mut self, s: &str) {
        self.buf.push_str(s);
        self.buf.push('\n');
    }
    pub fn full(&self) -> bool {
        self.dropped > 0
    }
    pub fn finish(self) -> String {
        self.buf
    }
}

pub fn cut(s: &str, max: usize) -> String {
    let s = s.trim_end();
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// `YYYY-MM-DD HH:MM:SS.mmm` for a millisecond timestamp.
pub fn fmt_ts(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{milli:03}",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

pub fn fmt_dur(ms: i64) -> String {
    let s = ms / 1000;
    match s {
        _ if ms < 1000 => format!("{ms} ms"),
        _ if s < 120 => format!("{:.1} s", ms as f64 / 1000.0),
        _ if s < 7200 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

/// Counts with thousands separators.
fn n(v: usize) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn files(a: &Analysis) -> Vec<(FileRef, &IndexedLogFile)> {
    (0..a.n_good())
        .map(FileRef::Good)
        .chain([FileRef::Bad])
        .filter_map(|r| a.file(r).ok().map(|f| (r, f)))
        .collect()
}

/// Entries of `template` in `f`, ascending.
fn template_entries(f: &IndexedLogFile, template: u32) -> Vec<u32> {
    if f.meta.low_memory {
        f.entry_templates
            .iter()
            .enumerate()
            .filter(|&(_, &t)| t == template)
            .map(|(i, _)| i as u32)
            .collect()
    } else {
        f.template_index.get(&template).cloned().unwrap_or_default()
    }
}

/// Files, sizes, time spans, kinds, top tags, comparability, suggestions.
pub fn overview(a: &Analysis, sc: &mut Scrub, top_tags: usize, budget: usize) -> String {
    let mut o = Out::new(budget);
    let comp = a.comparability();
    let kinds: HashMap<String, String> = comp
        .members
        .iter()
        .filter_map(|m| {
            m.classification
                .kind
                .as_ref()
                .map(|k| (m.side.clone(), format!("{k:?}").to_lowercase()))
        })
        .collect();
    o.force("files (label: lines, entries, time span, kind):");
    let fs = files(a);
    for (r, f) in &fs {
        let label = file_label(*r);
        let span = match (f.meta.start_timestamp_ms, f.meta.end_timestamp_ms) {
            (Some(s), Some(e)) => format!("{} .. {} ({})", fmt_ts(s), fmt_ts(e), fmt_dur(e - s)),
            _ => "no timestamps".into(),
        };
        let mut l = format!(
            "  {label}: {} lines, {} entries, {} MB, {span}",
            n(f.meta.total_raw_lines),
            n(f.meta.total_entries),
            f.meta.size_bytes.div_ceil(1 << 20)
        );
        if let Some(k) = kinds.get(&label) {
            let _ = write!(l, ", {k}");
        }
        if !f.meta.members.is_empty() {
            let _ = write!(
                l,
                ", {} members ({})",
                f.meta.members.len(),
                f.meta.container_kind
            );
        }
        o.force(&l);
        o.force(&format!("      {}", sc.s(&f.meta.path)));
    }
    o.force(&size_advice(&fs));
    o.force(&format!(
        "comparability: {:?} ({:?})",
        comp.verdict, comp.mode
    ));
    for r in comp.reasons.iter().take(3) {
        o.force(&format!("  - {}", sc.s(&r.text)));
    }
    for (i, f) in a.filter_stats().iter().enumerate() {
        o.force(&format!(
            "filter {}: kept {} of {} entries, pids {:?}",
            file_label(a.file_ref(i)),
            n(f.kept_entries),
            n(f.total_entries),
            f.pids
        ));
    }
    if let Some(app) = a.guessed_app() {
        o.force(&format!("filtered to app: {app}"));
    } else if let Ok(Some(app)) = a.suggest_app() {
        o.force(&format!(
            "suggested app: {app} (started in every run; filter {{\"apps\":[\"{app}\"]}} drops other processes)"
        ));
    }
    if let Some((d, k)) = a.suggest_domain() {
        o.force(&format!(
            "suggested domain: {} ({k} typical templates)",
            d.id()
        ));
    }
    // Tag counts: bad vs mean of good files.
    let n_good = a.n_good().max(1) as f64;
    let mut tags: HashMap<&str, (f64, usize)> = HashMap::new();
    for (r, f) in &fs {
        for t in f.entry_modules.iter().flatten() {
            let e = tags.entry(t).or_default();
            if *r == FileRef::Bad {
                e.1 += 1;
            } else {
                e.0 += 1.0 / n_good;
            }
        }
    }
    if !tags.is_empty() {
        let mut v: Vec<_> = tags.into_iter().collect();
        v.sort_by(|x, y| {
            (y.1.1 as f64 + y.1.0)
                .total_cmp(&(x.1.1 as f64 + x.1.0))
                .then(x.0.cmp(y.0))
        });
        o.force(&format!(
            "top tags of {} (good per-file mean / bad entries):",
            v.len()
        ));
        for (t, (g, b)) in v.iter().take(top_tags) {
            o.line(&format!(
                "  {:<28} {:>10} / {:>10}",
                sc.s(&cut(t, 40)),
                n(g.round() as usize),
                n(*b)
            ));
        }
    }
    o.force(&format!("templates: {}", n(a.drain().template_count())));
    o.finish()
}

/// Largest file a model can read and grep directly at little cost: up to
/// [`SMALL_LINES`] lines and [`SMALL_BYTES`] bytes per file.
pub const SMALL_LINES: usize = 200_000;
pub const SMALL_BYTES: u64 = 50 << 20;

/// "size: small|large ..." with how to work on logs of that size.
fn size_advice(fs: &[(FileRef, &IndexedLogFile)]) -> String {
    let lines = fs
        .iter()
        .map(|(_, f)| f.meta.total_raw_lines)
        .max()
        .unwrap_or(0);
    let bytes = fs.iter().map(|(_, f)| f.meta.size_bytes).max().unwrap_or(0);
    if lines <= SMALL_LINES && bytes <= SMALL_BYTES {
        format!(
            "size: small (largest file {} lines, {} MB): read and grep the raw files yourself; use Logveer to point and cross-check",
            n(lines),
            bytes.div_ceil(1 << 20)
        )
    } else {
        format!(
            "size: large (largest file {} lines, {} MB): work from these tools; do not cat, grep or sort the raw files",
            n(lines),
            bytes.div_ceil(1 << 20)
        )
    }
}

/// One page of the ranked differences (items `offset..offset+limit`),
/// plus the first divergence and top timing / order findings on page 1.
pub fn diff_page(
    a: &Analysis,
    s: &DiffSummary,
    offset: usize,
    limit: usize,
    budget: usize,
    sc: &mut Scrub,
) -> String {
    let bad = a.bad();
    let mut o = Out::new(budget);
    let total = s.items.len();
    if offset == 0 {
        match s.first_divergence_bad_entry {
            Some(e) => o.force(&format!(
                "first divergence: L{} {}",
                bad.line_no(e),
                sc.s(&cut(&first_line(bad, e), MAX_ITEM_TEXT))
            )),
            None => o.force("first divergence: none"),
        }
        if let Some(e) = s.hint_focus_bad_entry {
            o.force(&format!("hint focus: L{}", bad.line_no(e)));
        }
    }
    let end = (offset + limit).min(total);
    o.force(&format!(
        "differences {}-{} of {} (rank id category score good/bad first_line: pattern; good = total over good files):",
        (offset + 1).min(total),
        end,
        total
    ));
    let mut shown = offset;
    for (k, it) in s.items.iter().enumerate().skip(offset).take(limit) {
        let t = &it.template;
        let at = match (t.first_bad_entry, t.first_good_entry) {
            (Some(e), _) => format!("L{}", bad.line_no(e)),
            (None, Some((fi, e))) => format!("good:{fi}:L{}", a.good()[fi].line_no(e)),
            _ => "-".into(),
        };
        let mut l = format!(
            "{}. #{} {:?} {:.1} {}/{} {at}: {}",
            k + 1,
            t.template_id,
            it.category,
            it.severity_score,
            t.good_count,
            t.bad_count,
            sc.s(&cut(&t.pattern, MAX_ITEM_TEXT))
        );
        for d in t.numeric_drifts.iter().take(2) {
            let _ = write!(
                l,
                "\n     token {}: mean {:.1} -> {:.1}, max {} -> {}",
                d.slot_index, d.good_mean, d.bad_mean, d.good_max, d.bad_max
            );
        }
        if !o.line(&l) {
            break;
        }
        shown = k + 1;
    }
    if offset == 0 {
        let k = 3;
        if !s.timing_anomalies.is_empty() {
            o.line(&format!(
                "slower steps (top {} of {}):",
                k.min(s.timing_anomalies.len()),
                s.timing_anomalies.len()
            ));
            for t in s.timing_anomalies.iter().take(k) {
                o.line(&format!(
                    "  L{}-L{}: {} ms -> {} ms (x{:.1}) {} -> {}",
                    bad.line_no(t.bad_entry_pair.0),
                    bad.line_no(t.bad_entry_pair.1),
                    t.good_delta_ms,
                    t.bad_delta_ms,
                    t.ratio,
                    sc.s(&cut(&t.from_pattern, 80)),
                    sc.s(&cut(&t.to_pattern, 80))
                ));
            }
        }
        if !s.order_anomalies.is_empty() {
            o.line(&format!(
                "order inversions (top {} of {}):",
                k.min(s.order_anomalies.len()),
                s.order_anomalies.len()
            ));
            for r in s.order_anomalies.iter().take(k) {
                o.line(&format!(
                    "  L{}-L{}: {} then {} (good reversed {}x)",
                    bad.line_no(r.bad_entry_pair.0),
                    bad.line_no(r.bad_entry_pair.1),
                    sc.s(&cut(&r.from_pattern, 80)),
                    sc.s(&cut(&r.to_pattern, 80)),
                    r.good_count
                ));
            }
        }
    }
    if shown < total {
        o.force(&format!("more: offset={shown}"));
    }
    o.finish()
}

/// `count`: templates whose pattern contains any of `query`'s `|`-separated
/// terms (case-insensitive), or the listed ids; counts per side and the
/// first `lines` bad (else good) line numbers of each.
pub struct CountArgs {
    pub query: String,
    pub ids: Vec<u32>,
    pub lines: usize,
    pub offset: usize,
    pub limit: usize,
    pub budget: usize,
}

/// (template id, count per good file, bad count, where its lines are)
type CountRow = (u32, Vec<usize>, usize, Option<(FileRef, Vec<u32>)>);

pub fn count(a: &Analysis, c: &CountArgs, sc: &mut Scrub) -> Result<String, String> {
    let terms: Vec<String> = c
        .query
        .split('|')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if terms.is_empty() && c.ids.is_empty() {
        return Err(
            "give query (text in the message, `|` for alternatives) or template_ids".into(),
        );
    }
    let d = a.drain();
    let ids: Vec<u32> = if c.ids.is_empty() {
        (0..d.template_count() as u32)
            .filter(|&t| {
                let p = d.template_pattern(t).to_lowercase();
                terms.iter().any(|q| p.contains(q.as_str()))
            })
            .collect()
    } else {
        c.ids.clone()
    };
    let fs = files(a);
    let n_good = a.n_good();
    // (id, good counts per file, bad count, entries for line numbers)
    let mut rows: Vec<CountRow> = ids
        .iter()
        .map(|&t| {
            let mut good = Vec::with_capacity(n_good);
            let mut bad = 0;
            let mut where_ = None;
            for (r, f) in &fs {
                let es = template_entries(f, t);
                if *r == FileRef::Bad {
                    bad = es.len();
                    if !es.is_empty() {
                        where_ = Some((*r, es));
                    }
                } else {
                    good.push(es.len());
                    if where_.is_none() && !es.is_empty() {
                        where_ = Some((*r, es));
                    }
                }
            }
            (t, good, bad, where_)
        })
        .filter(|r| r.2 > 0 || r.1.iter().any(|&g| g > 0))
        .collect();
    // Biggest change first: |bad - good mean| relative, then bad count.
    rows.sort_by(|x, y| {
        let ch = |r: &CountRow| {
            let g = r.1.iter().sum::<usize>() as f64 / n_good.max(1) as f64;
            (r.2 as f64 - g).abs() / (g.max(r.2 as f64) + 1.0)
        };
        ch(y)
            .total_cmp(&ch(x))
            .then(y.2.cmp(&x.2))
            .then(x.0.cmp(&y.0))
    });
    let mut o = Out::new(c.budget);
    let total = rows.len();
    o.force(&format!(
        "{} matching template(s){} (id good-per-file bad: pattern; then line numbers, bad log unless marked):",
        total,
        if total > c.limit { ", biggest change first" } else { "" }
    ));
    let mut shown = c.offset;
    for (k, (t, good, bad, where_)) in rows.iter().enumerate().skip(c.offset).take(c.limit) {
        let g: Vec<String> = good.iter().map(|&x| x.to_string()).collect();
        let mut l = format!(
            "#{t} good {} bad {}: {}",
            g.join("+"),
            bad,
            sc.s(&cut(d.template_pattern(*t), MAX_ITEM_TEXT))
        );
        if c.lines > 0
            && let Some((r, es)) = where_
            && let Ok(f) = a.file(*r)
        {
            let ln: Vec<String> = es
                .iter()
                .take(c.lines)
                .map(|&e| f.line_no(e as usize).to_string())
                .collect();
            let _ = write!(
                l,
                "\n   {}L{}{}",
                if *r == FileRef::Bad {
                    String::new()
                } else {
                    format!("{}: ", file_label(*r))
                },
                ln.join(" L"),
                if es.len() > c.lines {
                    format!(" … (+{})", es.len() - c.lines)
                } else {
                    String::new()
                }
            );
        }
        if !o.line(&l) {
            break;
        }
        shown = k + 1;
    }
    if shown < total {
        o.force(&format!("more: offset={shown}"));
    }
    Ok(o.finish())
}

/// Raw entries of one file from `start_line` up to `end_line` (inclusive)
/// or `limit` entries, each line prefixed with its number.
#[allow(clippy::too_many_arguments)]
pub fn lines(
    a: &Analysis,
    file: FileRef,
    start_line: usize,
    end_line: Option<usize>,
    limit: usize,
    module: Option<&str>,
    budget: usize,
    sc: &mut Scrub,
) -> Result<String, String> {
    let f = a.file(file).map_err(|e| e.to_string())?;
    let total = f.meta.total_raw_lines;
    if start_line > total.max(1) {
        return Err(format!("{}: has {total} lines", file_label(file)));
    }
    let e = a
        .entry_at_line(file, start_line.max(1))
        .map_err(|e| e.to_string())?;
    let items = a
        .lines_page(file, e, limit, module)
        .map_err(|e| e.to_string())?;
    let mut o = Out::new(budget);
    let mut next = None;
    let mut past_end = false;
    for it in &items {
        if end_line.is_some_and(|end| it.line_no > end) {
            past_end = true;
            break;
        }
        let mut chunk = String::new();
        for (k, l) in it.text.lines().enumerate() {
            if !chunk.is_empty() {
                chunk.push('\n');
            }
            let _ = write!(chunk, "{:>9}  {}", it.line_no + k, sc.s(&cut(l, 400)));
        }
        if !o.line(&chunk) {
            next = Some(it.line_no);
            break;
        }
        next = Some(it.line_no + it.text.lines().count().max(1));
    }
    let more = !past_end && (o.full() || items.len() == limit);
    if more
        && let Some(nl) = next
        && nl <= total
        && end_line.is_none_or(|e| nl <= e)
    {
        o.force(&format!("more: start_line={nl}"));
    }
    Ok(o.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_and_dur() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00.000");
        assert_eq!(fmt_ts(1_765_500_000_123), "2025-12-12 00:40:00.123");
        assert_eq!(fmt_dur(500), "500 ms");
        assert_eq!(fmt_dur(90_000), "90.0 s");
        assert_eq!(fmt_dur(3_600_000), "60m00s");
        assert_eq!(fmt_dur(10_800_000), "3h00m");
        assert_eq!(n(1234567), "1,234,567");
    }

    #[test]
    fn budget_drops_and_counts() {
        let mut o = Out::new(500);
        assert!(o.line(&"x".repeat(300)));
        assert!(!o.line(&"y".repeat(300)));
        assert!(!o.line("z"));
        assert_eq!(o.dropped, 2);
        o.force("more");
        assert!(o.finish().ends_with("more\n"));
    }
}
