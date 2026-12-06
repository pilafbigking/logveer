//! Self-contained HTML report (`logveer export --html`): one file, no
//! scripts, no external assets, readable offline and attachable to a ticket.
//! All log text passes through the same [`Scrub`] as the JSON views, so one
//! redactor keeps placeholders consistent across the whole report.

use crate::report::{Scrub, file_label, truncate};
use logveer_core::analysis::{Analysis, FileRef};
use logveer_core::models::{DiffCategory, DiffSummary, RawLineItem};
use std::fmt::Write;

/// Lines of context shown before / after a point of interest.
const BEFORE: usize = 4;
const AFTER: usize = 8;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn cat(c: &DiffCategory) -> (&'static str, &'static str) {
    match c {
        DiffCategory::OnlyInBad => ("only in bad", "bad"),
        DiffCategory::OnlyInGood => ("missing in bad", "missing"),
        DiffCategory::FreqSpike => ("more often", "spike"),
        DiffCategory::FreqDrop => ("less often", "drop"),
        DiffCategory::NumericDrift => ("numbers drifted", "drift"),
        DiffCategory::Normal => ("normal", "normal"),
    }
}

fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// Entries `[e - BEFORE, e + AFTER]` of one file as a code block; `mark` is
/// highlighted.
fn context(
    a: &Analysis,
    f: FileRef,
    e: usize,
    mark: Option<usize>,
    sc: &mut Scrub,
) -> Result<String, String> {
    let start = e.saturating_sub(BEFORE);
    let items = a
        .lines_page(f, start, BEFORE + AFTER + 1, None)
        .map_err(|x| x.to_string())?;
    Ok(lines_block(&items, mark, sc))
}

fn lines_block(items: &[RawLineItem], mark: Option<usize>, sc: &mut Scrub) -> String {
    let mut o = String::from("<pre class=\"ctx\">");
    for it in items {
        let mut lines = it.text.lines();
        let first = lines.next().unwrap_or("");
        let more = lines.count();
        let cls = if Some(it.entry_idx) == mark {
            " class=\"hit\""
        } else {
            ""
        };
        let _ = writeln!(
            o,
            "<span{cls}><i>{:>6}</i> {}{}</span>",
            it.line_no,
            esc(&sc.s(&truncate(first))),
            if more > 0 {
                format!(" <em>(+{more} lines)</em>")
            } else {
                String::new()
            }
        );
    }
    o.push_str("</pre>");
    o
}

pub fn render(a: &Analysis, s: &DiffSummary, top: usize, sc: &mut Scrub) -> Result<String, String> {
    let redacted = sc.0.is_some();
    let bad = a.bad();
    let mut h = String::new();
    h.push_str(HEAD);

    // Files and filter.
    let _ = write!(
        h,
        "<header><h1>Logveer report</h1><p class=\"sub\">logveer {} · {} good run(s) vs 1 bad run · {} templates · {} ms{}</p></header>",
        env!("CARGO_PKG_VERSION"),
        a.n_good(),
        s.total_templates,
        s.elapsed_ms,
        if redacted { " · redacted locally" } else { "" }
    );
    h.push_str("<section><h2>Files</h2><table class=\"files\"><tr><th>file</th><th>name</th><th>entries</th><th>lines</th><th>kept by filter</th></tr>");
    let stats = a.filter_stats();
    for (i, m) in s
        .good_metas
        .iter()
        .chain(std::iter::once(&s.bad_meta))
        .enumerate()
    {
        let kept = stats
            .get(i)
            .map(|f| {
                format!(
                    "{} of {} · pids {:?}",
                    f.kept_entries, f.total_entries, f.pids
                )
            })
            .unwrap_or_else(|| "—".into());
        let _ = write!(
            h,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            file_label(a.file_ref(i)),
            esc(&sc.s(base_name(&m.path))),
            m.total_entries,
            m.total_raw_lines,
            esc(&kept)
        );
    }
    h.push_str("</table>");
    if let Some(app) = a.guessed_app() {
        let _ = write!(
            h,
            "<p>Compared only <b>{}</b> (guessed with <code>--app auto</code>).</p>",
            esc(app)
        );
    }
    if let Ok(Some(app)) = a.suggest_app() {
        let _ = write!(
            h,
            "<p class=\"note\">Whole-device Android logs: <b>{0}</b> is started in every run. Comparing only it (<code>--app {0}</code> or <code>--app auto</code>) usually removes most of the noise.</p>",
            esc(&app)
        );
    }
    h.push_str("</section>");

    // First divergence, side by side with the closest region of a good run.
    h.push_str("<section><h2>First divergence</h2>");
    match s.first_divergence_bad_entry {
        None => h.push_str("<p>The bad run follows the good runs throughout.</p>"),
        Some(e) => {
            let _ = write!(
                h,
                "<p>The bad run first leaves the good runs' path at <b>bad line {}</b>.</p>",
                bad.entry_raw_line_no[e]
            );
            let lo = e.saturating_sub(BEFORE);
            let hi = (e + AFTER + 1).min(bad.entry_offsets.len());
            let good = a
                .find_similar(FileRef::Bad, (lo, hi), 1, false)
                .map_err(|x| x.to_string())?;
            h.push_str("<div class=\"pair\"><div><h3>bad</h3>");
            h.push_str(&context(a, FileRef::Bad, e, Some(e), sc)?);
            h.push_str("</div><div>");
            match good.first() {
                Some(m) => {
                    let g = a.file_ref(m.target_file_idx);
                    let _ = write!(
                        h,
                        "<h3>{} · closest region (similarity {:.2})</h3>",
                        file_label(g),
                        m.similarity_score
                    );
                    let items = a
                        .lines_page(g, m.target_start_entry, BEFORE + AFTER + 1, None)
                        .map_err(|x| x.to_string())?;
                    h.push_str(&lines_block(&items, None, sc));
                }
                None => h.push_str("<h3>good</h3><p>No similar region found.</p>"),
            }
            h.push_str("</div></div>");
        }
    }
    h.push_str("</section>");

    // Differences.
    let _ = write!(
        h,
        "<section><h2>Differences <span class=\"count\">{} total{}</span></h2>",
        s.items.len(),
        if s.items.len() > top {
            format!(", top {top} shown")
        } else {
            String::new()
        }
    );
    if s.items.is_empty() {
        h.push_str("<p>No differences.</p>");
    } else {
        h.push_str("<table class=\"items\"><tr><th>#</th><th>kind</th><th>score</th><th>good</th><th>bad</th><th>line</th><th>pattern</th></tr>");
    }
    for (rank, it) in s.items.iter().take(top).enumerate() {
        let t = &it.template;
        let (label, cls) = cat(&it.category);
        let line = t
            .first_bad_entry
            .map(|e| bad.entry_raw_line_no[e].to_string())
            .or_else(|| {
                t.first_good_entry
                    .map(|(fi, e)| format!("good:{fi}:{}", a.good()[fi].entry_raw_line_no[e]))
            })
            .unwrap_or_default();
        let _ = write!(
            h,
            "<tr><td>{}</td><td><span class=\"tag {cls}\">{label}</span></td><td>{:.1}</td><td>{} <small>({}/{})</small></td><td>{}</td><td>{}</td><td><details><summary><code>{}</code></summary>",
            rank + 1,
            it.severity_score,
            t.good_count,
            t.good_file_coverage,
            t.good_total_files,
            t.bad_count,
            esc(&line),
            esc(&sc.s(&truncate(&t.pattern)))
        );
        for d in &t.numeric_drifts {
            let _ = write!(
                h,
                "<p class=\"drift\">token {}: mean {:.2} → {:.2}, max {} → {}</p>",
                d.slot_index, d.good_mean, d.bad_mean, d.good_max, d.bad_max
            );
        }
        if let Some(e) = t.first_bad_entry {
            h.push_str(&context(a, FileRef::Bad, e, Some(e), sc)?);
        } else if let Some((fi, e)) = t.first_good_entry {
            let _ = write!(h, "<p>In good:{fi}, absent from the bad run:</p>");
            h.push_str(&context(a, FileRef::Good(fi), e, Some(e), sc)?);
        }
        h.push_str("</details></td></tr>");
    }
    if !s.items.is_empty() {
        h.push_str("</table>");
    }
    h.push_str("</section>");

    // Timing.
    let _ = write!(
        h,
        "<section><h2>Slower steps <span class=\"count\">{} total</span></h2>",
        s.timing_anomalies.len()
    );
    if s.timing_anomalies.is_empty() {
        h.push_str("<p>No step got markedly slower.</p>");
    } else {
        h.push_str("<table class=\"items\"><tr><th>good</th><th>bad</th><th>×</th><th>bad lines</th><th>from → to</th></tr>");
        for t in s.timing_anomalies.iter().take(top) {
            let _ = write!(
                h,
                "<tr><td>{} ms</td><td>{} ms</td><td>{:.1}</td><td>{}–{}</td><td><code>{}</code><br>→ <code>{}</code></td></tr>",
                t.good_delta_ms,
                t.bad_delta_ms,
                t.ratio,
                bad.entry_raw_line_no[t.bad_entry_pair.0],
                bad.entry_raw_line_no[t.bad_entry_pair.1],
                esc(&sc.s(&truncate(&t.from_pattern))),
                esc(&sc.s(&truncate(&t.to_pattern)))
            );
        }
        h.push_str("</table>");
    }
    h.push_str("</section>");

    h.push_str("<footer>Line numbers refer to the original files. ");
    if redacted {
        h.push_str("IPs, emails, tokens, device ids and user names were replaced locally with placeholders such as &lt;IP_1&gt;.");
    } else {
        h.push_str("<b>Not redacted</b>: check before sharing.");
    }
    h.push_str("</footer></body></html>\n");
    Ok(h)
}

const HEAD: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Logveer report</title>
<style>
:root{--bg:#fff;--fg:#1d1f23;--mut:#6a6f78;--line:#e3e5e8;--hit:#fff3c4;--code:#f6f7f9;
--bad:#c62828;--missing:#b26a00;--spike:#d84315;--drop:#1565c0;--drift:#6a1b9a}
@media (prefers-color-scheme:dark){:root{--bg:#16181c;--fg:#e6e8eb;--mut:#9aa0a8;--line:#2c3036;
--hit:#4a3f12;--code:#1f2227;--bad:#ef6b6b;--missing:#e0a040;--spike:#f08a5d;--drop:#64a8f0;--drift:#c08be8}}
*{box-sizing:border-box}body{margin:0 auto;max-width:1200px;padding:24px;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans","PingFang SC","Microsoft YaHei",sans-serif}
h1{margin:0;font-size:22px}h2{font-size:17px;margin:28px 0 8px}h3{font-size:13px;color:var(--mut);margin:0 0 4px;font-weight:600}
.sub,.count,small,footer{color:var(--mut)}.count{font-weight:400;font-size:13px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mut);font-weight:600}td:nth-child(3),td:nth-child(4),td:nth-child(5){white-space:nowrap}
code,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}code{overflow-wrap:anywhere}
pre.ctx{background:var(--code);padding:8px;margin:6px 0;overflow-x:auto;white-space:pre}
pre.ctx i{color:var(--mut);font-style:normal}pre.ctx em{color:var(--mut)}pre.ctx .hit{background:var(--hit);display:inline-block;min-width:100%}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:12px}.pair>div{min-width:0}
@media (max-width:800px){.pair{grid-template-columns:1fr}}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:12px;white-space:nowrap;border:1px solid currentColor}
.tag.bad{color:var(--bad)}.tag.missing{color:var(--missing)}.tag.spike{color:var(--spike)}.tag.drop{color:var(--drop)}.tag.drift{color:var(--drift)}
summary{cursor:pointer}.drift{margin:4px 0;color:var(--drift)}.note{border-left:3px solid var(--missing);padding-left:8px}
footer{margin-top:32px;font-size:12px}
</style></head><body>
"#;
