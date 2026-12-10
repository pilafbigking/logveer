//! Compact JSON views of analysis results, shared by `--json` output and
//! the MCP tools. Every text field can pass through a redactor.

use logveer_core::analysis::{Analysis, FileRef};
use logveer_core::indexer::read_entry_text;
use logveer_core::models::{DiffSummary, IndexedLogFile, RawLineItem, SegmentMatch};
use logveer_core::redactor::Redactor;
use serde_json::{Value, json};

const MAX_TEXT: usize = 300;

/// Applies redaction when enabled.
pub struct Scrub(pub Option<Redactor>);

impl Scrub {
    pub fn s(&mut self, text: &str) -> String {
        match &mut self.0 {
            Some(r) => r.redact(text),
            None => text.to_owned(),
        }
    }
}

pub fn file_label(r: FileRef) -> String {
    match r {
        FileRef::Good(i) => format!("good:{i}"),
        FileRef::Bad => "bad".to_owned(),
    }
}

pub fn parse_file_label(s: &str) -> Result<FileRef, String> {
    if s == "bad" {
        return Ok(FileRef::Bad);
    }
    if let Some(n) = s.strip_prefix("good:") {
        return n
            .parse()
            .map(FileRef::Good)
            .map_err(|_| format!("bad file label {s:?}"));
    }
    if s == "good" {
        return Ok(FileRef::Good(0));
    }
    Err(format!("file must be \"bad\" or \"good:N\", got {s:?}"))
}

/// First line of an entry, truncated.
pub fn first_line(f: &IndexedLogFile, entry: usize) -> String {
    let t = read_entry_text(f, entry).unwrap_or_default();
    let line = t.lines().next().unwrap_or("");
    truncate(line)
}

pub fn truncate(s: &str) -> String {
    if s.len() <= MAX_TEXT {
        return s.to_owned();
    }
    let mut end = MAX_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

pub fn diff_report(a: &Analysis, s: &DiffSummary, top: usize, sc: &mut Scrub) -> Value {
    let bad = a.bad();
    let div = s.first_divergence_bad_entry.map(|e| {
        json!({
            "entry": e,
            "line": bad.entry_raw_line_no[e],
            "text": sc.s(&first_line(bad, e)),
        })
    });
    let items: Vec<Value> = s
        .items
        .iter()
        .take(top)
        .map(|it| {
            let t = &it.template;
            let mut v = json!({
                "template_id": t.template_id,
                "category": format!("{:?}", it.category),
                "severity": (it.severity_score * 100.0).round() / 100.0,
                "pattern": sc.s(&truncate(&t.pattern)),
                "good_count": t.good_count,
                "good_coverage": format!("{}/{}", t.good_file_coverage, t.good_total_files),
                "bad_count": t.bad_count,
            });
            if let Some(e) = t.first_bad_entry {
                let raw_line = bad.entry_raw_line_no[e] as usize;
                v["first_bad_line"] = json!(raw_line);
                v["first_bad_text"] = json!(sc.s(&first_line(bad, e)));
                if let Some((m, local)) = bad.meta.member_for_line(raw_line) {
                    v["bad_member"] = json!({"path": sc.s(&m.rel_path), "line": local});
                }
            } else if let Some((fi, e)) = t.first_good_entry {
                let gf = &a.good()[fi];
                let raw_line = gf.entry_raw_line_no[e] as usize;
                v["first_good"] = json!(format!("good:{fi}:{raw_line}"));
                v["first_good_text"] = json!(sc.s(&first_line(gf, e)));
                if let Some((m, local)) = gf.meta.member_for_line(raw_line) {
                    v["good_member"] = json!({"path": sc.s(&m.rel_path), "line": local});
                }
            }
            if !it.hint_reasons.is_empty() {
                v["hint_reasons"] = json!(it.hint_reasons);
            }
            if !t.numeric_drifts.is_empty() {
                v["numeric_drifts"] = json!(
                    t.numeric_drifts
                        .iter()
                        .map(|d| json!({
                            "token": d.slot_index,
                            "good_mean": round2(d.good_mean),
                            "bad_mean": round2(d.bad_mean),
                            "good_max": d.good_max,
                            "bad_max": d.bad_max,
                        }))
                        .collect::<Vec<_>>()
                );
            }
            v
        })
        .collect();
    let timing: Vec<Value> = s
        .timing_anomalies
        .iter()
        .take(top)
        .map(|t| {
            let mut v = json!({
                "from": sc.s(&truncate(&t.from_pattern)),
                "to": sc.s(&truncate(&t.to_pattern)),
                "good_ms": t.good_delta_ms,
                "bad_ms": t.bad_delta_ms,
                "ratio": (t.ratio * 10.0).round() / 10.0,
                "bad_lines": [bad.entry_raw_line_no[t.bad_entry_pair.0], bad.entry_raw_line_no[t.bad_entry_pair.1]],
            });
            if let Some(m) = &t.member {
                v["member"] = json!(sc.s(m));
            }
            v
        })
        .collect();
    let order: Vec<Value> = s
        .order_anomalies
        .iter()
        .take(top)
        .map(|o| {
            json!({
                "from": sc.s(&truncate(&o.from_pattern)),
                "to": sc.s(&truncate(&o.to_pattern)),
                "module": o.module,
                "good_count": o.good_count,
                "bad_count": o.bad_count,
                "bad_lines": [bad.entry_raw_line_no[o.bad_entry_pair.0], bad.entry_raw_line_no[o.bad_entry_pair.1]],
            })
        })
        .collect();
    let pairs: Vec<Value> = s
        .member_pairs
        .iter()
        .map(|p| {
            json!({
                "good_file_idx": p.good_file_idx,
                "good_member": sc.s(&p.good_member),
                "bad_member": sc.s(&p.bad_member),
                "good_start_line": p.good_start_line,
                "bad_start_line": p.bad_start_line,
                "score": p.score,
                "reason": p.reason,
            })
        })
        .collect();
    let mut out = json!({
        "files": {
            "good": s.good_metas.iter().map(|m| json!({"path": sc.s(&m.path), "container_kind": m.container_kind, "members": m.members.len(), "entries": m.total_entries, "lines": m.total_raw_lines})).collect::<Vec<_>>(),
            "bad": {"path": sc.s(&s.bad_meta.path), "container_kind": s.bad_meta.container_kind, "members": s.bad_meta.members.len(), "entries": s.bad_meta.total_entries, "lines": s.bad_meta.total_raw_lines},
        },
        "elapsed_ms": s.elapsed_ms,
        "templates": s.total_templates,
        "first_divergence": div,
        "hint_focus_line": s.hint_focus_bad_entry.map(|e| bad.entry_raw_line_no[e]),
        "items_total": s.items.len(),
        "items": items,
        "timing_total": s.timing_anomalies.len(),
        "timing": timing,
        "order_anomalies": order,
        "member_pairs": pairs,
    });
    if let Some(app) = a.guessed_app() {
        out["guessed_app"] = json!(app);
    }
    if let Some((d, n)) = a.suggest_domain() {
        out["suggested_domain"] = json!({"id": d.id(), "evidence": n});
    }
    if let Some(app) = a.suggest_app().ok().flatten() {
        out["suggested_app"] = json!(app);
        out["hint"] = json!(format!(
            "Android logs with many processes: {app} is started in every run. \
             Comparing only it usually removes most of the noise (filter apps [\"{app}\"] or [\"auto\"])."
        ));
    }
    if !a.filter_stats().is_empty() {
        out["filter"] = json!(
            a.filter_stats()
                .iter()
                .enumerate()
                .map(|(i, f)| json!({
                    "file": file_label(a.file_ref(i)),
                    "kept_entries": f.kept_entries,
                    "total_entries": f.total_entries,
                    "pids": f.pids,
                }))
                .collect::<Vec<_>>()
        );
    }
    out
}

pub fn segments_report(a: &Analysis, ms: &[SegmentMatch], sc: &mut Scrub) -> Value {
    json!(
        ms.iter()
            .map(|m| json!({
                "file": file_label(a.file_ref(m.target_file_idx)),
                "start_line": m.target_start_line,
                "end_line": m.target_end_line,
                "start_entry": m.target_start_entry,
                "end_entry": m.target_end_entry,
                "similarity": (m.similarity_score * 1000.0).round() / 1000.0,
                "matched_templates": m.matched_template_count,
                "rel_time_ms": m.rel_time_ms,
                "preview": sc.s(&truncate(&m.preview_first_line)),
            }))
            .collect::<Vec<_>>()
    )
}

pub fn lines_report(items: &[RawLineItem], sc: &mut Scrub) -> Value {
    json!(
        items
            .iter()
            .map(|l| json!({
                "line": l.line_no,
                "entry": l.entry_idx,
                "rel_ms": l.rel_time_ms,
                "module": l.module,
                "text": sc.s(&l.text),
            }))
            .collect::<Vec<_>>()
    )
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// The comparability report as JSON; member paths and reason texts pass
/// through the redactor (paths can carry user names, hosts, ids).
pub fn comparability_json(
    r: &logveer_core::analysis::ComparabilityReport,
    sc: &mut Scrub,
) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
    fn walk(v: &mut Value, sc: &mut Scrub) {
        match v {
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    match (k.as_str(), &*x) {
                        ("rel_path" | "text" | "detail", Value::String(s)) => {
                            *x = Value::String(sc.s(s));
                        }
                        _ => walk(x, sc),
                    }
                }
            }
            Value::Array(a) => {
                for x in a {
                    if let Value::String(s) = x {
                        *x = Value::String(sc.s(s));
                    } else {
                        walk(x, sc);
                    }
                }
            }
            _ => {}
        }
    }
    walk(&mut v, sc);
    v
}
