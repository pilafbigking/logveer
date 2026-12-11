//! Local MCP server over stdio (newline-delimited JSON-RPC 2.0).
//!
//! Tools return compact JSON as text. Results are redacted by default
//! (`redact: false` turns it off), because they go to a cloud model.
//! The last analysis is cached and reused while the same files are asked
//! for and unchanged on disk.

use crate::report::{self, Scrub};
use logveer_core::analysis::{Analysis, AnalysisOptions, EntryFilter};
use logveer_core::clues::{self, ClueOptions, Lang};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::domain::Domain;
use logveer_core::hint::ProblemHint;
use logveer_core::redactor::{Redactor, RedactorConfig};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::SystemTime;

const PROTOCOL: &str = "2025-06-18";

type Key = (Vec<(PathBuf, u64, Option<SystemTime>)>, EntryFilter);

struct Server {
    cached: Option<(Key, Analysis)>,
}

pub fn serve() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let mut server = Server { cached: None };
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => server.handle(&msg),
            Err(e) => Some(error(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(r) = resp {
            writeln!(stdout, "{r}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn error(id: Value, code: i64, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
}

fn ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn paths_schema() -> Value {
    json!({
        "good_paths": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                       "description": "Absolute paths of logs from runs that worked (baselines). Plain, .gz or .zip."},
        "bad_path": {"type": "string", "description": "Absolute path of the log from the failing run."},
        "filter": {"type": "object",
                   "description": "Compare only some processes / tags (an entry is kept when it matches any). Use it on whole-device logs such as a full adb logcat, where other apps' background activity otherwise dominates. Line numbers stay those of the original files.",
                   "properties": {
                       "apps": {"type": "array", "items": {"type": "string"}, "description": "Android package / process names; pids are found per file from 'Start proc <pid>:<name>' lines. \"auto\" picks the app started and brought to the foreground in every run (diff_logs without a filter reports it as suggested_app)."},
                       "pids": {"type": "array", "items": {"type": "integer"}},
                       "tags": {"type": "array", "items": {"type": "string"}, "description": "Logcat tags / syslog programs / [module] names, exact."}
                   }},
        "redact": {"type": "boolean", "default": true,
                   "description": "Mask IPs, emails, tokens, IMEI/IMSI, MACs and user names before returning."}
    })
}

fn tools() -> Value {
    let mut diff = paths_schema();
    diff["top"] = json!({"type": "integer", "default": 20, "description": "Max differences and timing regressions returned."});
    diff["hint"] = json!({
        "type": "object",
        "description": "Optional brief user problem description and approximate time to boost relevant anomalies.",
        "properties": {
            "description": {"type": "string"},
            "approx_time": {"type": "string"},
            "time_window_secs": {"type": "integer"}
        }
    });
    diff["domain"] = json!({
        "type": "string",
        "enum": ["general", "android", "modem", "backend", "data", "k8s", "network", "linux", "embedded", "ci", "auto"],
        "default": "general",
        "description": "Where the logs come from: ranks that field's failure lines higher and its routine chatter lower. \"auto\" uses suggested_domain from the result, if any."
    });
    let mut clues = paths_schema();
    clues["hint"] = diff["hint"].clone();
    clues["domain"] = diff["domain"].clone();
    clues["budget_bytes"] = json!({"type": "integer", "default": 4096, "description": "Upper bound on the size of the Markdown text."});
    clues["max_regions"] = json!({"type": "integer", "default": 5, "maximum": 20});
    clues["context_lines"] = json!({"type": "integer", "default": 5, "maximum": 30, "description": "Entries of context around each region at full detail."});
    clues["lang"] = json!({"type": "string", "enum": ["en", "zh", "ja"], "default": "en"});
    clues["app"] = json!({"type": "string", "description": "Target app (Android package, e.g. com.example.app) the problem is about: its crashes / ANRs are shown first, other apps' count less. Omit or \"auto\" to take it from the hint, else the latest crash / ANR, else the last foreground app. Unlike filter.apps it keeps every process."});
    clues["format"] = json!({"type": "string", "enum": ["markdown", "json"], "default": "markdown",
                             "description": "markdown: a ready-to-read summary; json: the same regions as data (line ranges, lines, good-log match)."});
    let mut seg = paths_schema();
    seg["source"] =
        json!({"type": "string", "default": "bad", "description": "\"bad\" or \"good:N\"."});
    seg["start_line"] =
        json!({"type": "integer", "description": "First line of the selection (1-based)."});
    seg["end_line"] =
        json!({"type": "integer", "description": "Last line of the selection (inclusive)."});
    seg["top_k"] = json!({"type": "integer", "default": 5});
    let mut lines = paths_schema();
    lines["file"] =
        json!({"type": "string", "default": "bad", "description": "\"bad\" or \"good:N\"."});
    lines["start_line"] = json!({"type": "integer", "default": 1});
    lines["limit"] = json!({"type": "integer", "default": 50, "maximum": 500});
    lines["module"] =
        json!({"type": "string", "description": "Only entries of this tag / thread."});
    json!({"tools": [
        {
            "name": "get_clues",
            "description": "Where does the failing run's log differ from good runs? Returns a few regions of the failing log (best first), each with its line range, the differing lines with context, the most similar part of a good log, slowed-down steps inside it, and why it was picked. One failure = one region, sized to a small budget (default 4 KB). On Android logs (logcat, bugreport) the failing log's crashes, ANRs, kills and system restarts come first, the target app's on top, each with its full record (process, exception, every Caused by, the app's own frames, the kernel / binder errors just before). Start here; then use get_lines to read more around a region.",
            "inputSchema": {"type": "object", "properties": clues, "required": ["good_paths", "bad_path"]}
        },
        {
            "name": "diff_logs",
            "description": "Compare a failing run's log against one or more logs from good runs, locally and offline. Returns the first divergence point, the message templates that are new, missing, much more or less frequent, or whose numbers drifted, and slowed-down steps. Use this before reading a large log line by line.",
            "inputSchema": {"type": "object", "properties": diff, "required": ["good_paths", "bad_path"]}
        },
        {
            "name": "find_similar_segments",
            "description": "Given a line range in one log, find the most similar regions in the other logs (tolerates interleaved threads and different lengths). Use it to locate the same flow in a good log, then call get_lines on both.",
            "inputSchema": {"type": "object", "properties": seg, "required": ["good_paths", "bad_path", "start_line", "end_line"]}
        },
        {
            "name": "get_lines",
            "description": "Read log entries (multi-line stack traces kept together) from one of the files, starting at a line.",
            "inputSchema": {"type": "object", "properties": lines, "required": ["good_paths", "bad_path"]}
        }
    ]})
}

impl Server {
    fn handle(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = id?; // no id: a notification, never answered
        let params = msg.get("params").cloned().unwrap_or(json!({}));
        Some(match method {
            "initialize" => {
                let v = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(PROTOCOL);
                ok(
                    id,
                    json!({
                        "protocolVersion": v,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "logveer", "version": env!("CARGO_PKG_VERSION")},
                        "instructions": "Logveer compares a failing run's log with logs from good runs, offline. Start with get_clues (regions to look at); diff_logs gives the full ranked list of differences."
                    }),
                )
            }
            "ping" => ok(id, json!({})),
            "tools/list" => ok(id, tools()),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let r = match name {
                    "diff_logs" => self.diff_logs(&args),
                    "get_clues" => self.get_clues(&args),
                    "find_similar_segments" => self.find_similar(&args),
                    "get_lines" => self.get_lines(&args),
                    _ => Err(format!("unknown tool {name:?}")),
                };
                match r {
                    Ok(v) => ok(
                        id,
                        json!({"content": [{"type": "text", "text": match v {
                            Value::String(t) => t,
                            other => other.to_string(),
                        }}], "isError": false}),
                    ),
                    Err(e) => ok(
                        id,
                        json!({"content": [{"type": "text", "text": e}], "isError": true}),
                    ),
                }
            }
            _ => error(id, -32601, &format!("method not found: {method}")),
        })
    }

    fn analysis(&mut self, args: &Value) -> Result<&Analysis, String> {
        let good: Vec<PathBuf> = args
            .get("good_paths")
            .and_then(Value::as_array)
            .ok_or("good_paths (array of strings) is required")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(PathBuf::from)
                    .ok_or("good_paths must be strings")
            })
            .collect::<Result<_, _>>()?;
        if good.is_empty() {
            return Err("good_paths must not be empty".into());
        }
        let bad = PathBuf::from(
            args.get("bad_path")
                .and_then(Value::as_str)
                .ok_or("bad_path is required")?,
        );
        let filter: EntryFilter = match args.get("filter") {
            None | Some(Value::Null) => EntryFilter::default(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("filter: {e}"))?,
        };
        let mut files = Vec::new();
        for p in good.iter().chain(std::iter::once(&bad)) {
            let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let len = if m.is_dir() { 0 } else { m.len() };
            files.push((p.clone(), len, m.modified().ok()));
        }
        let key: Key = (files, filter.clone());
        let hit = matches!(&self.cached, Some((k, _)) if *k == key);
        if !hit {
            let opts = AnalysisOptions {
                filter,
                ..AnalysisOptions::default()
            };
            crate::licensing::gate(&good, &bad)?;
            let a = Analysis::open_paths(&good, &bad, &opts).map_err(|e| e.to_string())?;
            self.cached = Some((key, a));
        }
        Ok(&self.cached.as_ref().unwrap().1)
    }

    fn get_clues(&mut self, args: &Value) -> Result<Value, String> {
        let (hint, fixed) = hint_and_domain(args)?;
        let lang = match args.get("lang").and_then(Value::as_str) {
            None => Lang::En,
            Some(l) => Lang::from_id(l).ok_or_else(|| format!("lang: unknown {l:?}"))?,
        };
        let d = ClueOptions::default();
        let opts = ClueOptions {
            max_regions: uint(args, "max_regions", d.max_regions).clamp(1, 20),
            budget_bytes: uint(args, "budget_bytes", d.budget_bytes).clamp(512, 65_536),
            context_lines: uint(args, "context_lines", d.context_lines).min(30),
            hint: hint.clone(),
            redact: args.get("redact").and_then(Value::as_bool) != Some(false),
            lang,
            app: args
                .get("app")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .filter(|s| !s.trim().is_empty()),
            ..d
        };
        let json_out = args.get("format").and_then(Value::as_str) == Some("json");
        let a = self.analysis(args)?;
        let domain =
            fixed.unwrap_or_else(|| a.suggest_domain().map_or(Domain::General, |(d, _)| d));
        let cfg = DiffConfig {
            hint,
            domain,
            ..DiffConfig::default()
        };
        let s = a.diff(&cfg);
        let pack = clues::build(a, &s, &opts).map_err(|e| e.to_string())?;
        if json_out {
            serde_json::to_value(&pack).map_err(|e| e.to_string())
        } else {
            Ok(Value::String(pack.markdown))
        }
    }

    fn diff_logs(&mut self, args: &Value) -> Result<Value, String> {
        let top = uint(args, "top", 20).min(200);
        let (hint, fixed) = hint_and_domain(args)?;
        let mut sc = scrub(args)?;
        let a = self.analysis(args)?;
        let domain =
            fixed.unwrap_or_else(|| a.suggest_domain().map_or(Domain::General, |(d, _)| d));
        let cfg = DiffConfig {
            hint,
            domain,
            ..DiffConfig::default()
        };
        let (s, comp) = a.diff_with_report(&cfg);
        let mut v = report::diff_report(a, &s, top, &mut sc);
        v["domain"] = json!(domain.id());
        v["comparability"] = report::comparability_json(&comp, &mut sc);
        Ok(v)
    }

    fn find_similar(&mut self, args: &Value) -> Result<Value, String> {
        let mut sc = scrub(args)?;
        let src =
            report::parse_file_label(args.get("source").and_then(Value::as_str).unwrap_or("bad"))?;
        let (s, e) = (uint(args, "start_line", 0), uint(args, "end_line", 0));
        if s == 0 || e < s {
            return Err("need 1 <= start_line <= end_line".into());
        }
        let k = uint(args, "top_k", 5).clamp(1, 50);
        let a = self.analysis(args)?;
        let rs = a.entry_at_line(src, s).map_err(|e| e.to_string())?;
        let re = a.entry_at_line(src, e).map_err(|e| e.to_string())? + 1;
        let ms = a
            .find_similar(src, (rs, re), k, false)
            .map_err(|e| e.to_string())?;
        Ok(report::segments_report(a, &ms, &mut sc))
    }

    fn get_lines(&mut self, args: &Value) -> Result<Value, String> {
        let mut sc = scrub(args)?;
        let f =
            report::parse_file_label(args.get("file").and_then(Value::as_str).unwrap_or("bad"))?;
        let start = uint(args, "start_line", 1).max(1);
        let limit = uint(args, "limit", 50).clamp(1, 500);
        let module = args
            .get("module")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let a = self.analysis(args)?;
        let e = a.entry_at_line(f, start).map_err(|e| e.to_string())?;
        let items = a
            .lines_page(f, e, limit, module.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(report::lines_report(&items, &mut sc))
    }
}

/// `hint` and `domain` arguments (`None` domain = "auto").
fn hint_and_domain(args: &Value) -> Result<(Option<ProblemHint>, Option<Domain>), String> {
    let hint: Option<ProblemHint> = match args.get("hint") {
        None | Some(Value::Null) => None,
        Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| format!("hint: {e}"))?),
    };
    let domain_arg = args
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("general");
    let fixed = if domain_arg.eq_ignore_ascii_case("auto") {
        None
    } else {
        Some(Domain::from_id(domain_arg).ok_or_else(|| format!("domain: unknown {domain_arg:?}"))?)
    };
    Ok((hint, fixed))
}

fn uint(args: &Value, k: &str, default: usize) -> usize {
    args.get(k)
        .and_then(Value::as_u64)
        .map_or(default, |v| v as usize)
}

fn scrub(args: &Value) -> Result<Scrub, String> {
    if args.get("redact").and_then(Value::as_bool) == Some(false) {
        return Ok(Scrub(None));
    }
    Redactor::new(RedactorConfig::default())
        .map(|r| Scrub(Some(r)))
        .map_err(|e| e.to_string())
}
