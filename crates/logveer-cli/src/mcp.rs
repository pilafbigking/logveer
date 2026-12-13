//! Local MCP server over stdio (newline-delimited JSON-RPC 2.0).
//!
//! Tools return small, line-numbered text with an output budget
//! (`max_bytes`, paging via `offset` / `start_line`), so an agent reads only
//! what it needs from multi-GB logs. Results are redacted by default
//! (`redact: false` turns it off), because they go to a cloud model.
//! The last two analyses (and their diffs) are cached and reused while the
//! same files and filter are asked for and unchanged on disk.

use crate::report::{self, Scrub};
use crate::tools::{self, CountArgs, DEFAULT_BUDGET};
use logveer_core::analysis::{Analysis, AnalysisOptions, EntryFilter, Input};
use logveer_core::analysis::{ComparabilityReport, FileRef};
use logveer_core::clues::{self, ClueOptions, Lang};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::domain::Domain;
use logveer_core::hint::ProblemHint;
use logveer_core::models::DiffSummary;
use logveer_core::redactor::{Redactor, RedactorConfig};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::SystemTime;

const PROTOCOL: &str = "2025-06-18";

type Key = (Vec<(PathBuf, u64, Option<SystemTime>)>, EntryFilter);

/// Differences appended to `overview`, and their byte budget.
const OVERVIEW_DIFFS: usize = 5;
const OVERVIEW_DIFF_BYTES: usize = 2000;

/// Analyses kept at once (good/bad with and without an app filter).
const CACHE: usize = 2;

struct Entry {
    key: Key,
    analysis: Analysis,
    /// (hint + domain as JSON, diff, comparability)
    diffs: Vec<(String, DiffSummary, ComparabilityReport)>,
}

#[derive(Default)]
pub struct Server {
    /// Most recently used last.
    cache: Vec<Entry>,
    /// Sends a JSON-RPC notification to the client (MCP over stdio only).
    notify: Option<Box<dyn FnMut(Value)>>,
    /// `_meta.progressToken` of the request being served, if the client sent one.
    progress_token: Option<Value>,
}

pub fn serve() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut server = Server {
        notify: Some(Box::new(|v: Value| {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{v}");
            let _ = out.flush();
        })),
        ..Server::default()
    };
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
            let mut stdout = std::io::stdout().lock();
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
                       "description": "Absolute paths of logs from runs that worked. Plain, .gz, .zip, .tar.*, bugreport .zip or a directory."},
        "bad_path": {"type": "string", "description": "Absolute path of the log from the failing run."},
        "filter": {"type": "object",
                   "description": "Keep only some processes / tags in every file (entry kept when it matches any); line numbers stay those of the original files. Use on whole-device Android logs.",
                   "properties": {
                       "apps": {"type": "array", "items": {"type": "string"}, "description": "Android packages; \"auto\" = the app started in every run (overview shows it)."},
                       "pids": {"type": "array", "items": {"type": "integer"}},
                       "tags": {"type": "array", "items": {"type": "string"}}
                   }},
        "redact": {"type": "boolean", "default": true, "description": "Mask IPs, emails, tokens, ids, user names."}
    })
}

fn budget_schema(default: usize) -> Value {
    json!({"type": "integer", "default": default, "minimum": 500, "maximum": 64000,
           "description": "Upper bound on the reply size in bytes; the reply ends with `more: ...` when cut."})
}

fn tools() -> Value {
    let hint = json!({
        "type": "object",
        "description": "Problem description and approximate time: boosts matching differences.",
        "properties": {
            "description": {"type": "string"},
            "approx_time": {"type": "string"},
            "time_window_secs": {"type": "integer"}
        }
    });
    let domain = json!({
        "type": "string",
        "enum": ["general", "android", "modem", "backend", "data", "k8s", "network", "linux", "embedded", "ci", "auto"],
        "default": "general",
        "description": "Log field: ranks its failure lines higher. auto = suggested domain (overview shows it)."
    });
    let mut overview = paths_schema();
    overview["top_tags"] = json!({"type": "integer", "default": 15, "maximum": 100});
    overview["max_bytes"] = budget_schema(DEFAULT_BUDGET);
    let mut diff = paths_schema();
    diff["hint"] = hint.clone();
    diff["domain"] = domain.clone();
    diff["offset"] = json!({"type": "integer", "default": 0, "description": "Rank to start at (from `more: offset=N`)."});
    diff["limit"] = json!({"type": "integer", "default": 15, "maximum": 200});
    diff["max_bytes"] = budget_schema(DEFAULT_BUDGET);
    let mut count = paths_schema();
    count["query"] = json!({"type": "string", "description": "Text in the message (case-insensitive; `a|b` = either). Matches message templates, so numbers and ids in the text are <*>."});
    count["template_ids"] = json!({"type": "array", "items": {"type": "integer"}, "description": "Template ids (#N from diff / count) instead of query."});
    count["lines"] = json!({"type": "integer", "default": 5, "maximum": 50, "description": "Line numbers listed per template (bad log; good log when absent from bad)."});
    count["offset"] = json!({"type": "integer", "default": 0});
    count["limit"] = json!({"type": "integer", "default": 20, "maximum": 200});
    count["max_bytes"] = budget_schema(DEFAULT_BUDGET);
    let mut clues = paths_schema();
    clues["hint"] = hint.clone();
    clues["domain"] = domain;
    clues["budget_bytes"] = json!({"type": "integer", "default": 4096, "description": "Upper bound on the Markdown size."});
    clues["max_regions"] = json!({"type": "integer", "default": 5, "maximum": 20});
    clues["context_lines"] = json!({"type": "integer", "default": 5, "maximum": 30});
    clues["lang"] = json!({"type": "string", "enum": ["en", "zh", "ja"], "default": "en"});
    clues["app"] = json!({"type": "string", "description": "Target Android app: its crashes / ANRs first; keeps every process (unlike filter.apps)."});
    clues["format"] =
        json!({"type": "string", "enum": ["markdown", "json"], "default": "markdown"});
    let mut seg = paths_schema();
    seg["source"] =
        json!({"type": "string", "default": "bad", "description": "\"bad\" or \"good:N\"."});
    seg["start_line"] = json!({"type": "integer"});
    seg["end_line"] = json!({"type": "integer"});
    seg["top_k"] = json!({"type": "integer", "default": 5});
    let mut lines = paths_schema();
    lines["file"] =
        json!({"type": "string", "default": "bad", "description": "\"bad\" or \"good:N\"."});
    lines["start_line"] = json!({"type": "integer", "default": 1});
    lines["end_line"] = json!({"type": "integer", "description": "Last line (inclusive); else up to `limit` entries."});
    lines["limit"] = json!({"type": "integer", "default": 60, "maximum": 2000, "description": "Max entries (a stack trace is one entry)."});
    lines["module"] =
        json!({"type": "string", "description": "Only entries of this tag / thread."});
    lines["max_bytes"] = budget_schema(DEFAULT_BUDGET);
    lines["format"] = json!({"type": "string", "enum": ["text", "json"], "default": "text"});
    let mut diff_logs = paths_schema();
    diff_logs["top"] = json!({"type": "integer", "default": 20});
    diff_logs["hint"] = hint;
    diff_logs["domain"] = diff["domain"].clone();
    let req = json!(["good_paths", "bad_path"]);
    let mut list = json!([
        {
            "name": "overview",
            "description": "Start here unless the logs are small (each at most 200,000 lines and 50 MB; then call get_clues and read the files yourself): sizes, time spans and kind of each log, comparability, suggested app filter and domain, top tags good vs bad, and the first page of ranked differences; its size line says whether to read the raw files yourself (small) or work from these tools (large). Indexes the files once (about 10-20 s per GB on SSD, longer on slow disks; progress is reported); later calls on the same files take about a second.",
            "inputSchema": {"type": "object", "properties": overview, "required": req}
        },
        {
            "name": "get_clues",
            "description": "A few regions of the bad log where it departs from the good logs (best first), each with line range, differing lines with context, the matching part of a good log, slowed steps and why picked; crashes / ANRs / kills first on Android. Default 5 regions, 4 KB.",
            "inputSchema": {"type": "object", "properties": clues, "required": req}
        },
        {
            "name": "diff",
            "description": "Ranked message templates that are new, missing, much more / less frequent or whose numbers drifted, one line each: rank, #template id, category, score, good/bad counts, first line (bad log, or good:N:L when missing from bad), pattern. Page 1 adds the first divergence, slower steps and order inversions. Page with offset.",
            "inputSchema": {"type": "object", "properties": diff, "required": req}
        },
        {
            "name": "count",
            "description": "Instant grep over message templates of both sides (no file scan): which templates contain the text, how often each occurs per good file vs the bad file, and their first line numbers. Use it to check a hypothesis (is this message missing / repeated / new in bad?) instead of grepping the raw files.",
            "inputSchema": {"type": "object", "properties": count, "required": ["good_paths", "bad_path"]}
        },
        {
            "name": "get_lines",
            "description": "Read raw lines of one file by line range (numbered; stack traces kept whole), within max_bytes. Read only the ranges you need.",
            "inputSchema": {"type": "object", "properties": lines, "required": req}
        },
        {
            "name": "find_similar_segments",
            "description": "Given a line range in one log, find the most similar regions in the other logs (tolerates interleaving and different lengths). Use it to find the same flow in a good log, then get_lines on both.",
            "inputSchema": {"type": "object", "properties": seg, "required": ["good_paths", "bad_path", "start_line", "end_line"]}
        },
        {
            "name": "diff_logs",
            "description": "Older JSON form of diff (top N items with text samples). Prefer diff.",
            "inputSchema": {"type": "object", "properties": diff_logs, "required": req}
        }
    ]);
    // Every tool only reads local files: say so, so clients (Codex, Claude, ...)
    // need not ask the user before each call.
    for t in list.as_array_mut().into_iter().flatten() {
        t["annotations"] = json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        });
    }
    json!({ "tools": list })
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
                        "instructions": "Logveer compares a failing run's log with logs from good runs, offline, and keeps the index in memory. Order: overview -> get_clues or diff -> count to test a hypothesis -> get_lines for the few ranges you need. Do not grep or print multi-GB files yourself."
                    }),
                )
            }
            "ping" => ok(id, json!({})),
            "tools/list" => ok(id, tools()),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                self.progress_token = params
                    .get("_meta")
                    .and_then(|m| m.get("progressToken"))
                    .cloned();
                let res = self.call(name, &args);
                self.progress_token = None;
                match res {
                    Ok(t) => ok(
                        id,
                        json!({"content": [{"type": "text", "text": t}], "isError": false}),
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

    /// Runs one tool; the reply text. Shared by MCP and `logveer call`.
    pub fn call(&mut self, name: &str, args: &Value) -> Result<String, String> {
        let r = match name {
            "overview" => self.overview(args),
            "diff" => self.diff_page(args),
            "count" | "count_templates" => self.count(args),
            "diff_logs" => self.diff_logs(args),
            "get_clues" | "clues" => self.get_clues(args),
            "find_similar_segments" => self.find_similar(args),
            "get_lines" | "lines" => self.get_lines(args),
            _ => Err(format!("unknown tool {name:?}")),
        }?;
        Ok(match r {
            Value::String(t) => t,
            other => other.to_string(),
        })
    }

    fn entry(&mut self, args: &Value) -> Result<&mut Entry, String> {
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
        let at = match self.cache.iter().position(|e| e.key == key) {
            Some(i) => i,
            None => {
                let opts = AnalysisOptions {
                    filter,
                    ..AnalysisOptions::default()
                };
                let analysis = self.open(&good, &bad, &opts)?;
                if self.cache.len() >= CACHE {
                    self.cache.remove(0);
                }
                self.cache.push(Entry {
                    key,
                    analysis,
                    diffs: Vec::new(),
                });
                self.cache.len() - 1
            }
        };
        let e = self.cache.remove(at);
        self.cache.push(e);
        Ok(self.cache.last_mut().expect("just pushed"))
    }

    /// Opens and indexes the logs; with a progress token, reports how far
    /// indexing is (`notifications/progress`, 0-100) while it runs.
    fn open(
        &mut self,
        good: &[PathBuf],
        bad: &std::path::Path,
        opts: &AnalysisOptions,
    ) -> Result<Analysis, String> {
        let (Some(token), Some(notify)) = (self.progress_token.clone(), self.notify.as_mut())
        else {
            return Analysis::open_paths(good, bad, opts).map_err(|e| e.to_string());
        };
        let mut send = |pct: u64, msg: &str| {
            notify(json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progressToken": token, "progress": pct, "total": 100, "message": msg}
            }))
        };
        let staged = Analysis::start(
            good.iter().cloned().map(Input::Path).collect(),
            Input::Path(bad.to_path_buf()),
            opts,
        )
        .map_err(|e| e.to_string())?;
        send(0, "lines readable; indexing");
        let mut last = 0;
        while !staged.is_ready() {
            let (done, total) = staged.progress();
            let pct = (done * 100).checked_div(total).unwrap_or(0).min(99);
            if pct >= last + 5 {
                send(pct, "indexing");
                last = pct;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let a = staged.wait().map_err(|e| e.to_string())?;
        send(100, "indexed");
        Ok(a)
    }

    fn analysis(&mut self, args: &Value) -> Result<&Analysis, String> {
        Ok(&self.entry(args)?.analysis)
    }

    /// Diff for the args' hint and domain, cached per analysis.
    fn diff_of(
        &mut self,
        args: &Value,
    ) -> Result<(&Analysis, &DiffSummary, &ComparabilityReport, Domain), String> {
        let (hint, fixed) = hint_and_domain(args)?;
        let e = self.entry(args)?;
        let domain = fixed.unwrap_or_else(|| {
            e.analysis
                .suggest_domain()
                .map_or(Domain::General, |(d, _)| d)
        });
        let k = serde_json::to_string(&(&hint, domain.id())).unwrap_or_default();
        let i = match e.diffs.iter().position(|d| d.0 == k) {
            Some(i) => i,
            None => {
                let cfg = DiffConfig {
                    hint,
                    domain,
                    ..DiffConfig::default()
                };
                let (s, c) = e.analysis.diff_with_report(&cfg);
                if e.diffs.len() >= 4 {
                    e.diffs.remove(0);
                }
                e.diffs.push((k, s, c));
                e.diffs.len() - 1
            }
        };
        let d = &e.diffs[i];
        Ok((&e.analysis, &d.1, &d.2, domain))
    }

    fn overview(&mut self, args: &Value) -> Result<Value, String> {
        let mut sc = scrub(args)?;
        let top = uint(args, "top_tags", 15).min(100);
        let budget = uint(args, "max_bytes", DEFAULT_BUDGET);
        let a = self.analysis(args)?;
        let mut t = tools::overview(a, &mut sc, top, budget);
        // Page 1 of the diff too, so the next call can already be targeted.
        let (a, s, _, _) = self.diff_of(args)?;
        t.push('\n');
        t.push_str(&tools::diff_page(
            a,
            s,
            0,
            OVERVIEW_DIFFS,
            OVERVIEW_DIFF_BYTES,
            &mut sc,
        ));
        t.push_str("\n(next: get_clues with the problem description, or diff offset=");
        t.push_str(&OVERVIEW_DIFFS.to_string());
        t.push_str(" for more)\n");
        Ok(Value::String(t))
    }

    fn diff_page(&mut self, args: &Value) -> Result<Value, String> {
        let mut sc = scrub(args)?;
        let offset = uint(args, "offset", 0);
        let limit = uint(args, "limit", 15).clamp(1, 200);
        let budget = uint(args, "max_bytes", DEFAULT_BUDGET);
        let (a, s, _, _) = self.diff_of(args)?;
        Ok(Value::String(tools::diff_page(
            a, s, offset, limit, budget, &mut sc,
        )))
    }

    fn count(&mut self, args: &Value) -> Result<Value, String> {
        let mut sc = scrub(args)?;
        let c = CountArgs {
            query: args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            ids: args
                .get("template_ids")
                .and_then(Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(Value::as_u64)
                        .map(|x| x as u32)
                        .collect()
                })
                .unwrap_or_default(),
            lines: uint(args, "lines", 5).min(50),
            offset: uint(args, "offset", 0),
            limit: uint(args, "limit", 20).clamp(1, 200),
            budget: uint(args, "max_bytes", DEFAULT_BUDGET),
        };
        let a = self.analysis(args)?;
        tools::count(a, &c, &mut sc).map(Value::String)
    }

    fn get_clues(&mut self, args: &Value) -> Result<Value, String> {
        let (hint, _) = hint_and_domain(args)?;
        let lang = match args.get("lang").and_then(Value::as_str) {
            None => Lang::En,
            Some(l) => Lang::from_id(l).ok_or_else(|| format!("lang: unknown {l:?}"))?,
        };
        let d = ClueOptions::default();
        let opts = ClueOptions {
            max_regions: uint(args, "max_regions", d.max_regions).clamp(1, 20),
            budget_bytes: uint(args, "budget_bytes", d.budget_bytes).clamp(512, 65_536),
            context_lines: uint(args, "context_lines", d.context_lines).min(30),
            hint,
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
        let (a, s, _, _) = self.diff_of(args)?;
        let pack = clues::build(a, s, &opts).map_err(|e| e.to_string())?;
        if json_out {
            serde_json::to_value(&pack).map_err(|e| e.to_string())
        } else {
            Ok(Value::String(pack.markdown))
        }
    }

    fn diff_logs(&mut self, args: &Value) -> Result<Value, String> {
        let top = uint(args, "top", 20).min(200);
        let mut sc = scrub(args)?;
        let (a, s, comp, domain) = self.diff_of(args)?;
        let mut v = report::diff_report(a, s, top, &mut sc);
        v["domain"] = json!(domain.id());
        v["comparability"] = report::comparability_json(comp, &mut sc);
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
        let f: FileRef =
            report::parse_file_label(args.get("file").and_then(Value::as_str).unwrap_or("bad"))?;
        let start = uint(args, "start_line", 1).max(1);
        let end = args
            .get("end_line")
            .and_then(Value::as_u64)
            .map(|v| v as usize);
        let limit = match end {
            Some(e) if e >= start => uint(args, "limit", e - start + 1),
            _ => uint(args, "limit", 60),
        }
        .clamp(1, 2000);
        let module = args
            .get("module")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let json_out = args.get("format").and_then(Value::as_str) == Some("json");
        let budget = uint(args, "max_bytes", DEFAULT_BUDGET);
        let a = self.analysis(args)?;
        if json_out {
            let e = a.entry_at_line(f, start).map_err(|e| e.to_string())?;
            let items = a
                .lines_page(f, e, limit.min(500), module.as_deref())
                .map_err(|e| e.to_string())?;
            return Ok(report::lines_report(&items, &mut sc));
        }
        tools::lines(a, f, start, end, limit, module.as_deref(), budget, &mut sc).map(Value::String)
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
