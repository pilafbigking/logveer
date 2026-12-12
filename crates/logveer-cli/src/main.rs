//! `logveer` command line and local MCP server (SPEC.md §4).

mod daemon;
mod html;
mod mcp;
mod report;
mod tools;

use logveer_core::analysis::{Analysis, AnalysisOptions, EntryFilter, FileRef, Input};
use logveer_core::clues::{self, ClueOptions, Lang};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::domain::Domain;
use logveer_core::hint::ProblemHint;
use logveer_core::line_index::LineIndex;
use logveer_core::redactor::{Redactor, RedactorConfig};
use logveer_core::synth::{SynthSpec, generate};
use report::{Scrub, file_label, first_line};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
logveer — compare a bad log against good baselines

USAGE:
  logveer diff --good <FILE> [--good <FILE>...] --bad <FILE> [--top N] [--mute ID,..] [--hint TEXT] [--hint-time TIME] [--hint-window SECS] [--domain D] [--json [--all-lines]]
  logveer clues --good <FILE>... --bad <FILE> [--hint TEXT] [--time TIME] [--budget BYTES] [--regions N] [--context N] [--app PKG|auto] [--lang en|zh|ja] [--no-redact] [--json] [--out FILE]
  logveer export --good <FILE>... --bad <FILE> (--html <OUT> | --md <OUT> | --txt <OUT>) [--top N] [--mute ID,..] [--no-redact]
  logveer segments --good <FILE>... --bad <FILE> --source bad|good:N --lines START:END [--top K] [--include-self] [--json]
  logveer lines --good <FILE>... --bad <FILE> --file bad|good:N --from LINE [--limit N] [--module M]
  logveer view <FILE> [--from LINE] [--limit N]   (raw lines at once, no analysis)
  logveer overview --good <FILE>... --bad <FILE> [--max-bytes N]
  logveer page --good <FILE>... --bad <FILE> [--offset N] [--limit N] [--hint TEXT] [--domain D] [--max-bytes N]
  logveer count --good <FILE>... --bad <FILE> --query 'TEXT|TEXT' [--lines N] [--offset N] [--limit N]
  logveer call <TOOL> '<JSON arguments>'   (any MCP tool once, same reply text)
  logveer redact [FILE|-] [--map]
  logveer sample --out <DIR> [--size-mb N] [--seed N]
  logveer mcp            (MCP server on stdio, for Claude Code / Cursor)

Logveer is open source (Apache-2.0): no limits on file size, count or features.

--domain D (diff, export): where the logs come from, to rank that field's failure
  lines higher and its routine chatter lower. One of: general (default), android,
  modem, backend, data, k8s, network, linux, embedded, ci; or auto (use the
  suggested domain, if any).

diff, segments and lines also take a filter, applied to every file before comparing:
  --app NAME   keep an Android app's processes (pids found per file from
               \"Start proc <pid>:NAME\"; record from before the app starts).
               --app auto picks the app started and shown in every run.
  --pid N      keep a process id        --tag T   keep a tag / module
Each may repeat or take a comma list; an entry is kept when it matches any.
Use it on whole-device logs (full adb logcat): background noise from other
apps otherwise dominates the result.

overview, page, count: the agent-oriented views of `logveer mcp` (small,
  line-numbered, redacted unless --no-redact, cut at --max-bytes, default 4000,
  with a `more: ...` line to page on). They take --app/--pid/--tag as a filter.
  On macOS and Linux these, clues and call share one index: the first run
  starts a background `logveer` that keeps the last two analyses and exits
  after 15 idle minutes, so later runs on the same files answer in about a
  second. LOGVEER_NO_DAEMON=1 runs everything in this process instead.

clues: a few regions of the bad log where it differs, with the lines around
  them and the most similar part of a good log, as a Markdown prompt to paste
  into an AI chat (default 5 regions, at most 4096 bytes, redacted). --json
  gives the same as structured data (region line ranges for scripts).
  --time is the approximate time of the problem (\"14:03\", \"+90s\").
  Crashes, ANRs, kills and restarts of the bad log are listed first, the
  target app's on top. --app PKG names the target app (here it does not
  filter entries); without it (or with --app auto) the app is taken from
  the description, else the latest crash / ANR, else the last foreground app.

--progress (diff, export, segments, lines): print to stderr when the files'
lines are readable and how far the analysis is.

Files may be plain text, .gz, .zip, .tar, .tar.gz/.tgz, or a directory.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("diff") => cmd_diff(&args[1..]),
        Some("export") => cmd_export(&args[1..]),
        Some("clues") => cmd_clues(&args[1..]),
        Some("segments") => cmd_segments(&args[1..]),
        Some("lines") => cmd_lines(&args[1..]),
        Some("view") => cmd_view(&args[1..]),
        Some("redact") => cmd_redact(&args[1..]),
        Some("sample") => cmd_sample(&args[1..]),
        Some("mcp") => mcp::serve().map_err(|e| e.to_string()),
        Some("overview") => cmd_tool("overview", &args[1..]),
        Some("page") => cmd_tool("diff", &args[1..]),
        Some("count") => cmd_tool("count", &args[1..]),
        Some("call") => cmd_call(&args[1..]),
        Some("__daemon") => daemon::serve(),
        Some("-V" | "--version" | "version") => {
            println!("logveer {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("-h" | "--help" | "help") | None => {
            println!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

/// Minimal flag parser: `--name value`, repeated flags, bare flags, positionals.
struct Args {
    pairs: Vec<(String, Option<String>)>,
    positional: Vec<String>,
}

const BARE: &[&str] = &[
    "--json",
    "--map",
    "--no-redact",
    "--include-self",
    "--all-lines",
    "--progress",
    "--low-memory",
    "--request-code",
    "--remove",
];

impl Args {
    fn parse(a: &[String]) -> Result<Self, String> {
        let mut pairs = Vec::new();
        let mut positional = Vec::new();
        let mut i = 0;
        while i < a.len() {
            let k = &a[i];
            if k.starts_with("--") {
                if BARE.contains(&k.as_str()) {
                    pairs.push((k.clone(), None));
                } else {
                    let v = a.get(i + 1).ok_or(format!("{k} needs a value"))?;
                    pairs.push((k.clone(), Some(v.clone())));
                    i += 1;
                }
            } else {
                positional.push(k.clone());
            }
            i += 1;
        }
        Ok(Self { pairs, positional })
    }
    fn all(&self, k: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(n, _)| n == k)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }
    fn one(&self, k: &str) -> Option<String> {
        self.all(k).pop()
    }
    fn req(&self, k: &str) -> Result<String, String> {
        self.one(k).ok_or(format!("missing {k}"))
    }
    fn flag(&self, k: &str) -> bool {
        self.pairs.iter().any(|(n, _)| n == k)
    }
    fn num(&self, k: &str, default: usize) -> Result<usize, String> {
        self.one(k).map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("{k}: not a number"))
        })
    }
}

fn list(a: &Args, k: &str) -> Vec<String> {
    a.all(k)
        .iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn filter(a: &Args) -> Result<EntryFilter, String> {
    Ok(EntryFilter {
        apps: list(a, "--app"),
        pids: list(a, "--pid")
            .iter()
            .map(|s| s.parse().map_err(|_| format!("--pid: bad pid {s:?}")))
            .collect::<Result<_, _>>()?,
        tags: list(a, "--tag"),
    })
}

fn decoders_from_args(a: &Args) -> Result<Vec<logveer_core::decoder::DecoderRule>, String> {
    let mut rules = Vec::new();
    for spec in a.all("--decoder") {
        rules.push(logveer_core::decoder::parse_cli_decoder(&spec).map_err(|e| e.to_string())?);
    }
    rules.extend(logveer_core::decoder::load_decoder_rules());
    Ok(rules)
}

fn open(a: &Args) -> Result<Analysis, String> {
    open_with(a, true)
}

/// `filter_apps`: `--app` filters entries (diff and the others); `clues`
/// takes it as the target app instead and keeps every process.
fn open_with(a: &Args, filter_apps: bool) -> Result<Analysis, String> {
    let good: Vec<PathBuf> = a.all("--good").into_iter().map(PathBuf::from).collect();
    if good.is_empty() {
        return Err("give at least one --good file".into());
    }
    let bad = PathBuf::from(a.req("--bad")?);
    let mut opts = AnalysisOptions {
        filter: {
            let mut f = filter(a)?;
            if !filter_apps {
                f.apps.clear();
            }
            f
        },
        decoders: decoders_from_args(a)?,
        profile: a.one("--profile"),
        ..AnalysisOptions::default()
    };
    opts.index.low_memory = a.flag("--low-memory");
    if !a.flag("--progress") {
        return Analysis::open_paths(&good, &bad, &opts).map_err(|e| e.to_string());
    }
    let t = std::time::Instant::now();
    let s = Analysis::start(
        good.into_iter().map(Input::Path).collect(),
        Input::Path(bad),
        &opts,
    )
    .map_err(|e| e.to_string())?;
    let lines: usize = (0..s.n_good())
        .map(FileRef::Good)
        .chain([FileRef::Bad])
        .map(|r| s.lines(r).map_or(0, |l| l.line_count()))
        .sum();
    eprintln!("lines ready: {lines} lines in {} ms", s.lines_ms());
    let mut last = u64::MAX;
    while !s.is_ready() {
        let (done, total) = s.progress();
        let pct = (done * 100).checked_div(total).unwrap_or(100);
        if pct / 10 != last / 10 {
            eprintln!("indexing: {pct}%");
            last = pct;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let an = s.wait().map_err(|e| e.to_string())?;
    eprintln!("analysis ready: {} ms", t.elapsed().as_millis());
    Ok(an)
}

/// MCP tool arguments from CLI flags.
fn tool_args(a: &Args) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let good = a.all("--good");
    if good.is_empty() {
        return Err("give at least one --good file".into());
    }
    let f = filter(a)?;
    let mut v = json!({
        "good_paths": good.iter().map(|p| abs_path(p)).collect::<Vec<_>>(),
        "bad_path": abs_path(&a.req("--bad")?),
        "redact": !a.flag("--no-redact"),
    });
    if !f.is_empty() {
        v["filter"] = serde_json::to_value(&f).map_err(|e| e.to_string())?;
    }
    for (flag, key) in [
        ("--offset", "offset"),
        ("--limit", "limit"),
        ("--lines", "lines"),
        ("--max-bytes", "max_bytes"),
        ("--top-tags", "top_tags"),
    ] {
        if a.one(flag).is_some() {
            v[key] = json!(a.num(flag, 0)?);
        }
    }
    if let Some(q) = a.one("--query") {
        v["query"] = json!(q);
    }
    if let Some(d) = a.one("--domain") {
        v["domain"] = json!(d);
    }
    if let Some(h) = a.one("--hint") {
        v["hint"] = json!({"description": h});
    }
    Ok(v)
}

fn abs_path(p: &str) -> String {
    std::path::absolute(p).map_or_else(|_| p.to_owned(), |x| x.display().to_string())
}

fn cmd_tool(name: &str, args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let v = tool_args(&a)?;
    print!("{}", daemon::call(name, &v)?);
    Ok(())
}

fn cmd_call(args: &[String]) -> Result<(), String> {
    let name = args.first().ok_or("give a tool name")?;
    let v: serde_json::Value = match args.get(1) {
        Some(j) => serde_json::from_str(j).map_err(|e| format!("arguments: {e}"))?,
        None => serde_json::json!({}),
    };
    let t = daemon::call(name, &v)?;
    println!("{}", t.trim_end());
    Ok(())
}

fn cmd_view(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let path = PathBuf::from(a.positional.first().ok_or("give a FILE")?);
    let decoders = decoders_from_args(&a)?;
    let t = std::time::Instant::now();
    let prep = logveer_core::bundle::prepare_path_with_decoders(&path, &decoders)
        .map_err(|e| e.to_string())?;
    let ix = LineIndex::from_prepared(&prep).map_err(|e| e.to_string())?;
    eprintln!(
        "{}: {} lines, {} bytes, indexed in {} ms",
        ix.path(),
        ix.line_count(),
        ix.size_bytes(),
        t.elapsed().as_millis()
    );
    let from = a.num("--from", 1)?;
    if ix.line_count() == 0 {
        return Ok(());
    }
    for (k, l) in ix
        .read_lines(from, a.num("--limit", 50)?)
        .map_err(|e| e.to_string())?
        .iter()
        .enumerate()
    {
        println!("{:>8}  {}", from + k, l);
    }
    Ok(())
}

/// `--all-lines`: every bad-file line of each reported template, for
/// line-level scoring. Multi-line entries (stack traces) contribute all their
/// lines when the file is unfiltered; filtered files keep only first lines,
/// since the next kept entry may be far away.
fn add_all_bad_lines(an: &Analysis, v: &mut serde_json::Value) {
    let bad = an.bad();
    let whole = an.filter_stats().is_empty();
    let n = bad.entry_raw_line_no.len();
    let Some(items) = v["items"].as_array_mut() else {
        return;
    };
    for it in items {
        let Some(t) = it["template_id"].as_u64() else {
            continue;
        };
        let mut lines = Vec::new();
        let mut push_entry = |e: usize| {
            let first = bad.entry_raw_line_no[e] as usize;
            let end = if !whole {
                first
            } else if e + 1 < n {
                bad.entry_raw_line_no[e + 1] as usize - 1
            } else {
                bad.meta.total_raw_lines.max(first)
            };
            lines.extend(first..=end);
        };
        if bad.meta.low_memory {
            let want = t as u32;
            for (e, &tid) in bad.entry_templates.iter().enumerate() {
                if tid == want {
                    push_entry(e);
                }
            }
        } else {
            for &e in bad.template_index.get(&(t as u32)).into_iter().flatten() {
                push_entry(e as usize);
            }
        }
        it["bad_lines"] = serde_json::json!(lines);
    }
}

/// One line on comparability; reasons and skipped files when it matters.
fn print_comparability(c: &logveer_core::analysis::ComparabilityReport) {
    use logveer_core::analysis::{CompareMode, Verdict};
    let verdict = match c.verdict {
        Verdict::Comparable => "comparable",
        Verdict::Partial => "partially comparable",
        Verdict::NotComparable => "NOT comparable",
    };
    let mode = match c.mode {
        CompareMode::Pairwise => "whole-file diff",
        CompareMode::PerStream => "per-stream diff",
        CompareMode::SingleFile => {
            "SINGLE-FILE mode: the bad log ranked on its own, not a comparison"
        }
    };
    println!("  inputs: {verdict} ({mode})");
    if c.verdict != Verdict::Comparable || c.mode == CompareMode::PerStream {
        for r in &c.reasons {
            println!("    - {}", r.text);
        }
    }
    for st in c.streams.iter().take(12) {
        let good: Vec<&str> = st
            .good_members
            .iter()
            .map(|g| g.rel_path.as_str())
            .collect();
        let v = st
            .verdict
            .map_or("unpaired".to_owned(), |v| format!("{v:?}").to_lowercase());
        println!(
            "    stream [{v}] {} <-> {} ({} items)",
            st.bad_members.join(", "),
            if good.is_empty() {
                "-".to_owned()
            } else {
                good.join(", ")
            },
            st.items
        );
    }
    if !c.skipped.is_empty() {
        println!("  skipped (not logs): {}", c.skipped.len());
        for s in c.skipped.iter().take(8) {
            println!("    - {}:{} ({})", s.side, s.rel_path, s.reason);
        }
    }
}

fn print_json(v: &serde_json::Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(v).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn diff_config(a: &Args) -> Result<DiffConfig, String> {
    let mut cfg = DiffConfig::default();
    if let Some(m) = a.one("--mute") {
        cfg.muted_templates = m
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.trim()
                    .parse()
                    .map_err(|_| format!("--mute: bad id {s:?}"))
            })
            .collect::<Result<_, _>>()?;
    }
    let desc = a.one("--hint").unwrap_or_default();
    let approx_time = a
        .one("--hint-time")
        .or_else(|| a.one("--time"))
        .unwrap_or_default();
    let time_window_secs = a
        .one("--hint-window")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "--hint-window: not a number".to_owned())
        })
        .transpose()?;
    if !desc.trim().is_empty() || !approx_time.trim().is_empty() {
        cfg.hint = Some(ProblemHint {
            description: desc,
            approx_time,
            time_window_secs,
        });
    }
    if let Some(d) = a.one("--domain")
        && !d.eq_ignore_ascii_case("auto")
    {
        cfg.domain = Domain::from_id(&d).ok_or_else(|| {
            let ids: Vec<&str> = Domain::ALL.iter().map(|d| d.id()).collect();
            format!("--domain: unknown {d:?}; one of {} or auto", ids.join(", "))
        })?;
    }
    Ok(cfg)
}

/// `--domain auto`: take the suggested domain once the files are open.
fn resolve_auto_domain(a: &Args, an: &Analysis, cfg: &mut DiffConfig) {
    if a.one("--domain")
        .is_some_and(|d| d.eq_ignore_ascii_case("auto"))
    {
        cfg.domain = an.suggest_domain().map_or(Domain::General, |(d, _)| d);
    }
}

/// Report export (`--html`, `--md` or `--txt`); redacted unless `--no-redact`.
fn cmd_export(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let html_out = a.one("--html");
    let md_out = a.one("--md");
    let txt_out = a.one("--txt");
    let (kind, out_str) = if let Some(p) = html_out {
        ("html", p)
    } else if let Some(p) = md_out {
        ("md", p)
    } else if let Some(p) = txt_out {
        ("txt", p)
    } else {
        return Err("missing --html, --md, or --txt".into());
    };
    let out = PathBuf::from(&out_str);
    let mut cfg = diff_config(&a)?;
    let an = open(&a)?;
    resolve_auto_domain(&a, &an, &mut cfg);
    let s = an.diff(&cfg);
    let top = a.num("--top", 30)?;
    let mut sc = if a.flag("--no-redact") {
        Scrub(None)
    } else {
        Scrub(Some(
            Redactor::new(RedactorConfig::default()).map_err(|e| e.to_string())?,
        ))
    };
    let body = match kind {
        "html" => html::render(&an, &s, top, &mut sc)?,
        "md" => {
            let mut buf = String::new();
            use std::fmt::Write as _;
            let _ = writeln!(buf, "# Logveer Diff Report\n");
            let _ = writeln!(
                buf,
                "- Baselines: {} | Templates: {} | Differences: {} | Elapsed: {} ms",
                an.n_good(),
                s.total_templates,
                s.items.len(),
                s.elapsed_ms
            );
            if let Some(div) = s.first_divergence_bad_entry {
                let line = an.bad().line_no(div);
                let txt = sc.s(&first_line(an.bad(), div));
                let _ = writeln!(buf, "- First divergence: bad L{line} `{txt}`");
            }
            let _ = writeln!(
                buf,
                "\n| # | Category | Severity | Good/Bad | Line | Pattern |"
            );
            let _ = writeln!(buf, "| ---: | :--- | ---: | ---: | :--- | :--- |");
            for (i, it) in s.items.iter().take(top).enumerate() {
                let t = &it.template;
                let line = t
                    .first_bad_entry
                    .map_or("-".to_owned(), |e| format!("L{}", an.bad().line_no(e)));
                let pat = sc.s(&report::truncate(&t.pattern)).replace('|', "\\|");
                let _ = writeln!(
                    buf,
                    "| {} | {:?} | {:.1} | {}/{} | {} | `{}` |",
                    i + 1,
                    it.category,
                    it.severity_score,
                    t.good_count,
                    t.bad_count,
                    line,
                    pat
                );
            }
            buf
        }
        _ => {
            let mut buf = String::new();
            use std::fmt::Write as _;
            let _ = writeln!(
                buf,
                "Logveer Diff Report ({} good vs bad, {} templates, {} differences, {} ms)",
                an.n_good(),
                s.total_templates,
                s.items.len(),
                s.elapsed_ms
            );
            if let Some(div) = s.first_divergence_bad_entry {
                let line = an.bad().line_no(div);
                let txt = sc.s(&first_line(an.bad(), div));
                let _ = writeln!(buf, "First divergence: bad L{line}: {txt}");
            }
            for (i, it) in s.items.iter().take(top).enumerate() {
                let t = &it.template;
                let line = t
                    .first_bad_entry
                    .map_or("-".to_owned(), |e| format!("L{}", an.bad().line_no(e)));
                let pat = sc.s(&report::truncate(&t.pattern));
                let _ = writeln!(
                    buf,
                    "{}. [{:?}] {:.1} | {}/{} | {} | {}",
                    i + 1,
                    it.category,
                    it.severity_score,
                    t.good_count,
                    t.bad_count,
                    line,
                    pat
                );
            }
            buf
        }
    };
    std::fs::write(&out, &body).map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "wrote {} ({} KB, {} differences{})",
        out.display(),
        body.len().div_ceil(1024),
        s.items.len(),
        if sc.0.is_some() {
            ", redacted"
        } else {
            ", NOT redacted"
        }
    );
    Ok(())
}

/// Clue pack for an AI prompt: Markdown, or `--json`.
/// `clues` with only the flags the MCP tool takes: through the shared index.
fn clues_via_daemon(a: &Args) -> Result<Option<String>, String> {
    const SIMPLE: &[&str] = &[
        "--good",
        "--bad",
        "--hint",
        "--app",
        "--regions",
        "--budget",
        "--context",
        "--lang",
        "--no-redact",
        "--domain",
        "--out",
    ];
    if a.pairs.iter().any(|(k, _)| !SIMPLE.contains(&k.as_str()))
        || !a.positional.is_empty()
        || !logveer_core::decoder::load_decoder_rules().is_empty()
    {
        return Ok(None);
    }
    let mut v = serde_json::json!({
        "good_paths": a.all("--good").iter().map(|p| abs_path(p)).collect::<Vec<_>>(),
        "bad_path": abs_path(&a.req("--bad")?),
        "redact": !a.flag("--no-redact"),
    });
    for (flag, key) in [
        ("--regions", "max_regions"),
        ("--budget", "budget_bytes"),
        ("--context", "context_lines"),
    ] {
        if a.one(flag).is_some() {
            v[key] = serde_json::json!(a.num(flag, 0)?);
        }
    }
    for (flag, key) in [("--app", "app"), ("--lang", "lang"), ("--domain", "domain")] {
        if let Some(x) = a.one(flag) {
            v[key] = serde_json::json!(x);
        }
    }
    if let Some(h) = a.one("--hint").filter(|h| !h.trim().is_empty()) {
        v["hint"] = serde_json::json!({"description": h});
    }
    daemon::call("get_clues", &v).map(Some)
}

fn cmd_clues(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    if let Some(body) = clues_via_daemon(&a)? {
        return match a.one("--out") {
            Some(out) => {
                std::fs::write(&out, &body).map_err(|e| format!("{out}: {e}"))?;
                eprintln!("wrote {out}: {} bytes of Markdown", body.len());
                Ok(())
            }
            None => {
                print!("{body}");
                Ok(())
            }
        };
    }
    let mut cfg = diff_config(&a)?;
    let lang = match a.one("--lang") {
        None => Lang::En,
        Some(l) => Lang::from_id(&l).ok_or(format!("--lang: unknown {l:?}; en, zh or ja"))?,
    };
    let defaults = ClueOptions::default();
    let opts = ClueOptions {
        max_regions: a.num("--regions", defaults.max_regions)?.max(1),
        budget_bytes: a.num("--budget", defaults.budget_bytes)?,
        context_lines: a.num("--context", defaults.context_lines)?,
        hint: cfg.hint.clone(),
        redact: !a.flag("--no-redact"),
        lang,
        app: a.one("--app"),
        ..defaults
    };
    let an = open_with(&a, false)?;
    resolve_auto_domain(&a, &an, &mut cfg);
    let s = an.diff(&cfg);
    let pack = clues::build(&an, &s, &opts).map_err(|e| e.to_string())?;
    let body = if a.flag("--json") {
        serde_json::to_string_pretty(&pack).map_err(|e| e.to_string())? + "\n"
    } else {
        pack.markdown.clone()
    };
    match a.one("--out") {
        Some(out) => {
            std::fs::write(&out, &body).map_err(|e| format!("{out}: {e}"))?;
            eprintln!(
                "wrote {out}: {} region(s), {} bytes of Markdown{}",
                pack.regions.len(),
                pack.markdown_bytes,
                if pack.redacted {
                    ", redacted"
                } else {
                    ", NOT redacted"
                }
            );
        }
        None => print!("{body}"),
    }
    Ok(())
}

fn cmd_diff(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let top = a.num("--top", 20)?;
    let mut cfg = diff_config(&a)?;
    let an = open(&a)?;
    resolve_auto_domain(&a, &an, &mut cfg);
    let (s, comp) = an.diff_with_report(&cfg);
    let mut sc = Scrub(None);
    if a.flag("--json") {
        let mut v = report::diff_report(&an, &s, top, &mut sc);
        v["domain"] = serde_json::json!(cfg.domain.id());
        v["comparability"] = report::comparability_json(&comp, &mut sc);
        if a.flag("--all-lines") {
            add_all_bad_lines(&an, &mut v);
        }
        return print_json(&v);
    }

    let bad = an.bad();
    println!(
        "{} good file(s) vs bad: {} entries, {} templates, {} ms",
        an.n_good(),
        bad.meta.total_entries,
        s.total_templates,
        s.elapsed_ms
    );
    if let Some(app) = an.guessed_app() {
        println!("  --app auto: {app}");
    }
    print_comparability(&comp);
    if cfg.domain != Domain::General {
        println!("  domain: {}", cfg.domain.id());
    } else if let Some((d, n)) = an.suggest_domain() {
        println!(
            "  looks like {} logs ({n} typical templates): try --domain {}",
            d.id(),
            d.id()
        );
    }
    for (i, f) in an.filter_stats().iter().enumerate() {
        let label = if i < an.n_good() {
            format!("good:{i}")
        } else {
            "bad".into()
        };
        println!(
            "  filter {label}: kept {} of {} entries, pids {:?}",
            f.kept_entries, f.total_entries, f.pids
        );
    }
    if let Some(app) = an.suggest_app().ok().flatten() {
        println!(
            "\nHint: {app} is started in every run. On whole-device logs, compare only it:\n  add --app {app}  (or --app auto)"
        );
    }
    match s.first_divergence_bad_entry {
        Some(e) => println!(
            "\nFirst divergence: bad line {}\n  {}",
            bad.entry_raw_line_no[e],
            first_line(bad, e)
        ),
        None => println!("\nNo divergence found."),
    }
    if !s.order_anomalies.is_empty() {
        println!("\nOrder inversions ({} total):", s.order_anomalies.len());
        for o in s.order_anomalies.iter().take(top) {
            println!(
                "  bad lines {}-{} (good {}x reversed, bad {}x)\n      {}\n   -> {}",
                bad.entry_raw_line_no[o.bad_entry_pair.0],
                bad.entry_raw_line_no[o.bad_entry_pair.1],
                o.good_count,
                o.bad_count,
                report::truncate(&o.from_pattern),
                report::truncate(&o.to_pattern)
            );
        }
    }
    if !s.member_pairs.is_empty() {
        println!("\nPaired bundle members ({}):", s.member_pairs.len());
        for p in s.member_pairs.iter().take(12) {
            println!(
                "  good:{}:{} <-> {} (score {:.2}, {})",
                p.good_file_idx, p.good_member, p.bad_member, p.score, p.reason
            );
        }
    }
    if !s.items.is_empty() {
        println!(
            "\nDifferences ({} total, top {}):",
            s.items.len(),
            top.min(s.items.len())
        );
        println!(
            "  {:>4}  {:<12} {:>6}  {:>9}  {:>7}  {:>8}  pattern",
            "id", "category", "score", "good", "bad", "line"
        );
        for it in s.items.iter().take(top) {
            let t = &it.template;
            let line = t
                .first_bad_entry
                .map_or("-".to_owned(), |e| bad.entry_raw_line_no[e].to_string());
            let hint_tag = if it.hint_reasons.is_empty() {
                String::new()
            } else {
                format!(" [hint: {}]", it.hint_reasons.join(", "))
            };
            println!(
                "  {:>4}  {:<12} {:>6.1}  {:>9}  {:>7}  {:>8}  {}{}",
                t.template_id,
                format!("{:?}", it.category),
                it.severity_score,
                format!(
                    "{}({}/{})",
                    t.good_count, t.good_file_coverage, t.good_total_files
                ),
                t.bad_count,
                line,
                report::truncate(&t.pattern),
                hint_tag
            );
            for d in &t.numeric_drifts {
                println!(
                    "{:>58}token {}: mean {:.1} -> {:.1}, max {} -> {}",
                    "", d.slot_index, d.good_mean, d.bad_mean, d.good_max, d.bad_max
                );
            }
        }
    }
    if !s.timing_anomalies.is_empty() {
        println!("\nTiming regressions ({} total):", s.timing_anomalies.len());
        for t in s.timing_anomalies.iter().take(top) {
            println!(
                "  {:>6} ms -> {:>6} ms (x{:.1})  bad lines {}-{}\n      {}\n   -> {}",
                t.good_delta_ms,
                t.bad_delta_ms,
                t.ratio,
                bad.entry_raw_line_no[t.bad_entry_pair.0],
                bad.entry_raw_line_no[t.bad_entry_pair.1],
                report::truncate(&t.from_pattern),
                report::truncate(&t.to_pattern)
            );
        }
    }
    if !s.order_anomalies.is_empty() {
        println!("\nOrder inversions ({} total):", s.order_anomalies.len());
        for o in s.order_anomalies.iter().take(top) {
            println!(
                "  bad lines {}-{} (good {}x reversed, bad {}x)\n      {}\n   -> {}",
                bad.entry_raw_line_no[o.bad_entry_pair.0],
                bad.entry_raw_line_no[o.bad_entry_pair.1],
                o.good_count,
                o.bad_count,
                report::truncate(&o.from_pattern),
                report::truncate(&o.to_pattern)
            );
        }
    }
    if !s.member_pairs.is_empty() {
        println!("\nPaired bundle members ({}):", s.member_pairs.len());
        for p in s.member_pairs.iter().take(12) {
            println!(
                "  good:{}:{} <-> {} (score {:.2}, {})",
                p.good_file_idx, p.good_member, p.bad_member, p.score, p.reason
            );
        }
    }
    if !s.items.is_empty() {
        println!("\nMute noisy templates with --mute ID,ID");
    }
    Ok(())
}

fn parse_line_range(s: &str) -> Result<(usize, usize), String> {
    let (a, b) = s.split_once(':').ok_or("--lines wants START:END")?;
    let a: usize = a.parse().map_err(|_| "--lines: bad START")?;
    let b: usize = b.parse().map_err(|_| "--lines: bad END")?;
    if a == 0 || b < a {
        return Err("--lines: need 1 <= START <= END".into());
    }
    Ok((a, b))
}

/// Entry range covering 1-based inclusive raw lines.
fn entries_for_lines(
    an: &Analysis,
    f: FileRef,
    (a, b): (usize, usize),
) -> Result<(usize, usize), String> {
    let s = an.entry_at_line(f, a).map_err(|e| e.to_string())?;
    let e = an.entry_at_line(f, b).map_err(|e| e.to_string())? + 1;
    Ok((s, e))
}

fn cmd_segments(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let an = open(&a)?;
    let src = report::parse_file_label(&a.one("--source").unwrap_or_else(|| "bad".into()))?;
    let range = entries_for_lines(&an, src, parse_line_range(&a.req("--lines")?)?)?;
    let ms = an
        .find_similar(src, range, a.num("--top", 5)?, a.flag("--include-self"))
        .map_err(|e| e.to_string())?;
    let mut sc = Scrub(None);
    if a.flag("--json") {
        return print_json(&report::segments_report(&an, &ms, &mut sc));
    }
    if ms.is_empty() {
        println!("No similar region found.");
    }
    for m in &ms {
        println!(
            "{:<8} lines {:>8}-{:<8} similarity {:.3}  {}",
            file_label(an.file_ref(m.target_file_idx)),
            m.target_start_line,
            m.target_end_line,
            m.similarity_score,
            report::truncate(&m.preview_first_line)
        );
    }
    Ok(())
}

fn cmd_lines(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let an = open(&a)?;
    let f = report::parse_file_label(&a.req("--file")?)?;
    let from = a.num("--from", 1)?;
    let e = an.entry_at_line(f, from).map_err(|e| e.to_string())?;
    let module = a.one("--module");
    let items = an
        .lines_page(f, e, a.num("--limit", 50)?, module.as_deref())
        .map_err(|e| e.to_string())?;
    for l in items {
        println!("{:>8}  {}", l.line_no, l.text);
    }
    Ok(())
}

fn cmd_redact(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let mut text = String::new();
    match a.positional.first().map(String::as_str) {
        None | Some("-") => {
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())?;
        }
        Some(p) => {
            let bytes = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
            text = String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    let mut r = Redactor::new(RedactorConfig::default()).map_err(|e| e.to_string())?;
    let out = r.redact(&text);
    std::io::stdout()
        .write_all(out.as_bytes())
        .map_err(|e| e.to_string())?;
    if a.flag("--map") {
        for (k, ph, orig) in r.mappings() {
            eprintln!("{ph}\t{k:?}\t{orig}");
        }
    }
    Ok(())
}

fn cmd_sample(args: &[String]) -> Result<(), String> {
    let a = Args::parse(args)?;
    let out = PathBuf::from(a.req("--out")?);
    let mb = a.num("--size-mb", 5)?;
    let seed = a.num("--seed", 1)? as u64;
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let mut truths = serde_json::Map::new();
    for (name, spec) in [
        ("good0.log", SynthSpec::good(seed * 10 + 1, mb << 20)),
        ("good1.log", SynthSpec::good(seed * 10 + 2, mb << 20)),
        ("bad.log", SynthSpec::bad(seed * 10 + 3, (mb << 20) * 3 / 2)),
    ] {
        let p = out.join(name);
        let mut w = std::io::BufWriter::new(std::fs::File::create(&p).map_err(|e| e.to_string())?);
        let t = generate(&spec, &mut w).map_err(|e| e.to_string())?;
        truths.insert(
            name.into(),
            serde_json::to_value(&t).map_err(|e| e.to_string())?,
        );
        println!("wrote {}", p.display());
    }
    let tp = out.join("truth.json");
    std::fs::write(
        &tp,
        serde_json::to_string_pretty(&truths).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("wrote {}", tp.display());
    Ok(())
}
