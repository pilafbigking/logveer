//! Runs the real `logveer` binary: CLI subcommands and the MCP server.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_logveer");

fn sample() -> (PathBuf, Value) {
    let dir = tempfile::tempdir().unwrap().keep();
    let out = Command::new(BIN)
        .args(["sample", "--out", dir.to_str().unwrap(), "--size-mb", "1"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let truth: Value =
        serde_json::from_slice(&std::fs::read(dir.join("truth.json")).unwrap()).unwrap();
    (dir, truth)
}

fn p(dir: &Path, f: &str) -> String {
    dir.join(f).to_str().unwrap().to_owned()
}

#[test]
fn diff_json_finds_injected_error() {
    let (d, truth) = sample();
    let out = Command::new(BIN)
        .args([
            "diff",
            "--good",
            &p(&d, "good0.log"),
            "--good",
            &p(&d, "good1.log"),
            "--bad",
            &p(&d, "bad.log"),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["first_divergence"]["line"],
        truth["bad.log"]["error_line"]
    );
    assert!(
        v["items"][0]["pattern"]
            .as_str()
            .unwrap()
            .contains("handshake failed")
    );
}

/// Some region of a clue pack shows raw line `line`.
fn region_shows(pack: &Value, line: u64) -> bool {
    pack["regions"].as_array().unwrap().iter().any(|r| {
        r["shown_ranges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x[0].as_u64().unwrap() <= line && line <= x[1].as_u64().unwrap())
    })
}

#[test]
fn clues_markdown_and_json() {
    let (d, truth) = sample();
    let run = |extra: &[&str]| {
        let mut a = vec![
            "clues".to_owned(),
            "--good".into(),
            p(&d, "good0.log"),
            "--good".into(),
            p(&d, "good1.log"),
            "--bad".into(),
            p(&d, "bad.log"),
        ];
        a.extend(extra.iter().map(|s| s.to_string()));
        let out = Command::new(BIN).args(&a).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let md = run(&["--lang", "zh", "--hint", "handshake failed after login"]);
    assert!(
        md.contains("Logveer 线索") && md.contains("问题描述"),
        "{md}"
    );
    assert!(md.len() <= 4096);
    let v: Value =
        serde_json::from_str(&run(&["--json", "--budget", "2500", "--regions", "3"])).unwrap();
    assert!(v["markdown_bytes"].as_u64().unwrap() <= 2500);
    assert!(v["regions"].as_array().unwrap().len() <= 3);
    let line = truth["bad.log"]["error_line"].as_u64().unwrap();
    assert!(region_shows(&v, line), "{v}");
}

#[test]
fn diff_text_and_mute() {
    let (d, _) = sample();
    let run = |extra: &[&str]| {
        let mut a = vec![
            "diff".to_owned(),
            "--good".into(),
            p(&d, "good0.log"),
            "--bad".into(),
            p(&d, "bad.log"),
        ];
        a.extend(extra.iter().map(|s| s.to_string()));
        let out = Command::new(BIN).args(&a).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let text = run(&[]);
    assert!(text.contains("First divergence: bad line"));
    // Mute the top template and it disappears.
    let id = text
        .lines()
        .find(|l| l.contains("OnlyInBad") && l.contains("handshake failed"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap()
        .to_owned();
    let muted = run(&["--mute", &id]);
    assert!(
        !muted
            .lines()
            .any(|l| l.contains("OnlyInBad") && l.contains("handshake failed"))
    );
}

#[test]
fn errors_are_reported_with_exit_code() {
    let out = Command::new(BIN)
        .args(["diff", "--bad", "/nonexistent"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = Command::new(BIN).args(["nope"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = Command::new(BIN)
        .args([
            "diff",
            "--good",
            "/nonexistent/a",
            "--bad",
            "/nonexistent/b",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn redact_stdin() {
    let mut c = Command::new(BIN)
        .args(["redact", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(b"from 192.168.0.9 by bob@example.com\n")
        .unwrap();
    let out = c.wait_with_output().unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "from <IP_1> by <EMAIL_1>\n"
    );
}

struct Mcp {
    child: std::process::Child,
    out: BufReader<std::process::ChildStdout>,
    next: u64,
}

impl Mcp {
    fn start() -> Self {
        let mut child = Command::new(BIN)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            out,
            next: 1,
        }
    }
    fn send(&mut self, v: Value) {
        let s = self.child.stdin.as_mut().unwrap();
        writeln!(s, "{v}").unwrap();
        s.flush().unwrap();
    }
    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], json!(id));
        v
    }
    fn tool(&mut self, name: &str, args: Value) -> (bool, String) {
        let r = self.call("tools/call", json!({"name": name, "arguments": args}));
        let res = &r["result"];
        (
            res["isError"].as_bool().unwrap(),
            res["content"][0]["text"].as_str().unwrap().to_owned(),
        )
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// With a progress token the first call reports indexing progress before
/// its reply, and the reply is the same as without one.
#[test]
fn mcp_progress_notifications() {
    let (d, _) = sample();
    let base = json!({"good_paths": [p(&d, "good0.log")], "bad_path": p(&d, "bad.log")});
    let mut plain = Mcp::start();
    let (_, want) = plain.tool("overview", base.clone());

    let mut m = Mcp::start();
    m.send(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "overview", "arguments": base, "_meta": {"progressToken": "t1"}}}));
    let mut progress = Vec::new();
    let reply = loop {
        let mut line = String::new();
        m.out.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        if v["method"] == "notifications/progress" {
            assert_eq!(v["params"]["progressToken"], "t1");
            progress.push(v["params"]["progress"].as_u64().unwrap());
        } else {
            break v;
        }
    };
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["result"]["content"][0]["text"], json!(want));
    assert_eq!(progress.first(), Some(&0), "{progress:?}");
    assert_eq!(progress.last(), Some(&100), "{progress:?}");
    assert!(progress.windows(2).all(|w| w[0] <= w[1]), "{progress:?}");
}

#[test]
fn mcp_end_to_end() {
    let (d, truth) = sample();
    let mut m = Mcp::start();
    let init = m.call("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "logveer");
    m.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let tools = m.call("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "overview",
            "get_clues",
            "diff",
            "count",
            "get_lines",
            "find_similar_segments",
            "diff_logs"
        ]
    );
    // All tools are read-only, so clients need not ask before each call.
    for t in tools["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{}", t["name"]);
        assert_eq!(t["annotations"]["destructiveHint"], false, "{}", t["name"]);
    }

    let base = json!({"good_paths": [p(&d, "good0.log"), p(&d, "good1.log")], "bad_path": p(&d, "bad.log")});
    let (err, text) = m.tool("diff_logs", base.clone());
    assert!(!err, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    let line = v["first_divergence"]["line"].as_u64().unwrap();
    assert_eq!(json!(line), truth["bad.log"]["error_line"]);

    // Clues: the injected error is shown in a region, within the budget.
    let (err, md) = m.tool("get_clues", base.clone());
    assert!(!err, "{md}");
    assert!(md.starts_with("# Logveer clues"), "{md}");
    assert!(md.len() <= 4096);
    let mut a = base.clone();
    a["format"] = json!("json");
    a["budget_bytes"] = json!(3000);
    let (err, text) = m.tool("get_clues", a);
    assert!(!err, "{text}");
    let pack: Value = serde_json::from_str(&text).unwrap();
    assert!(pack["markdown_bytes"].as_u64().unwrap() <= 3000);
    assert!(region_shows(&pack, line), "{text}");

    let mut a = base.clone();
    a["start_line"] = json!(line - 40);
    a["end_line"] = json!(line - 1);
    let (err, text) = m.tool("find_similar_segments", a);
    assert!(!err, "{text}");
    let segs: Value = serde_json::from_str(&text).unwrap();
    assert!(segs[0]["file"].as_str().unwrap().starts_with("good:"));

    let mut a = base.clone();
    a["start_line"] = json!(line);
    a["limit"] = json!(1);
    a["format"] = json!("json");
    let (err, text) = m.tool("get_lines", a);
    assert!(!err, "{text}");
    assert!(text.contains("ConscryptEngine"));

    // Errors come back as tool errors, unknown methods as JSON-RPC errors.
    let (err, _) = m.tool("diff_logs", json!({"good_paths": [], "bad_path": "/x"}));
    assert!(err);
    let r = m.call("nope/nope", json!({}));
    assert_eq!(r["error"]["code"], -32601);
}

/// The agent views: small, line-numbered, budgeted, paged.
#[test]
fn mcp_agent_views() {
    let (d, truth) = sample();
    let line = truth["bad.log"]["error_line"].as_u64().unwrap();
    let mut m = Mcp::start();
    let base = json!({"good_paths": [p(&d, "good0.log"), p(&d, "good1.log")], "bad_path": p(&d, "bad.log")});

    let (err, ov) = m.tool("overview", base.clone());
    assert!(!err, "{ov}");
    assert!(
        ov.contains("good:0:") && ov.contains("bad:") && ov.contains("logcat"),
        "{ov}"
    );
    assert!(ov.contains("top tags") && ov.len() <= 4500, "{ov}");

    // Page 1 names the first divergence and the injected error's line.
    let mut a = base.clone();
    a["limit"] = json!(2);
    let (err, page) = m.tool("diff", a.clone());
    assert!(!err, "{page}");
    assert!(
        page.contains(&format!("first divergence: L{line}")),
        "{page}"
    );
    assert!(page.contains(&format!("L{line}:")), "{page}");
    let next = page
        .lines()
        .find_map(|l| l.strip_prefix("more: offset="))
        .expect("paged")
        .parse::<u64>()
        .unwrap();
    assert_eq!(next, 2);
    a["offset"] = json!(next);
    let (_, page2) = m.tool("diff", a);
    assert!(page2.starts_with("differences 3-"), "{page2}");
    // A tight budget cuts and says where to go on.
    let mut a = base.clone();
    a["max_bytes"] = json!(500);
    let (_, small) = m.tool("diff", a);
    assert!(
        small.len() < 900 && small.contains("more: offset="),
        "{small}"
    );

    // count: the retry storm is only in bad, listed with its lines.
    let mut a = base.clone();
    a["query"] = json!("RETRY CONNECT|no such words");
    a["lines"] = json!(2);
    let (err, c) = m.tool("count", a);
    assert!(!err, "{c}");
    assert!(c.starts_with("1 matching template(s)"), "{c}");
    assert!(
        c.contains("good 0+0 bad 39: retry connect attempt=<*>"),
        "{c}"
    );
    assert!(c.contains("L") && c.contains("(+37)"), "{c}");
    let (err, _) = m.tool("count", base.clone());
    assert!(err);

    // get_lines: numbered range, stack trace kept whole, budget paging.
    let mut a = base.clone();
    a["start_line"] = json!(line);
    a["end_line"] = json!(line + 4);
    let (err, t) = m.tool("get_lines", a);
    assert!(!err, "{t}");
    assert!(
        t.lines()
            .next()
            .unwrap()
            .trim_start()
            .starts_with(&line.to_string()),
        "{t}"
    );
    assert!(t.contains("ConscryptEngine") && !t.contains("more:"), "{t}");
    let mut a = base.clone();
    a["start_line"] = json!(10);
    a["max_bytes"] = json!(500);
    let (_, t) = m.tool("get_lines", a);
    let more = t.lines().last().unwrap();
    assert!(more.starts_with("more: start_line="), "{t}");
    assert!(t.len() < 700);
    let mut a = base.clone();
    a["file"] = json!("good:1");
    a["start_line"] = json!(1);
    a["end_line"] = json!(3);
    let (err, t) = m.tool("get_lines", a);
    assert!(!err && t.lines().count() == 3, "{t}");
}

/// The CLI's shared index: same replies as running in process, through one
/// background process in a private socket folder.
#[cfg(unix)]
#[test]
fn cli_shared_index() {
    let (d, _) = sample();
    let runtime = tempfile::tempdir().unwrap();
    let (g, b) = (p(&d, "good0.log"), p(&d, "bad.log"));
    let run = |args: &[&str], direct: bool| {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("XDG_RUNTIME_DIR", runtime.path())
            .env("LOGVEER_DAEMON_IDLE_SECS", "5");
        if direct {
            c.env("LOGVEER_NO_DAEMON", "1");
        }
        let out = c.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    for args in [
        vec!["overview", "--good", &g, "--bad", &b],
        vec!["page", "--good", &g, "--bad", &b, "--limit", "3"],
        vec![
            "count",
            "--good",
            &g,
            "--bad",
            &b,
            "--query",
            "retry connect",
        ],
        vec!["clues", "--good", &g, "--bad", &b, "--hint", "login fails"],
    ] {
        let shared = run(&args, false);
        assert_eq!(shared, run(&args, true), "{args:?}");
        assert_eq!(shared, run(&args, false), "{args:?} second call");
    }
    let socks: Vec<_> = std::fs::read_dir(runtime.path())
        .unwrap()
        .flatten()
        .flat_map(|e| std::fs::read_dir(e.path()).unwrap().flatten())
        .collect();
    assert_eq!(socks.len(), 1, "one socket: {socks:?}");
}

#[test]
fn cli_agent_views() {
    let (d, truth) = sample();
    let line = truth["bad.log"]["error_line"].as_u64().unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(BIN).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let (g, b) = (p(&d, "good0.log"), p(&d, "bad.log"));
    let o = run(&["overview", "--good", &g, "--bad", &b]);
    assert!(o.contains("comparability:"), "{o}");
    let pg = run(&["page", "--good", &g, "--bad", &b, "--limit", "3"]);
    assert!(pg.contains(&format!("first divergence: L{line}")), "{pg}");
    let c = run(&[
        "count",
        "--good",
        &g,
        "--bad",
        &b,
        "--query",
        "retry connect",
    ]);
    assert!(c.contains("bad 39"), "{c}");
    let args = json!({"good_paths": [g], "bad_path": b, "start_line": line, "end_line": line});
    let l = run(&["call", "get_lines", &args.to_string()]);
    assert!(l.contains("certificate expired"), "{l}");
}

#[test]
fn mcp_redacts_by_default() {
    let dir = tempfile::tempdir().unwrap().keep();
    let good = dir.join("g.log");
    let bad = dir.join("b.log");
    std::fs::write(
        &good,
        "2024-12-05 10:00:00.000 INFO start\n2024-12-05 10:00:01.000 INFO ok\n",
    )
    .unwrap();
    std::fs::write(&bad, "2024-12-05 10:00:00.000 INFO start\n2024-12-05 10:00:01.000 ERROR auth failed for carol@example.com from 203.0.113.7\n").unwrap();
    let mut m = Mcp::start();
    let args = json!({"good_paths": [good.to_str().unwrap()], "bad_path": bad.to_str().unwrap()});
    let (_, text) = m.tool("diff_logs", args.clone());
    assert!(
        !text.contains("carol@example.com") && !text.contains("203.0.113.7"),
        "{text}"
    );
    assert!(text.contains("<EMAIL_1>"), "{text}");
    let (_, text) = m.tool("get_clues", args.clone());
    assert!(
        !text.contains("carol@example.com") && !text.contains("203.0.113.7"),
        "{text}"
    );
    for (name, extra) in [
        ("diff", json!({})),
        ("count", json!({"query": "auth"})),
        ("get_lines", json!({"start_line": 1})),
        ("overview", json!({})),
    ] {
        let mut a = args.clone();
        a.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (err, text) = m.tool(name, a);
        assert!(!err, "{name}: {text}");
        assert!(
            !text.contains("carol@example.com") && !text.contains("203.0.113.7"),
            "{name}: {text}"
        );
    }
    let mut a = args;
    a["redact"] = json!(false);
    let (_, text) = m.tool("diff_logs", a);
    assert!(text.contains("carol@example.com"));
}

/// Whole-device style logcat: app pid differs per run, a background process
/// logs something different every run, the bad run has one app error.
fn device_logs() -> PathBuf {
    let dir = tempfile::tempdir().unwrap().keep();
    let words = ["alpha", "bravo", "charlie", "delta"];
    for (run, name) in ["good0.log", "good1.log", "good2.log", "bad.log"]
        .iter()
        .enumerate()
    {
        let app = 2000 + 100 * run as u32;
        let mut s = format!(
            "12-05 10:00:00.000  1000  1000 I ActivityManager: Start proc {app}:com.example.app/u0a1 for activity\n"
        );
        for i in 0..20 {
            s.push_str(&format!(
                "12-05 10:00:01.{i:03}  {app}  {app} I AppNet: step {i} request sent\n"
            ));
            if run == 3 && i == 10 {
                s.push_str(&format!(
                    "12-05 10:00:01.{i:03}  {app}  {app} E AppNet: load failed: ERR_INTERNET_DISCONNECTED\n"
                ));
            }
            s.push_str(&format!(
                "12-05 10:00:02.{i:03}   777   777 I Background: {w} cache {w} rebuilt\n",
                w = words[run]
            ));
        }
        std::fs::write(dir.join(name), s).unwrap();
    }
    dir
}

fn diff_json(d: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["diff", "--json"];
    let files = ["good0.log", "good1.log", "good2.log"].map(|f| p(d, f));
    for f in &files {
        args.extend(["--good", f.as_str()]);
    }
    let bad = p(d, "bad.log");
    args.extend(["--bad", bad.as_str()]);
    args.extend(extra);
    let out = Command::new(BIN).args(&args).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn diff_app_filter() {
    let d = device_logs();
    let all = diff_json(&d, &[]);
    assert!(all["items_total"].as_u64().unwrap() > 1);
    assert!(all.get("filter").is_none());

    let v = diff_json(&d, &["--app", "com.example.app"]);
    assert_eq!(v["items_total"], 1, "{v}");
    assert!(
        v["items"][0]["pattern"]
            .as_str()
            .unwrap()
            .contains("ERR_INTERNET")
    );
    // Original line: start line, 10 steps of 2 lines, the step line, the error.
    assert_eq!(v["items"][0]["first_bad_line"], 1 + 10 * 2 + 2);
    assert_eq!(v["filter"][3]["file"], "bad");
    assert_eq!(v["filter"][3]["pids"], json!([2300]));

    assert_eq!(all["suggested_app"], "com.example.app");
    assert!(v.get("suggested_app").is_none(), "no hint once filtered");
    let auto = diff_json(&d, &["--app", "auto"]);
    assert_eq!(auto["guessed_app"], "com.example.app");
    assert_eq!(auto["items_total"], 1);

    let t = diff_json(&d, &["--tag", "AppNet,Other"]);
    assert_eq!(t["items_total"], 1);

    let out = Command::new(BIN)
        .args([
            "diff",
            "--good",
            &p(&d, "good0.log"),
            "--bad",
            &p(&d, "bad.log"),
            "--app",
            "com.nope",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Start proc"));
}

#[test]
fn mcp_filter() {
    let d = device_logs();
    let mut m = Mcp::start();
    m.call("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}));
    let goods: Vec<String> = ["good0.log", "good1.log", "good2.log"]
        .iter()
        .map(|f| p(&d, f))
        .collect();
    let base = json!({"good_paths": goods, "bad_path": p(&d, "bad.log")});
    let (err, all) = m.tool("diff_logs", base.clone());
    assert!(!err, "{all}");
    let all: Value = serde_json::from_str(&all).unwrap();
    let mut args = base.clone();
    args["filter"] = json!({"apps": ["com.example.app"]});
    let (err, f) = m.tool("diff_logs", args.clone());
    assert!(!err, "{f}");
    let f: Value = serde_json::from_str(&f).unwrap();
    assert!(
        all["items_total"].as_u64().unwrap() > 1,
        "cache must not reuse the unfiltered analysis"
    );
    assert_eq!(f["items_total"], 1);
    assert_eq!(all["suggested_app"], "com.example.app");
    let mut auto = base.clone();
    auto["filter"] = json!({"apps": ["auto"]});
    let (err, a) = m.tool("diff_logs", auto);
    assert!(!err, "{a}");
    let a: Value = serde_json::from_str(&a).unwrap();
    assert_eq!(a["guessed_app"], "com.example.app");
    args["filter"] = json!({"pids": ["x"]});
    let (err, msg) = m.tool("diff_logs", args);
    assert!(err && msg.contains("filter"), "{msg}");
}

#[test]
fn export_html_report() {
    let (d, truth) = sample();
    let out = d.join("report.html");
    let run = |extra: &[&str]| {
        let mut args = vec![
            "export".to_owned(),
            "--good".into(),
            p(&d, "good0.log"),
            "--good".into(),
            p(&d, "good1.log"),
            "--bad".into(),
            p(&d, "bad.log"),
            "--html".into(),
            out.to_str().unwrap().to_owned(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        let o = Command::new(BIN).args(&args).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            std::fs::read_to_string(&out).unwrap(),
        )
    };
    let (msg, html) = run(&[]);
    assert!(msg.contains("redacted"), "{msg}");
    assert!(html.starts_with("<!DOCTYPE html>") && html.trim_end().ends_with("</html>"));
    assert!(
        !html.contains("<script"),
        "no scripts in a shareable report"
    );
    let line = truth["bad.log"]["error_line"].as_u64().unwrap();
    assert!(
        html.contains(&format!("bad line {line}")),
        "first divergence"
    );
    assert!(html.contains("tls handshake failed"));
    assert!(html.contains("closest region"), "good-side context");
    assert!(html.contains("Slower steps"));
    // Log text is escaped: no raw tags from the log survive.
    assert!(!html.contains("<*>"), "patterns must be HTML-escaped");
    assert!(html.contains("&lt;*&gt;"));

    let (msg, html) = run(&["--no-redact", "--top", "1"]);
    assert!(msg.contains("NOT redacted"), "{msg}");
    assert!(html.contains("Not redacted"));
    assert!(html.contains("top 1 shown"));
}
