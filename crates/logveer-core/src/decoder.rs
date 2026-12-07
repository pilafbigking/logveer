//! Built-in binary log decoders (Windows `.evtx`, Apple `.logarchive`,
//! systemd `.journal`) and user-configured external decoder command hooks
//! for proprietary or heavy binary formats (`.pcap`, `.dmp`, Protobuf, etc.).

use crate::Result;
use crate::error::CoreError;
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DECODERS_FILE: &str = "decoders.json";
const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 600;
const MAX_STDERR_BYTES: usize = 4096;

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// User-configured external command hook that turns a binary/proprietary file
/// into plain text log lines on stdout.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecoderRule {
    pub name: String,
    pub extensions: Vec<String>,
    pub command: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

pub fn decoders_config_path() -> Option<PathBuf> {
    crate::activation::store_dir().map(|d| d.join(DECODERS_FILE))
}

/// Load saved external decoder rules from `store_dir()/decoders.json`.
/// Returns an empty list if missing or unreadable.
pub fn load_decoder_rules() -> Vec<DecoderRule> {
    let Some(path) = decoders_config_path() else {
        return Vec::new();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Persist external decoder rules to `store_dir()/decoders.json` with `0600`
/// permissions on Unix.
pub fn save_decoder_rules(rules: &[DecoderRule]) -> Result<()> {
    let Some(path) = decoders_config_path() else {
        return Err(CoreError::Unsupported(
            "cannot determine config directory for decoders.json".into(),
        ));
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(rules)
        .map_err(|e| CoreError::InvalidArgument(format!("serialize decoders: {e}")))?;
    std::fs::write(&path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Parse CLI `--decoder ".pcap=tshark -r {input}"` or `"pcap=..."`.
pub fn parse_cli_decoder(spec: &str) -> Result<DecoderRule> {
    let (exts_raw, cmd) = spec.split_once('=').ok_or_else(|| {
        CoreError::InvalidArgument(format!("--decoder expects EXT=CMD, got {spec:?}"))
    })?;
    let cmd = cmd.trim();
    if cmd.is_empty() {
        return Err(CoreError::InvalidArgument(
            "--decoder command cannot be empty".into(),
        ));
    }
    let extensions: Vec<String> = exts_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_ext)
        .collect();
    if extensions.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "--decoder has no extension in {spec:?}"
        )));
    }
    Ok(DecoderRule {
        name: extensions[0].clone(),
        extensions,
        command: cmd.to_owned(),
        enabled: true,
        timeout_secs: DEFAULT_TIMEOUT_SECS,
    })
}

fn normalize_ext(ext: &str) -> String {
    let lower = ext.trim().to_ascii_lowercase();
    if lower.starts_with('.') {
        lower
    } else {
        format!(".{lower}")
    }
}

/// Find the first enabled decoder rule whose extension suffix matches `path`.
pub fn find_matching_rule<'a>(path: &Path, rules: &'a [DecoderRule]) -> Option<&'a DecoderRule> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    rules.iter().find(|r| {
        r.enabled
            && !r.command.trim().is_empty()
            && r.extensions.iter().any(|ext| {
                let norm = normalize_ext(ext);
                norm.len() > 1 && name.ends_with(&norm)
            })
    })
}

/// Run an external decoder command hook safely on `input_path`, streaming its
/// stdout into `out` and returning total bytes written.
///
/// The input path is passed in the `LOGVEER_INPUT` environment variable (and
/// `{input}` is expanded to `"$LOGVEER_INPUT"` / `"%LOGVEER_INPUT%"`) so
/// filenames containing spaces or shell metacharacters never cause injection.
pub fn run_external_decoder(
    rule: &DecoderRule,
    input_path: &Path,
    mut out: impl Write,
) -> Result<u64> {
    let has_placeholder = rule.command.contains("{input}");
    #[cfg(unix)]
    let shell_cmd = if has_placeholder {
        rule.command.replace("{input}", "\"$LOGVEER_INPUT\"")
    } else {
        rule.command.clone()
    };
    #[cfg(windows)]
    let shell_cmd = if has_placeholder {
        rule.command.replace("{input}", "\"%LOGVEER_INPUT%\"")
    } else {
        rule.command.clone()
    };

    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(&shell_cmd);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(&shell_cmd);
        c
    };

    cmd.env("LOGVEER_INPUT", input_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !has_placeholder && input_path.is_file() {
        let f = std::fs::File::open(input_path)?;
        cmd.stdin(Stdio::from(f));
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::Archive(format!("decoder {:?} failed to start: {e}", rule.name)))?;

    let timeout = Duration::from_secs(rule.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));
    stream_child_output(&mut child, &rule.name, timeout, &mut out)
}

fn stream_child_output(
    child: &mut std::process::Child,
    label: &str,
    timeout: Duration,
    out: &mut impl Write,
) -> Result<u64> {
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::Archive(format!("decoder {label:?}: missing stdout pipe")))?;
    let mut stderr = child.stderr.take();

    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut se) = stderr {
            let mut limited = se.take(MAX_STDERR_BYTES as u64);
            let _ = limited.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).trim().to_owned()
    });

    // Watchdog kills the child if it blocks past `timeout` even when stdout is quiet.
    let pid = child.id();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let timed_out_flag = timed_out.clone();
    let watchdog = std::thread::spawn(move || {
        if done_rx.recv_timeout(timeout) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            timed_out_flag.store(true, std::sync::atomic::Ordering::Relaxed);
            kill_pid(pid);
        }
    });

    let start = Instant::now();
    let mut written = 0u64;
    let mut buf = [0u8; 64 << 10];
    let mut read_err: Option<std::io::Error> = None;
    loop {
        match stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.write_all(&buf[..n])?;
                written += n as u64;
                if start.elapsed() > timeout {
                    timed_out.store(true, std::sync::atomic::Ordering::Relaxed);
                    let _ = child.kill();
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }

    let _ = done_tx.send(());
    let _ = watchdog.join();
    let status = child
        .wait()
        .map_err(|e| CoreError::Archive(format!("decoder {label:?} wait failed: {e}")))?;
    let err_msg = err_handle.join().unwrap_or_default();

    if timed_out.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(CoreError::Archive(format!(
            "decoder {label:?} timed out after {}s",
            timeout.as_secs()
        )));
    }
    if let Some(e) = read_err {
        return Err(e.into());
    }
    if !status.success() {
        let code = status
            .code()
            .map_or_else(|| "signal".to_owned(), |c| c.to_string());
        let detail = if err_msg.is_empty() {
            String::new()
        } else {
            format!(": {err_msg}")
        };
        return Err(CoreError::Archive(format!(
            "decoder {label:?} exited with {code}{detail}"
        )));
    }
    Ok(written)
}

#[cfg(unix)]
fn kill_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-9", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(windows)]
fn kill_pid(pid: u32) {
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F", "/T"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

// ---------------------------------------------------------------------------
// Built-in Windows .evtx decoder (pure Rust `evtx` crate)

pub fn is_evtx_magic(head: &[u8]) -> bool {
    head.len() >= 8 && &head[..8] == b"ElfFile\0"
}

pub fn is_evtx_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
}

pub fn decode_evtx_path(path: &Path, out: impl Write) -> Result<u64> {
    let f = std::fs::File::open(path)?;
    decode_evtx_reader(std::io::BufReader::new(f), out)
}

pub fn decode_evtx_reader<R: Read + Seek + Send + Sync + 'static>(
    r: R,
    mut out: impl Write,
) -> Result<u64> {
    let settings = evtx::ParserSettings::default().num_threads(1);
    let mut parser = evtx::EvtxParser::from_read_seek(r)
        .map_err(|e| CoreError::Archive(format!("evtx open: {e}")))?
        .with_configuration(settings);

    let mut written = 0u64;
    let mut decoded = 0usize;
    let mut line = String::with_capacity(256);

    for rec in parser.records_json_value() {
        let Ok(record) = rec else {
            continue;
        };
        line.clear();
        format_evtx_record(&record.data, &mut line);
        if !line.is_empty() {
            line.push('\n');
            out.write_all(line.as_bytes())?;
            written += line.len() as u64;
            decoded += 1;
        }
    }

    if decoded == 0 {
        let msg = "evtx: no readable records\n";
        out.write_all(msg.as_bytes())?;
        written += msg.len() as u64;
    }
    Ok(written)
}

fn format_evtx_record(val: &serde_json::Value, out: &mut String) {
    let sys = val.pointer("/Event/System");
    let ts = sys
        .and_then(|s| s.pointer("/TimeCreated/#attributes/SystemTime"))
        .and_then(|v| v.as_str())
        .unwrap_or("1970-01-01T00:00:00.000Z");

    let level_num = sys.and_then(|s| s.get("Level")).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|x| x.parse::<u64>().ok()))
    });
    let level = match level_num {
        Some(1) => "CRITICAL",
        Some(2) => "ERROR",
        Some(3) => "WARN",
        Some(4) | Some(0) => "INFO",
        Some(5) => "VERBOSE",
        _ => "INFO",
    };

    let provider = sys
        .and_then(|s| s.pointer("/Provider/#attributes/Name"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("WindowsEvent");

    let event_id = sys
        .and_then(|s| s.get("EventID"))
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_str().map(str::to_owned))
                .or_else(|| {
                    v.get("#text").and_then(|t| {
                        t.as_u64()
                            .map(|n| n.to_string())
                            .or_else(|| t.as_str().map(str::to_owned))
                    })
                })
        })
        .unwrap_or_else(|| "0".to_owned());

    use std::fmt::Write as _;
    let _ = write!(out, "{ts} {level} [{provider}] EventID={event_id}");

    if let Some(ch) = sys.and_then(|s| s.get("Channel")).and_then(|v| v.as_str())
        && !ch.is_empty()
    {
        let _ = write!(out, " Channel={}", sanitize_evtx_val(ch));
    }

    let mut kv = Vec::new();
    if let Some(ed) = val.pointer("/Event/EventData") {
        collect_evtx_kv("", ed, &mut kv);
    }
    if let Some(ud) = val.pointer("/Event/UserData") {
        collect_evtx_kv("", ud, &mut kv);
    }
    kv.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in kv {
        let _ = write!(out, " {k}={v}");
    }
}

fn collect_evtx_kv(prefix: &str, val: &serde_json::Value, out: &mut Vec<(String, String)>) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if k == "#attributes" {
                    continue;
                }
                let next = if prefix.is_empty() || k == "Data" || k == "#text" {
                    if prefix.is_empty() {
                        k.clone()
                    } else {
                        prefix.to_owned()
                    }
                } else {
                    format!("{prefix}.{k}")
                };
                collect_evtx_kv(&next, v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                let next = if prefix.is_empty() {
                    format!("arg{i}")
                } else {
                    format!("{prefix}_{i}")
                };
                collect_evtx_kv(&next, item, out);
            }
        }
        serde_json::Value::String(s) => {
            let clean = sanitize_evtx_val(s);
            if !clean.is_empty() {
                let key = if prefix.is_empty() { "Data" } else { prefix };
                out.push((key.to_owned(), clean));
            }
        }
        serde_json::Value::Number(n) => {
            let key = if prefix.is_empty() { "Data" } else { prefix };
            out.push((key.to_owned(), n.to_string()));
        }
        serde_json::Value::Bool(b) => {
            let key = if prefix.is_empty() { "Data" } else { prefix };
            out.push((key.to_owned(), b.to_string()));
        }
        serde_json::Value::Null => {}
    }
}

fn sanitize_evtx_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push('_');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Apple .logarchive & systemd .journal

pub fn is_logarchive_dir(path: &Path) -> bool {
    path.is_dir()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("logarchive"))
}

pub fn decode_logarchive(path: &Path, mut out: impl Write) -> Result<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/usr/bin/log")
            .args(["show", "--archive"])
            .arg(path)
            .args(["--style", "syslog", "--info", "--debug"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| CoreError::Archive(format!("logarchive (/usr/bin/log): {e}")))?;
        stream_child_output(&mut child, "logarchive", Duration::from_secs(120), &mut out)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, &mut out);
        Err(CoreError::Unsupported(
            "Apple .logarchive requires macOS `/usr/bin/log` (or configure an external decoder hook)"
                .into(),
        ))
    }
}

pub fn is_journal_magic(head: &[u8]) -> bool {
    head.len() >= 8 && &head[..8] == b"LPKSHHRH"
}

pub fn is_journal_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("journal"))
}

pub fn decode_journal(path: &Path, mut out: impl Write) -> Result<u64> {
    let mut child = match Command::new("journalctl")
        .arg("--file")
        .arg(path)
        .args(["-o", "short-iso", "--no-pager"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CoreError::Unsupported(
                "systemd .journal requires `journalctl` (Linux) or configure an external decoder hook"
                    .into(),
            ));
        }
        Err(e) => return Err(CoreError::Archive(format!("journalctl: {e}"))),
    };
    stream_child_output(&mut child, "journal", Duration::from_secs(120), &mut out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_decoder_and_matches_extensions() {
        let r = parse_cli_decoder(".pcap,.pcapng=tshark -r {input}").unwrap();
        assert_eq!(r.extensions, vec![".pcap", ".pcapng"]);
        assert!(r.enabled);
        assert!(
            find_matching_rule(Path::new("/tmp/capture.PCAPNG"), std::slice::from_ref(&r))
                .is_some()
        );
        assert!(find_matching_rule(Path::new("/tmp/app.log"), std::slice::from_ref(&r)).is_none());
    }

    #[test]
    fn external_decoder_handles_spaces_and_semicolons_safely() {
        let dir = std::env::temp_dir().join(format!("lv-dec-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("my log;test.mybin");
        std::fs::write(&file, "2026-12-07T10:00:00Z INFO hello decoder\n").unwrap();

        #[cfg(unix)]
        let rule = DecoderRule {
            name: "cat-test".into(),
            extensions: vec![".mybin".into()],
            command: "cat {input}".into(),
            enabled: true,
            timeout_secs: 10,
        };
        #[cfg(windows)]
        let rule = DecoderRule {
            name: "type-test".into(),
            extensions: vec![".mybin".into()],
            command: "type {input}".into(),
            enabled: true,
            timeout_secs: 10,
        };

        let mut out = Vec::new();
        let n = run_external_decoder(&rule, &file, &mut out).unwrap();
        assert!(n > 0);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "2026-12-07T10:00:00Z INFO hello decoder\n"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn evtx_and_journal_magic_detection() {
        assert!(is_evtx_magic(b"ElfFile\0rest"));
        assert!(!is_evtx_magic(b"plain text"));
        assert!(is_journal_magic(b"LPKSHHRHrest"));
        assert!(!is_journal_magic(b"plain text"));
    }

    #[test]
    fn formats_evtx_json_record() {
        let v = serde_json::json!({
            "Event": {
                "System": {
                    "Provider": { "#attributes": { "Name": "Service Control Manager" } },
                    "EventID": 7031,
                    "Level": 2,
                    "TimeCreated": { "#attributes": { "SystemTime": "2026-12-07T10:00:00.123Z" } },
                    "Channel": "System"
                },
                "EventData": {
                    "param1": "Spooler",
                    "param2": "1"
                }
            }
        });
        let mut s = String::new();
        format_evtx_record(&v, &mut s);
        assert!(
            s.contains("2026-12-07T10:00:00.123Z ERROR [Service Control Manager] EventID=7031")
        );
        assert!(s.contains("Channel=System"));
        assert!(s.contains("param1=Spooler"));
        assert!(s.contains("param2=1"));
    }
}
