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

/// Logveer's config folder (`LOGVEER_CONFIG_DIR`, else macOS
/// `~/Library/Application Support/com.pilafbigking.logveer`, Windows
/// `%APPDATA%\\com.pilafbigking.logveer`, Linux `$XDG_CONFIG_HOME` or `~/.config`).
fn config_dir() -> Option<std::path::PathBuf> {
    const ID: &str = "com.pilafbigking.logveer";
    if let Some(d) = std::env::var_os("LOGVEER_CONFIG_DIR") {
        return Some(d.into());
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|a| std::path::PathBuf::from(a).join(ID))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            std::path::PathBuf::from(h)
                .join("Library/Application Support")
                .join(ID)
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
            })
            .map(|c| c.join(ID))
    }
}

pub fn decoders_config_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join(DECODERS_FILE))
}

/// Load saved external decoder rules from `config_dir()/decoders.json`.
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

/// Persist external decoder rules to `config_dir()/decoders.json` with `0600`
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

// ---------------------------------------------------------------------------
// Built-in pure-Rust PCAP / PCAPNG packet-summary decoder

const MAX_PCAP_PACKETS: usize = 500_000;
const MAX_PCAP_PACKET_BYTES: usize = 16 << 20;
const MAX_PCAPNG_BLOCK_BYTES: usize = 64 << 20;

pub fn is_pcap_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    let m = [head[0], head[1], head[2], head[3]];
    matches!(
        m,
        [0xd4, 0xc3, 0xb2, 0xa1] // classic pcap LE us
            | [0xa1, 0xb2, 0xc3, 0xd4] // classic pcap BE us
            | [0x4d, 0x3c, 0xb2, 0xa1] // classic pcap LE ns
            | [0xa1, 0xb2, 0x3c, 0x4d] // classic pcap BE ns
            | [0x0a, 0x0d, 0x0d, 0x0a] // pcapng SHB
    )
}

pub fn is_pcap_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        e.eq_ignore_ascii_case("pcap")
            || e.eq_ignore_ascii_case("pcapng")
            || e.eq_ignore_ascii_case("cap")
    })
}

pub fn decode_pcap_reader(mut reader: impl Read, mut out: impl Write) -> Result<u64> {
    let mut first4 = [0u8; 4];
    if !read_exact_or_eof(&mut reader, &mut first4)? {
        return Ok(0);
    }
    if first4 == [0x0a, 0x0d, 0x0d, 0x0a] {
        decode_pcapng(first4, &mut reader, &mut out)
    } else if is_pcap_magic(&first4) {
        decode_classic_pcap(first4, &mut reader, &mut out)
    } else {
        Err(CoreError::Archive(
            "unrecognized PCAP/PCAPNG magic header".into(),
        ))
    }
}

fn read_exact_or_eof(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_u16_ord(b: &[u8], be: bool) -> u16 {
    if be {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        u16::from_le_bytes([b[0], b[1]])
    }
}

fn read_u32_ord(b: &[u8], be: bool) -> u32 {
    if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}

fn decode_classic_pcap(
    first4: [u8; 4],
    reader: &mut impl Read,
    out: &mut impl Write,
) -> Result<u64> {
    let (be, ns) = match first4 {
        [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
        _ => return Ok(0),
    };
    let mut rest_hdr = [0u8; 20];
    if !read_exact_or_eof(reader, &mut rest_hdr)? {
        return Ok(0);
    }
    let linktype = read_u32_ord(&rest_hdr[16..20], be);

    let mut written = 0u64;
    let mut pkt_hdr = [0u8; 16];
    let mut pkt_buf = Vec::new();
    let mut line_buf = String::with_capacity(256);

    for _ in 0..MAX_PCAP_PACKETS {
        if !read_exact_or_eof(reader, &mut pkt_hdr)? {
            break;
        }
        let ts_sec = read_u32_ord(&pkt_hdr[0..4], be) as u64;
        let ts_sub = read_u32_ord(&pkt_hdr[4..8], be) as u64;
        let incl_len = read_u32_ord(&pkt_hdr[8..12], be) as usize;
        let orig_len = read_u32_ord(&pkt_hdr[12..16], be) as usize;
        if incl_len > MAX_PCAP_PACKET_BYTES {
            break;
        }
        pkt_buf.resize(incl_len, 0);
        if !read_exact_or_eof(reader, &mut pkt_buf)? {
            break;
        }
        let ts_ms = if ns {
            ts_sub / 1_000_000
        } else {
            ts_sub / 1_000
        };
        written += write_pcap_line(
            ts_sec,
            ts_ms.min(999) as u32,
            linktype,
            &pkt_buf,
            orig_len,
            &mut line_buf,
            out,
        )?;
    }
    Ok(written)
}

fn decode_pcapng(first4: [u8; 4], reader: &mut impl Read, out: &mut impl Write) -> Result<u64> {
    let mut blk_hdr = [0u8; 8];
    blk_hdr[..4].copy_from_slice(&first4);
    if !read_exact_or_eof(reader, &mut blk_hdr[4..8])? {
        return Ok(0);
    }

    let mut be = false;
    let mut ifaces: Vec<(u32, u64)> = Vec::new(); // (linktype, ticks_per_sec)
    let mut written = 0u64;
    let mut packets = 0usize;
    let mut body = Vec::new();
    let mut line_buf = String::with_capacity(256);
    let mut first_block = true;

    loop {
        if packets >= MAX_PCAP_PACKETS {
            break;
        }
        if !first_block && !read_exact_or_eof(reader, &mut blk_hdr)? {
            break;
        }
        first_block = false;

        let btype_raw = [blk_hdr[0], blk_hdr[1], blk_hdr[2], blk_hdr[3]];
        let is_shb = btype_raw == [0x0a, 0x0d, 0x0d, 0x0a];

        if is_shb {
            // Read at least 4 bytes (byte-order magic) to determine endianness.
            let mut shb_head = [0u8; 4];
            if !read_exact_or_eof(reader, &mut shb_head)? {
                break;
            }
            be = match shb_head {
                [0x4d, 0x3c, 0x2b, 0x1a] => false,
                [0x1a, 0x2b, 0x3c, 0x4d] => true,
                _ => break,
            };
            let blk_len = read_u32_ord(&blk_hdr[4..8], be) as usize;
            if !(28..=MAX_PCAPNG_BLOCK_BYTES).contains(&blk_len) {
                break;
            }
            let rem = blk_len - 12;
            body.resize(rem, 0);
            if !read_exact_or_eof(reader, &mut body)? {
                break;
            }
            ifaces.clear();
            continue;
        }

        let btype = read_u32_ord(&btype_raw, be);
        let blk_len = read_u32_ord(&blk_hdr[4..8], be) as usize;
        if !(12..=MAX_PCAPNG_BLOCK_BYTES).contains(&blk_len) {
            break;
        }
        let rem = blk_len - 8;
        body.resize(rem, 0);
        if !read_exact_or_eof(reader, &mut body)? {
            break;
        }
        // Payload excludes trailing 4-byte block_total_length.
        let payload = &body[..rem.saturating_sub(4)];

        match btype {
            1 => {
                // Interface Description Block
                if payload.len() >= 8 {
                    let linktype = read_u16_ord(&payload[0..2], be) as u32;
                    let ticks_per_sec = parse_idb_tsresol(&payload[8..], be);
                    ifaces.push((linktype, ticks_per_sec));
                }
            }
            6 => {
                // Enhanced Packet Block
                if payload.len() >= 20 {
                    let iface_id = read_u32_ord(&payload[0..4], be) as usize;
                    let ts_hi = read_u32_ord(&payload[4..8], be) as u64;
                    let ts_lo = read_u32_ord(&payload[8..12], be) as u64;
                    let cap_len = read_u32_ord(&payload[12..16], be) as usize;
                    let orig_len = read_u32_ord(&payload[16..20], be) as usize;
                    let pkt_end = 20usize.saturating_add(cap_len);
                    if pkt_end <= payload.len() && cap_len <= MAX_PCAP_PACKET_BYTES {
                        let (lt, tps) = ifaces.get(iface_id).copied().unwrap_or((1, 1_000_000));
                        let ts_ticks = (ts_hi << 32) | ts_lo;
                        let tps = tps.max(1);
                        let ts_sec = ts_ticks / tps;
                        let ts_ms = ((ts_ticks % tps).saturating_mul(1000) / tps).min(999) as u32;
                        written += write_pcap_line(
                            ts_sec,
                            ts_ms,
                            lt,
                            &payload[20..pkt_end],
                            orig_len,
                            &mut line_buf,
                            out,
                        )?;
                        packets += 1;
                    }
                }
            }
            3 => {
                // Simple Packet Block
                if payload.len() >= 4 {
                    let orig_len = read_u32_ord(&payload[0..4], be) as usize;
                    let (lt, _) = ifaces.first().copied().unwrap_or((1, 1_000_000));
                    let pkt = &payload[4..payload.len().min(4 + orig_len)];
                    written += write_pcap_line(0, 0, lt, pkt, orig_len, &mut line_buf, out)?;
                    packets += 1;
                }
            }
            _ => {}
        }
    }
    Ok(written)
}

fn parse_idb_tsresol(opts: &[u8], be: bool) -> u64 {
    let mut pos = 0usize;
    while pos + 4 <= opts.len() {
        let code = read_u16_ord(&opts[pos..pos + 2], be);
        let len = read_u16_ord(&opts[pos + 2..pos + 4], be) as usize;
        pos += 4;
        if code == 0 {
            break;
        }
        if pos + len > opts.len() {
            break;
        }
        if code == 9 && len >= 1 {
            let v = opts[pos];
            if (v & 0x80) == 0 {
                let exp = (v & 0x7f).min(9) as u32;
                return 10u64.pow(exp);
            } else {
                let exp = (v & 0x7f).min(30) as u32;
                return 1u64 << exp;
            }
        }
        let padded = (len + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    1_000_000
}

fn format_utc_iso(ts_sec: u64, ts_ms: u32, out: &mut String) {
    use std::fmt::Write as _;
    let days = (ts_sec / 86_400) as i64;
    let rem = ts_sec % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let _ = write!(
        out,
        "{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{ts_ms:03}Z"
    );
}

fn write_pcap_line(
    ts_sec: u64,
    ts_ms: u32,
    linktype: u32,
    pkt: &[u8],
    orig_len: usize,
    line: &mut String,
    out: &mut impl Write,
) -> Result<u64> {
    use std::fmt::Write as _;
    line.clear();
    format_utc_iso(ts_sec, ts_ms, line);
    line.push_str(" [PCAP] ");
    summarize_packet(linktype, pkt, line);
    let _ = writeln!(line, " len={orig_len}");
    out.write_all(line.as_bytes())?;
    Ok(line.len() as u64)
}

fn summarize_packet(linktype: u32, pkt: &[u8], out: &mut String) {
    use std::fmt::Write as _;
    let (ethertype, l3) = match linktype {
        1 => {
            // Ethernet
            if pkt.len() < 14 {
                let _ = write!(out, "ETH_TRUNC");
                return;
            }
            let mut et = u16::from_be_bytes([pkt[12], pkt[13]]);
            let mut off = 14usize;
            while matches!(et, 0x8100 | 0x88a8) && pkt.len() >= off + 4 {
                et = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                off += 4;
            }
            (et, &pkt[off..])
        }
        113 => {
            // Linux SLL
            if pkt.len() < 16 {
                let _ = write!(out, "SLL_TRUNC");
                return;
            }
            (u16::from_be_bytes([pkt[14], pkt[15]]), &pkt[16..])
        }
        276 => {
            // Linux SLL2
            if pkt.len() < 20 {
                let _ = write!(out, "SLL2_TRUNC");
                return;
            }
            (u16::from_be_bytes([pkt[0], pkt[1]]), &pkt[20..])
        }
        101 | 12 => {
            // Raw IP
            let v = pkt.first().map(|b| b >> 4).unwrap_or(0);
            let et = match v {
                4 => 0x0800,
                6 => 0x86dd,
                _ => 0,
            };
            (et, pkt)
        }
        0 => {
            // BSD Loopback
            if pkt.len() < 4 {
                let _ = write!(out, "LOOP_TRUNC");
                return;
            }
            let fam = u32::from_ne_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            let et = match fam {
                2 => 0x0800,
                24 | 28 | 30 => 0x86dd,
                _ => 0,
            };
            (et, &pkt[4..])
        }
        147..=162 => {
            let _ = write!(out, "USER_DLT_{linktype}");
            if let Some(snip) = ascii_snippet(pkt, 48) {
                let _ = write!(out, " {snip}");
            }
            return;
        }
        _ => {
            let _ = write!(out, "DLT_{linktype}");
            return;
        }
    };

    match ethertype {
        0x0800 => summarize_ipv4(l3, out),
        0x86dd => summarize_ipv6(l3, out),
        0x0806 => {
            let op = if l3.len() >= 8 {
                u16::from_be_bytes([l3[6], l3[7]])
            } else {
                0
            };
            let _ = write!(out, "ARP op={op}");
        }
        other => {
            let _ = write!(out, "ETHERTYPE_0x{other:04x}");
        }
    }
}

fn summarize_ipv4(ip: &[u8], out: &mut String) {
    use std::fmt::Write as _;
    if ip.len() < 20 {
        let _ = write!(out, "IPv4_TRUNC");
        return;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        let _ = write!(out, "IPv4_BAD_IHL");
        return;
    }
    let proto = ip[9];
    let src = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
    let dst = format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]);
    summarize_l4(proto, &src, &dst, &ip[ihl..], out);
}

fn summarize_ipv6(ip: &[u8], out: &mut String) {
    use std::fmt::Write as _;
    if ip.len() < 40 {
        let _ = write!(out, "IPv6_TRUNC");
        return;
    }
    let proto = ip[6];
    let src = format_ipv6(&ip[8..24]);
    let dst = format_ipv6(&ip[24..40]);
    summarize_l4(proto, &src, &dst, &ip[40..], out);
}

fn format_ipv6(b: &[u8]) -> String {
    format!(
        "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
        u16::from_be_bytes([b[0], b[1]]),
        u16::from_be_bytes([b[2], b[3]]),
        u16::from_be_bytes([b[4], b[5]]),
        u16::from_be_bytes([b[6], b[7]]),
        u16::from_be_bytes([b[8], b[9]]),
        u16::from_be_bytes([b[10], b[11]]),
        u16::from_be_bytes([b[12], b[13]]),
        u16::from_be_bytes([b[14], b[15]]),
    )
}

fn summarize_l4(proto: u8, src: &str, dst: &str, l4: &[u8], out: &mut String) {
    use std::fmt::Write as _;
    match proto {
        6 => {
            if l4.len() < 20 {
                let _ = write!(out, "TCP {src} -> {dst} TRUNC");
                return;
            }
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let hdr_len = ((l4[12] >> 4) as usize) * 4;
            let flags = l4[13];
            let mut fstr = String::new();
            for (bit, name) in [
                (0x02, "SYN"),
                (0x10, "ACK"),
                (0x01, "FIN"),
                (0x04, "RST"),
                (0x08, "PSH"),
            ] {
                if flags & bit != 0 {
                    if !fstr.is_empty() {
                        fstr.push(',');
                    }
                    fstr.push_str(name);
                }
            }
            if fstr.is_empty() {
                fstr.push_str("NONE");
            }
            let _ = write!(out, "TCP {src}:{sp} -> {dst}:{dp} [{fstr}]");
            if hdr_len >= 20
                && l4.len() > hdr_len
                && let Some(snip) = ascii_http_or_sip(&l4[hdr_len..])
            {
                let _ = write!(out, " {snip}");
            }
        }
        17 => {
            if l4.len() < 8 {
                let _ = write!(out, "UDP {src} -> {dst} TRUNC");
                return;
            }
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let app = match (sp, dp) {
                (53, _) | (_, 53) => "DNS",
                (67, _) | (68, _) | (_, 67) | (_, 68) => "DHCP",
                (2123, _) | (_, 2123) => "GTPC",
                (2152, _) | (_, 2152) => "GTPU",
                (5060, _) | (5061, _) | (_, 5060) | (_, 5061) => "SIP",
                (443, _) | (_, 443) => "QUIC",
                _ => "UDP",
            };
            let _ = write!(out, "{app} {src}:{sp} -> {dst}:{dp}");
            if app == "SIP"
                && l4.len() > 8
                && let Some(snip) = ascii_http_or_sip(&l4[8..])
            {
                let _ = write!(out, " {snip}");
            }
        }
        132 => {
            if l4.len() < 12 {
                let _ = write!(out, "SCTP {src} -> {dst} TRUNC");
                return;
            }
            let sp = u16::from_be_bytes([l4[0], l4[1]]);
            let dp = u16::from_be_bytes([l4[2], l4[3]]);
            let mut info = "CHUNK";
            let mut app = "SCTP";
            if l4.len() >= 16 {
                let ctype = l4[12];
                info = match ctype {
                    0 => "DATA",
                    1 => "INIT",
                    2 => "INIT_ACK",
                    3 => "SACK",
                    4 => "HEARTBEAT",
                    6 => "ABORT",
                    7 => "SHUTDOWN",
                    8 => "SHUTDOWN_ACK",
                    9 => "ERROR",
                    _ => "CHUNK",
                };
                if ctype == 0 && l4.len() >= 28 {
                    let ppid = u32::from_be_bytes([l4[24], l4[25], l4[26], l4[27]]);
                    app = match ppid {
                        18 => "S1AP",
                        27 => "X2AP",
                        46 | 47 => "DIAMETER",
                        60 => "NGAP",
                        61 => "XNAP",
                        62 => "F1AP",
                        70..=72 => "E2AP",
                        _ => "SCTP",
                    };
                }
            }
            let _ = write!(out, "{app} {src}:{sp} -> {dst}:{dp} {info}");
        }
        1 => {
            let (ty, code) = if l4.len() >= 2 {
                (l4[0], l4[1])
            } else {
                (0, 0)
            };
            let _ = write!(out, "ICMP {src} -> {dst} type={ty} code={code}");
        }
        58 => {
            let (ty, code) = if l4.len() >= 2 {
                (l4[0], l4[1])
            } else {
                (0, 0)
            };
            let _ = write!(out, "ICMPv6 {src} -> {dst} type={ty} code={code}");
        }
        other => {
            let _ = write!(out, "IP_PROTO_{other} {src} -> {dst}");
        }
    }
}

fn ascii_http_or_sip(payload: &[u8]) -> Option<String> {
    let prefixes: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"HTTP/",
        b"INVITE ",
        b"SIP/",
        b"REGISTER ",
        b"BYE ",
        b"ACK ",
        b"CANCEL ",
    ];
    if !prefixes.iter().any(|p| payload.starts_with(p)) {
        return None;
    }
    ascii_snippet(payload, 64)
}

fn ascii_snippet(payload: &[u8], max_len: usize) -> Option<String> {
    let end = payload
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(payload.len())
        .min(max_len);
    let slice = &payload[..end];
    if slice.is_empty() || !slice.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    String::from_utf8(slice.to_vec()).ok()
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

    #[test]
    fn decodes_classic_pcap_and_pcapng_and_handles_truncation() {
        // Classic LE PCAP with 1 SCTP NGAP packet
        let mut pcap = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        // Ethernet (14) + IPv4 SCTP (20) + SCTP common (12) + DATA chunk header (16) = 62
        let mut pkt = vec![0u8; 62];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt[14] = 0x45;
        pkt[23] = 132; // SCTP
        pkt[26..30].copy_from_slice(&[10, 0, 0, 1]);
        pkt[30..34].copy_from_slice(&[10, 0, 0, 2]);
        pkt[34..36].copy_from_slice(&38412u16.to_be_bytes());
        pkt[36..38].copy_from_slice(&38412u16.to_be_bytes());
        pkt[46] = 0; // DATA chunk
        pkt[58..62].copy_from_slice(&60u32.to_be_bytes()); // PPID=60 (NGAP)

        pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        pcap.extend_from_slice(&123_000u32.to_le_bytes());
        pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&pkt);
        // Append truncated trailing packet header to verify graceful stop
        pcap.extend_from_slice(&[1, 2, 3, 4, 5]);

        assert!(is_pcap_magic(&pcap));
        let mut out = Vec::new();
        let n = decode_pcap_reader(pcap.as_slice(), &mut out).unwrap();
        assert!(n > 0);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("[PCAP] NGAP 10.0.0.1:38412 -> 10.0.0.2:38412 DATA len=62"));

        // Minimal PCAPNG SHB + truncated tail should not panic or error
        let shb_only = [
            0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 28, 0, 0, 0,
        ];
        assert!(is_pcap_magic(&shb_only));
        let mut out2 = Vec::new();
        assert_eq!(decode_pcap_reader(&shb_only[..], &mut out2).unwrap(), 0);
    }
}
