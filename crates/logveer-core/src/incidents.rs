//! Incident inventory: crashes, ANRs, kills and system restarts found in the
//! failing log, grouped and ranked, with the target app they concern.
//!
//! On a whole-device Android log (logcat, bugreport) the failure the user
//! reports is nearly always one of a few well-known records: a Java crash
//! (`FATAL EXCEPTION` + `Process:`), a native crash (`Fatal signal` and the
//! tombstone header `pid: … >>> pkg <<<`), an ANR (`ANR in`, `am_anr`), an
//! app killed (`am_crash`, `am_proc_died`, low-memory killer) or the whole
//! system restarting (`system_server` crash, watchdog, `DeadSystemException`,
//! kernel panic). These records are easy to recognise; what matters is
//! picking the right one among dozens from other apps and from weeks ago, and
//! showing it whole (process, exception, every `Caused by`, the app's own
//! frames, and the kernel / binder errors just before it).
//!
//! # How
//!
//! 1. **Candidates.** One pass over the entries keeps those whose template
//!    pattern or tag can start an incident (a few thousand at most); only
//!    their text is read.
//! 2. **Occurrences.** Each candidate is classified with a few lines of
//!    context (process, pid, signal / exception, abort message). A native
//!    crash's `Fatal signal` line and its tombstone header become one
//!    occurrence; `am_crash` / `am_anr` repeating a crash or ANR already seen
//!    are dropped; `DeadSystemException` crashes of many apps within a minute
//!    become one system restart.
//! 3. **Groups.** Occurrences of the same kind, process and signature
//!    (exception or signal with numbers masked) form one incident; the
//!    earliest timestamped occurrence represents it.
//! 4. **Target app.** Given (`--app`), else named in the problem description,
//!    else the app of the latest crash / ANR, else the last app brought to the
//!    foreground.
//! 5. **Score.** Kind, target app (×4), recency, repetitions, the problem
//!    description (words, time) and whether the same incident also happens in
//!    a good log (×0.5).
//!
//! [`excerpt`] then reads one incident's full record for the clue pack.

use crate::Result;
use crate::analysis::{Analysis, FileRef};
use crate::drain::Drain;
use crate::hint::{self, ProblemHint};
use crate::indexer;
use crate::models::IndexedLogFile;
use crate::timestamp::parse_line_prefix;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    JavaCrash,
    NativeCrash,
    Anr,
    /// `am_crash` without a crash record of its own.
    CrashEvent,
    LowMemoryKill,
    ProcessDied,
    SystemRestart,
}

impl IncidentKind {
    fn weight(self) -> f32 {
        match self {
            Self::JavaCrash | Self::NativeCrash => 1.0,
            Self::Anr => 0.9,
            Self::SystemRestart => 1.1,
            Self::CrashEvent => 0.6,
            Self::LowMemoryKill => 0.35,
            Self::ProcessDied => 0.2,
        }
    }
    /// A crash or ANR: what a "the app crashed / froze" report is about.
    pub fn is_primary(self) -> bool {
        matches!(self, Self::JavaCrash | Self::NativeCrash | Self::Anr)
    }
    pub fn id(self) -> &'static str {
        match self {
            Self::JavaCrash => "java_crash",
            Self::NativeCrash => "native_crash",
            Self::Anr => "anr",
            Self::CrashEvent => "crash_event",
            Self::LowMemoryKill => "low_memory_kill",
            Self::ProcessDied => "process_died",
            Self::SystemRestart => "system_restart",
        }
    }
}

/// One incident: all occurrences of the same kind, process and signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub kind: IncidentKind,
    /// Package / process name (`system_server` for system restarts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Time of the representative occurrence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<i64>,
    /// Raw lines (1-based) of the representative occurrence: first line of
    /// the record, and its last line when the record was read (else equal).
    pub start_line: usize,
    pub end_line: usize,
    /// Exception / signal / reason, one line.
    pub headline: String,
    /// Distinct occurrences (copies of one crash in several buffers of a
    /// bugreport, seconds apart, count once).
    pub occurrences: usize,
    /// First line of every copy, ascending (at most 20).
    pub lines: Vec<usize>,
    /// Concerns the target app.
    pub target: bool,
    /// The same incident (kind, process, signature) occurs in a good log.
    #[serde(default)]
    pub in_good: bool,
    /// For system restarts: apps that died with it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected: Vec<String>,
    pub score: f32,
    #[serde(skip)]
    pub(crate) entry: usize,
    #[serde(skip)]
    pub(crate) entries: Vec<usize>,
    #[serde(skip)]
    sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSource {
    /// `--app` / the `app` parameter.
    Given,
    /// Named in the problem description.
    Description,
    /// App of the latest crash or ANR.
    LatestCrash,
    /// Last app brought to the foreground.
    Foreground,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetApp {
    pub package: String,
    pub source: TargetSource,
}

#[derive(Debug, Clone, Default)]
pub struct IncidentOptions {
    /// Target app; `None` or `"auto"` to find it.
    pub app: Option<String>,
    pub hint: Option<ProblemHint>,
    /// When the log was captured (e.g. bugreport time), for recency.
    pub capture_time_ms: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct IncidentScan {
    /// Best first.
    pub incidents: Vec<Incident>,
    pub target: Option<TargetApp>,
}

// ---------------------------------------------------------------------------
// Lines

/// One raw line with its logcat-style prefix fields (continuation lines of
/// an entry inherit them).
#[derive(Debug, Clone)]
pub(crate) struct RLine {
    pub line_no: usize,
    pub entry: usize,
    pub text: String,
    msg_start: usize,
    pub pid: Option<u32>,
    pub tag: Option<String>,
    pub level: Option<u8>,
    pub ts: Option<i64>,
}

impl RLine {
    pub fn msg(&self) -> &str {
        self.text.get(self.msg_start..).unwrap_or("")
    }
}

/// Log level letter in a prefix: a lone `V/D/I/W/E/F/A` token or `E/Tag`.
fn level_of(head: &str) -> Option<u8> {
    for w in head.split_whitespace() {
        let b = w.as_bytes();
        if (b.len() == 1 || (b.len() >= 2 && b[1] == b'/'))
            && matches!(b[0], b'V' | b'D' | b'I' | b'W' | b'E' | b'F' | b'A')
        {
            return Some(b[0]);
        }
    }
    None
}

fn read_lines(f: &IndexedLogFile, start: usize, end: usize) -> Result<Vec<RLine>> {
    let end = end.min(f.entry_templates.len());
    if start >= end {
        return Ok(Vec::new());
    }
    let texts = indexer::read_entry_texts(f, start, end)?;
    let mut out = Vec::new();
    for (k, t) in texts.into_iter().enumerate() {
        let e = start + k;
        let base = f.line_no(e);
        let ts = f.entry_timestamps.get(e);
        let mut head: Option<(Option<u32>, Option<String>, Option<u8>)> = None;
        for (j, l) in t.lines().enumerate() {
            let l = l.trim_end();
            let (pid, tag, level, ms) = match &head {
                None => {
                    let p = parse_line_prefix(l);
                    let mut ms = if l.is_char_boundary(p.message_start) {
                        p.message_start
                    } else {
                        0
                    };
                    let (mut pid, mut tag, mut lv) = (p.pid, p.module, level_of(&l[..ms]));
                    // Bugreport logcat: `[uid] pid tid L tag: msg` after the
                    // time, which the generic prefix parser leaves in the
                    // message.
                    if pid.is_none()
                        && let Some(c) = re_logcat_head().captures(&l[ms..])
                    {
                        pid = c[1].parse().ok();
                        lv = Some(c[3].as_bytes()[0]);
                        tag = Some(c[4].trim().to_owned());
                        ms += c.get(0).map_or(0, |m| m.end());
                    }
                    head = Some((pid, tag.clone(), lv));
                    (pid, tag, lv, ms)
                }
                Some((p, t, lv)) => (*p, t.clone(), *lv, 0),
            };
            out.push(RLine {
                line_no: base + j,
                entry: e,
                text: l.to_owned(),
                msg_start: ms,
                pid,
                tag,
                level,
                ts,
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Patterns

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("valid regex"))
}

macro_rules! regex {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            re(&R, $pat)
        }
    };
}

regex!(
    re_logcat_head,
    r"^\s*(?:[\w-]+\s+)?(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:]*?)\s*: ?"
);
regex!(re_process, r"^\s*Process: ([^\s,]+), PID: (\d+)");
regex!(
    re_signal,
    r"Fatal signal (\d+) \((\w+)\).*?\bpid (\d+) \(([^)]*)\)"
);
regex!(re_tomb, r"pid: (\d+), tid: \d+, name: .*?>>> (\S+) <<<");
regex!(re_anr, r"\bANR in ([\w.:$-]+)");
regex!(re_am_anr, r"^\[\d+,(\d+),([^,\]]+),[^,\]]*,([^\]]*)");
regex!(
    re_am_crash,
    r"^\[(\d+),-?\d+,([^,\]]+),[^,\]]*,([^,\]]*),([^,\]]*)"
);
regex!(re_am_died, r"^\[\d+,(\d+),([^,\]]+)");
regex!(re_lmk, r"Kill(?:ing)? '([^']+)' \((\d+)\)");
regex!(
    re_subject,
    r"^\s*Subject: (.*\bInput dispatching timed out\b.*)"
);
regex!(
    re_subject_app,
    r"\b([A-Za-z][\w]*(?:\.[\w]+)+)(?::[\w.]+)?/"
);
regex!(
    re_win_death,
    r"WIN DEATH: Window\{\S+ u\d+ ([A-Za-z][\w]*(?:\.[\w]+)+)(?::[\w.]+)?/"
);
regex!(
    re_kill_stop,
    r"Killing (\d+):([A-Za-z][\w]*(?:\.[\w]+)+)(?::[\w.]+)?/\S+ \(adj -?\d+\): (stop \S+ due to .*)"
);
regex!(
    re_system,
    r"WATCHDOG KILLING SYSTEM PROCESS|FATAL EXCEPTION IN SYSTEM PROCESS|Kernel panic|kernel BUG at|Unable to handle kernel|DeadSystemException"
);
regex!(re_mask, r"0x[0-9a-fA-F]+|[0-9a-fA-F]{8,}|\d+");
regex!(
    re_related,
    r"(?i)binder_alloc|transaction failed|FAILED BINDER TRANSACTION|TransactionTooLarge|avc: +denied|lowmemorykiller|\blmkd\b|out of memory|oom_reaper|oom-kill|Killed process|Watchdog|DeadObjectException|kernel panic|SurfaceFlinger.*died|died, restarting"
);

const PATTERN_TRIGGERS: &[&str] = &[
    "FATAL EXCEPTION",
    "Fatal signal",
    ">>>",
    "ANR in",
    "DeadSystemException",
    "WATCHDOG KILLING",
    "Kernel panic",
    "kernel BUG",
    "Unable to handle kernel",
    "lowmemorykiller",
    "am_crash",
    "am_anr",
    "Input dispatching timed out",
];

/// Frequent and rarely decisive (every process exit, every kill): kept
/// apart so they cannot crowd out crashes.
const MINOR_TRIGGERS: &[&str] = &[
    "am_proc_died",
    "lmkd",
    "Kill '",
    "WIN DEATH: Window{",
    "): stop ",
];

/// Signatures of process deaths seen only in system lines about the app
/// (window death, a kill to stop a package): kept for the target app only.
const SIG_WIN_DEATH: &str = "win_death";
const SIG_KILLED: &str = "killed";

fn mask(s: &str) -> String {
    let m = re_mask().replace_all(s, "#");
    m.chars().take(100).collect()
}

fn package_like(p: &str) -> bool {
    p.contains('.') && !p.starts_with('/') && !p.starts_with('<') && !p.contains(' ')
}

/// `process` is `target` or one of its processes; native crash lines carry
/// only the last 15 characters of the name.
pub fn process_matches(process: &str, target: &str) -> bool {
    if target.is_empty() {
        return false;
    }
    process == target
        || process
            .strip_prefix(target)
            .is_some_and(|r| r.starts_with(':'))
        || (process.len() >= 8 && process.len() <= 15 && target.ends_with(process))
}

// ---------------------------------------------------------------------------
// Occurrences

#[derive(Debug, Clone)]
struct Occ {
    kind: IncidentKind,
    process: Option<String>,
    pid: Option<u32>,
    ts: Option<i64>,
    entry: usize,
    line_no: usize,
    sig: String,
    headline: String,
    /// A crash caused by the system dying (`DeadSystemException`).
    dead_system: bool,
}

const MAX_CANDIDATES: usize = 8000;
const MAX_MINOR: usize = 1500;

fn re_trigger() -> &'static regex::bytes::Regex {
    static R: OnceLock<regex::bytes::Regex> = OnceLock::new();
    R.get_or_init(|| {
        let alts: Vec<String> = PATTERN_TRIGGERS
            .iter()
            .chain(MINOR_TRIGGERS)
            .map(|t| regex::escape(t))
            .collect();
        regex::bytes::Regex::new(&alts.join("|")).expect("valid regex")
    })
}

/// Call `on_match(offset, bytes)` for every match of `re` in the text of
/// the file's entries (a literal scan of the source bytes, in chunks).
fn scan_bytes(
    f: &IndexedLogFile,
    re: &regex::bytes::Regex,
    mut on_match: impl FnMut(u64, &[u8]),
) -> Result<()> {
    use std::io::Read;
    let offs = &f.entry_offsets;
    let Some(&(last_off, last_len)) = offs.last() else {
        return Ok(());
    };
    let (base, end) = (offs[0].0, last_off + u64::from(last_len));
    match &f.source {
        crate::models::LogSource::Memory(b) => {
            let s = (base as usize).min(b.len());
            let e = (end as usize).min(b.len());
            for m in re.find_iter(&b[s..e]) {
                on_match(base + m.start() as u64, m.as_bytes());
            }
        }
        src => {
            let Some(path) = src.disk_path() else {
                return Ok(());
            };
            let mut file = std::fs::File::open(path)?;
            if base > 0 {
                use std::io::{Seek, SeekFrom};
                file.seek(SeekFrom::Start(base))?;
            }
            const CHUNK: usize = 8 << 20;
            const KEEP: usize = 256;
            let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + KEEP);
            let mut buf_start = base;
            let mut read_to = base;
            let mut chunk = vec![0u8; CHUNK];
            while read_to < end {
                let want = CHUNK.min((end - read_to) as usize);
                let n = file.read(&mut chunk[..want])?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                read_to += n as u64;
                // Matches starting in the carried-over tail were seen
                // already unless they cross into the new bytes.
                for m in re.find_iter(&buf) {
                    if buf_start + (m.end() as u64) > read_to - n as u64 {
                        on_match(buf_start + m.start() as u64, m.as_bytes());
                    }
                }
                let keep = buf.len().min(KEEP);
                let cut = buf.len() - keep;
                buf.drain(..cut);
                buf_start += cut as u64;
            }
        }
    }
    Ok(())
}

/// Entries whose raw text contains a trigger word. A literal scan of the
/// bytes: Drain templates cannot be trusted here (`FATAL EXCEPTION: main`
/// may share a template with any other line of the same shape).
fn candidates(f: &IndexedLogFile) -> Result<Vec<usize>> {
    let offs = &f.entry_offsets;
    let mut major: Vec<usize> = Vec::new();
    let mut minor: Vec<usize> = Vec::new();
    scan_bytes(f, re_trigger(), |pos, word| {
        let e = offs.partition_point(|o| o.0 <= pos).saturating_sub(1);
        let is_minor = MINOR_TRIGGERS.iter().any(|t| t.as_bytes() == word);
        let v = if is_minor { &mut minor } else { &mut major };
        if v.last() != Some(&e) {
            v.push(e);
        }
    })?;
    // Too many: timestamped log lines first (dump sections without time,
    // such as dropbox copies, repeat old crashes by the thousand), then the
    // last ones (old history comes first in most dumps).
    let trim = |v: &mut Vec<usize>, cap: usize| {
        if v.len() <= cap {
            return;
        }
        let (mut timed, untimed): (Vec<usize>, Vec<usize>) = v
            .iter()
            .partition(|&&e| f.entry_timestamps.get(e).is_some());
        if timed.len() > cap {
            timed.drain(..timed.len() - cap);
        } else {
            let room = cap - timed.len();
            timed.extend(&untimed[untimed.len() - room.min(untimed.len())..]);
        }
        timed.sort_unstable();
        *v = timed;
    };
    trim(&mut major, MAX_CANDIDATES);
    trim(&mut minor, MAX_MINOR);
    major.extend(minor);
    major.sort_unstable();
    major.dedup();
    Ok(major)
}

fn detect(f: &IndexedLogFile) -> Result<Vec<Occ>> {
    let cands = candidates(f)?;
    let mut occs: Vec<Occ> = Vec::new();
    let mut last_java_entry = None;
    for &e in &cands {
        let ls = read_lines(f, e, e + 1)?;
        let Some(first) = ls.first().cloned() else {
            continue;
        };
        // `Subject:` line of an ANR trace file (`data/anr/anr_*`); lines
        // without time there are merged into one entry, so look at all.
        if let Some((l, subject)) = ls.iter().find_map(|l| {
            re_subject()
                .captures(l.msg())
                .map(|c| (l, c[1].trim().to_owned()))
        }) {
            if let Some(name) = re_subject_app()
                .captures(&subject)
                .map(|a| a[1].to_owned())
                .filter(|n| package_like(n))
            {
                occs.push(Occ {
                    kind: IncidentKind::Anr,
                    process: Some(name.clone()),
                    pid: l.pid,
                    ts: l.ts,
                    entry: e,
                    line_no: l.line_no,
                    sig: mask(&subject),
                    headline: format!("ANR in {name}: {subject}"),
                    dead_system: false,
                });
            }
            continue;
        }
        let msg = first.msg().to_owned();
        let tag = first.tag.as_deref().unwrap_or("");
        let base = |kind, process: Option<String>, pid, sig: String, headline: String| Occ {
            kind,
            process,
            pid,
            ts: first.ts,
            entry: e,
            line_no: first.line_no,
            sig,
            headline,
            dead_system: false,
        };
        if msg.contains("FATAL EXCEPTION") {
            let ls = read_lines(f, e, e + 6)?;
            let system = msg.contains("IN SYSTEM PROCESS");
            let mut process = None;
            let mut pid = first.pid;
            let mut exc = String::new();
            let mut it = ls.iter().skip(1);
            for l in it.by_ref() {
                if let Some(c) = re_process().captures(l.msg()) {
                    process = Some(c[1].to_owned());
                    pid = c[2].parse().ok().or(pid);
                    break;
                }
            }
            for l in it {
                let m = l.msg().trim();
                if !m.is_empty() {
                    exc = m.to_owned();
                    break;
                }
            }
            if process.is_none() && system {
                process = Some("system_server".into());
            }
            let dead = exc.contains("DeadSystemException");
            let kind = if system || process.as_deref() == Some("system_server") {
                IncidentKind::SystemRestart
            } else {
                IncidentKind::JavaCrash
            };
            let mut o = base(kind, process, pid, mask(exc_class(&exc)), exc.clone());
            o.dead_system = dead;
            if dead {
                o.kind = IncidentKind::SystemRestart;
            }
            if o.headline.is_empty() {
                o.headline = msg.trim().to_owned();
            }
            last_java_entry = Some(e);
            occs.push(o);
        } else if let Some(c) = re_signal().captures(&msg) {
            let pid: Option<u32> = c[3].parse().ok();
            let name = c[4].to_owned();
            let kind = if name == "system_server" {
                IncidentKind::SystemRestart
            } else {
                IncidentKind::NativeCrash
            };
            occs.push(base(
                kind,
                Some(name),
                pid,
                c[2].to_owned(),
                msg.trim().to_owned(),
            ));
        } else if let Some(c) = re_tomb().captures(&msg) {
            let pid: Option<u32> = c[1].parse().ok();
            let name = c[2].to_owned();
            // Signal and abort message from the next lines.
            let ls = read_lines(f, e, e + 20)?;
            let mut sig = String::new();
            let mut abort = String::new();
            for l in &ls[1..] {
                let m = l.msg().trim();
                if let Some(r) = m.strip_prefix("signal ") {
                    sig = r.split(['(', ')']).nth(1).unwrap_or("").to_owned();
                } else if let Some(r) = m.strip_prefix("Abort message: ") {
                    abort = r.to_owned();
                } else if m.starts_with("backtrace:") || m.starts_with("#00 ") {
                    break;
                }
            }
            // Merge into the `Fatal signal` occurrence of the same pid.
            if let Some(o) = occs.iter_mut().rev().take(50).find(|o| {
                o.pid == pid
                    && o.kind != IncidentKind::JavaCrash
                    && o.entry + 800 >= e
                    && o.headline.contains("Fatal signal")
                    && !o.sig.contains('|')
            }) {
                if o.kind == IncidentKind::NativeCrash && name == "system_server" {
                    o.kind = IncidentKind::SystemRestart;
                }
                o.process = Some(name);
                o.sig = format!("{}|{}", o.sig, mask(&abort));
                continue;
            }
            let kind = if name == "system_server" {
                IncidentKind::SystemRestart
            } else {
                IncidentKind::NativeCrash
            };
            let head = if sig.is_empty() && abort.is_empty() {
                msg.trim().to_owned()
            } else if abort.is_empty() {
                format!("signal {sig}")
            } else {
                format!("signal {sig}, abort: {abort}")
            };
            occs.push(base(
                kind,
                Some(name),
                pid,
                format!("{sig}|{}", mask(&abort)),
                head,
            ));
        } else if let Some(c) = re_anr().captures(&msg) {
            let name = c[1].trim_end_matches(':').to_owned();
            if !package_like(&name) && !name.contains("system") {
                continue;
            }
            let ls = read_lines(f, e, e + 8)?;
            let reason = ls
                .iter()
                .find_map(|l| l.msg().trim().strip_prefix("Reason: ").map(str::to_owned))
                .unwrap_or_default();
            let pid = ls
                .iter()
                .find_map(|l| l.msg().trim().strip_prefix("PID: ")?.parse().ok());
            let head = if reason.is_empty() {
                msg.trim().to_owned()
            } else {
                format!("ANR in {name}: {reason}")
            };
            occs.push(base(
                IncidentKind::Anr,
                Some(name),
                pid,
                mask(&reason),
                head,
            ));
        } else if let Some(c) = re_win_death().captures(&msg) {
            let name = c[1].to_owned();
            occs.push(base(
                IncidentKind::ProcessDied,
                Some(name.clone()),
                None,
                SIG_WIN_DEATH.into(),
                format!("window died: {name}"),
            ));
        } else if let Some(c) = re_kill_stop().captures(&msg) {
            let name = c[2].to_owned();
            occs.push(base(
                IncidentKind::ProcessDied,
                Some(name.clone()),
                c[1].parse().ok(),
                SIG_KILLED.into(),
                format!("process killed: {name} ({})", c[3].trim()),
            ));
        } else if tag == "am_anr" {
            if let Some(c) = re_am_anr().captures(msg.trim()) {
                let name = c[2].to_owned();
                let reason = c[3].to_owned();
                occs.push(base(
                    IncidentKind::Anr,
                    Some(name.clone()),
                    c[1].parse().ok(),
                    mask(&reason),
                    format!("ANR in {name}: {reason}"),
                ));
            }
        } else if tag == "am_crash" {
            if let Some(c) = re_am_crash().captures(msg.trim()) {
                let exc = c[3].to_owned();
                let m = c[4].to_owned();
                occs.push(base(
                    IncidentKind::CrashEvent,
                    Some(c[2].to_owned()),
                    c[1].parse().ok(),
                    mask(&exc),
                    format!("{exc}: {m}"),
                ));
            }
        } else if tag == "am_proc_died" {
            if let Some(c) = re_am_died().captures(msg.trim()) {
                occs.push(base(
                    IncidentKind::ProcessDied,
                    Some(c[2].to_owned()),
                    c[1].parse().ok(),
                    String::new(),
                    format!("process died: {}", &c[2]),
                ));
            }
        } else if let Some(c) = re_lmk().captures(&msg) {
            if tag == "lmkd" || tag == "lowmemorykiller" || msg.contains("lowmemorykiller") {
                occs.push(base(
                    IncidentKind::LowMemoryKill,
                    Some(c[1].to_owned()),
                    c[2].parse().ok(),
                    String::new(),
                    msg.trim().to_owned(),
                ));
            }
        } else if re_system().is_match(&msg) {
            // A DeadSystemException line inside a crash record read above
            // is part of that crash.
            if msg.contains("DeadSystemException")
                && last_java_entry.is_some_and(|j: usize| e <= j + 6)
            {
                continue;
            }
            let mut o = base(
                IncidentKind::SystemRestart,
                Some("system_server".into()),
                first.pid,
                String::new(),
                msg.trim().to_owned(),
            );
            o.dead_system = msg.contains("DeadSystemException");
            occs.push(o);
        }
    }
    Ok(dedup_events(occs))
}

/// `java.lang.RuntimeException: Unable to …` → `java.lang.RuntimeException`.
fn exc_class(exc: &str) -> &str {
    let head = exc.split(": ").next().unwrap_or(exc);
    if head.len() < 160 { head } else { exc }
}

/// Drop `am_crash` / `am_anr` events that repeat a crash or ANR record, and
/// fold system-restart signs a minute apart into one.
fn dedup_events(mut occs: Vec<Occ>) -> Vec<Occ> {
    let near = |a: &Occ, b: &Occ, ms: i64| match (a.ts, b.ts) {
        (Some(x), Some(y)) => (x - y).abs() <= ms,
        _ => false,
    };
    let same_proc = |a: &Occ, b: &Occ| match (&a.process, &b.process) {
        (Some(x), Some(y)) => process_matches(x, y) || process_matches(y, x),
        _ => false,
    };
    let mut keep = vec![true; occs.len()];
    for i in 0..occs.len() {
        let o = &occs[i];
        let dup = match o.kind {
            IncidentKind::CrashEvent => occs.iter().any(|p| {
                matches!(p.kind, IncidentKind::JavaCrash | IncidentKind::NativeCrash)
                    && same_proc(o, p)
                    && near(o, p, 5_000)
            }),
            IncidentKind::Anr if o.headline.contains("ANR in") && !o.sig.is_empty() => false,
            IncidentKind::Anr => occs.iter().enumerate().any(|(j, p)| {
                j != i
                    && p.kind == IncidentKind::Anr
                    && j < i
                    && same_proc(o, p)
                    && near(o, p, 20_000)
            }),
            _ => false,
        };
        keep[i] = !dup;
    }
    let mut k = keep.into_iter();
    occs.retain(|_| k.next().unwrap_or(true));

    // System restarts: one per minute (by time; untimestamped ones by
    // position), the cause first when one is seen.
    let mut out: Vec<Occ> = Vec::with_capacity(occs.len());
    let mut restart: Vec<(usize, Vec<String>)> = Vec::new();
    for o in occs {
        if o.kind != IncidentKind::SystemRestart {
            out.push(o);
            continue;
        }
        let victim = o
            .process
            .clone()
            .filter(|_| o.dead_system)
            .filter(|p| p != "system_server");
        if let Some((idx, victims)) = restart.iter_mut().rev().find(|(i, _)| {
            let p = &out[*i];
            near(p, &o, 60_000) || (p.ts.is_none() && o.ts.is_none() && o.entry <= p.entry + 400)
        }) {
            let cur = &mut out[*idx];
            if let Some(v) = victim
                && !victims.contains(&v)
            {
                victims.push(v);
            }
            // Prefer the cause (watchdog, system_server crash, kernel) as
            // the headline; keep the earliest line as the start.
            if cur.dead_system && !o.dead_system {
                cur.headline = o.headline.clone();
                cur.dead_system = false;
            }
            continue;
        }
        let mut o = o;
        o.process = Some("system_server".into());
        o.sig = String::new();
        let mut victims = Vec::new();
        if let Some(v) = victim {
            victims.push(v);
        }
        restart.push((out.len(), victims));
        out.push(o);
    }
    for (idx, victims) in restart {
        if !victims.is_empty() {
            let o = &mut out[idx];
            o.headline = format!(
                "{} [{} app(s) died: {}]",
                o.headline,
                victims.len(),
                victims
                    .iter()
                    .take(6)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Groups, target, score

fn group(occs: Vec<Occ>) -> Vec<Incident> {
    let mut map: HashMap<(IncidentKind, String, String), usize> = HashMap::new();
    let mut out: Vec<(Incident, Vec<Occ>)> = Vec::new();
    for o in occs {
        let key = (o.kind, o.process.clone().unwrap_or_default(), o.sig.clone());
        let i = *map.entry(key).or_insert_with(|| {
            out.push((
                Incident {
                    kind: o.kind,
                    process: o.process.clone(),
                    pid: None,
                    time_ms: None,
                    start_line: 0,
                    end_line: 0,
                    headline: String::new(),
                    occurrences: 0,
                    lines: Vec::new(),
                    target: false,
                    in_good: false,
                    affected: Vec::new(),
                    score: 0.0,
                    entry: 0,
                    entries: Vec::new(),
                    sig: o.sig.clone(),
                },
                Vec::new(),
            ));
            out.len() - 1
        });
        out[i].1.push(o);
    }
    out.into_iter()
        .map(|(mut inc, os)| {
            // Distinct occurrences: copies of one crash in several buffers
            // are seconds apart.
            let mut times: Vec<i64> = os.iter().filter_map(|o| o.ts).collect();
            times.sort_unstable();
            times.dedup_by(|a, b| *a - *b <= 3_000);
            // Without time, count processes: a tombstone repeats its header
            // for every thread.
            let untimed = os
                .iter()
                .filter(|o| o.ts.is_none())
                .map(|o| o.pid)
                .collect::<HashSet<_>>()
                .len();
            inc.occurrences = if times.is_empty() {
                untimed.max(1)
            } else {
                times.len()
            };
            let rep = os
                .iter()
                .filter(|o| o.ts.is_some())
                .min_by_key(|o| (o.ts, o.entry))
                .or_else(|| os.first())
                .expect("non-empty group");
            inc.pid = rep.pid;
            inc.time_ms = os.iter().filter_map(|o| o.ts).max();
            inc.start_line = rep.line_no;
            inc.end_line = rep.line_no;
            inc.headline = rep.headline.chars().take(300).collect();
            inc.entry = rep.entry;
            if inc.kind == IncidentKind::SystemRestart
                && let Some(i) = inc.headline.find(" [")
                && let Some(list) = inc.headline[i..].split(": ").nth(1)
            {
                inc.affected = list
                    .trim_end_matches(']')
                    .split(", ")
                    .map(str::to_owned)
                    .collect();
            }
            let mut ls: Vec<(usize, usize)> = os.iter().map(|o| (o.line_no, o.entry)).collect();
            ls.sort_unstable();
            inc.entries = ls.iter().map(|x| x.1).collect();
            inc.lines = ls.iter().take(20).map(|x| x.0).collect();
            inc
        })
        .collect()
}

/// Representative occurrence closest to a time (for a reported time).
fn closest_occurrence(f: &IndexedLogFile, inc: &mut Incident, target_ms: i64) {
    if let Some(&e) = inc.entries.iter().min_by_key(|&&e| {
        f.entry_timestamps
            .get(e)
            .map_or(i64::MAX, |t| (t - target_ms).abs())
    }) && f.entry_timestamps.get(e).is_some()
    {
        inc.entry = e;
        inc.start_line = f.line_no(e);
        inc.end_line = inc.start_line;
    }
}

fn foreground_app(f: &IndexedLogFile, drain: &Drain) -> Result<Option<String>> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = re(
        &RE,
        r"(?:START u0 \{[^}]*cmp=|Displayed |Start proc \d+:)([\w.]+)[/:\s]",
    );
    let mut cache: Vec<u8> = vec![0; drain.template_count() + 1];
    // Scan backwards; the last foreground app wins.
    for i in (0..f.entry_templates.len()).rev() {
        let t = f.entry_templates[i] as usize;
        let hit = match cache.get(t) {
            Some(0) => {
                let p = drain.template_pattern(t as u32);
                let v =
                    p.contains("START u0") || p.contains("Displayed ") || p.contains("Start proc ");
                cache[t] = if v { 2 } else { 1 };
                v
            }
            Some(&x) => x == 2,
            None => false,
        };
        if !hit {
            continue;
        }
        let t = indexer::read_entry_text(f, i)?;
        if let Some(c) = re.captures(&t)
            && package_like(&c[1])
        {
            return Ok(Some(c[1].to_owned()));
        }
    }
    Ok(None)
}

const NOT_TARGETS: &[&str] = &["system_server", "com.android.systemui", "android"];

/// System processes shared by many apps (`com.google.process.gapps`,
/// `android.process.media`) or the system itself: never the app a report
/// is about.
fn shared_process(p: &str) -> bool {
    let p = p.split(':').next().unwrap_or(p);
    NOT_TARGETS.contains(&p) || p.starts_with("android.process.") || p.contains(".process.")
}

/// Which of `names` (lower case) occur anywhere in the file's text, ignoring
/// case: lower-cased name → its first spelling in the log.
fn names_in_log(f: &IndexedLogFile, names: &[String]) -> Result<HashMap<String, String>> {
    let mut found = HashMap::new();
    if names.is_empty() {
        return Ok(found);
    }
    let alts: Vec<String> = names.iter().map(|n| regex::escape(n)).collect();
    let re = regex::bytes::RegexBuilder::new(&alts.join("|"))
        .case_insensitive(true)
        .build()
        .map_err(|e| crate::error::CoreError::InvalidArgument(e.to_string()))?;
    scan_bytes(f, &re, |_, m| {
        if found.len() < names.len() {
            let m = String::from_utf8_lossy(m).into_owned();
            found.entry(m.to_ascii_lowercase()).or_insert(m);
        }
    })?;
    Ok(found)
}

/// Find the incidents of the failing log, the target app and their order.
pub fn scan(an: &Analysis, opts: &IncidentOptions) -> Result<IncidentScan> {
    let bad = an.bad();
    let drain = an.drain();
    let occs = detect(bad)?;
    let mut incs = group(occs);

    // Same incident in a good log.
    let mut good_keys: HashSet<(IncidentKind, String, String)> = HashSet::new();
    if !incs.is_empty() {
        for g in 0..an.n_good() {
            let f = an.file(FileRef::Good(g))?;
            for o in detect(f)? {
                good_keys.insert((o.kind, o.process.unwrap_or_default(), o.sig));
            }
        }
    }
    for i in &mut incs {
        i.in_good =
            good_keys.contains(&(i.kind, i.process.clone().unwrap_or_default(), i.sig.clone()));
    }

    // Target app.
    let hint = opts.hint.as_ref().filter(|h| !h.is_empty());
    let given = opts
        .app
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty() && !a.eq_ignore_ascii_case(crate::analysis::AUTO_APP));
    let mut target = given.map(|p| TargetApp {
        package: p.to_owned(),
        source: TargetSource::Given,
    });
    if target.is_none()
        && let Some(h) = hint
        && !h.description.trim().is_empty()
    {
        // A package written in the description that the log knows of.
        let named: Vec<String> = hint::packages_in(&h.description)
            .into_iter()
            .filter(|p| !shared_process(p))
            .collect();
        let found = names_in_log(bad, &named)?;
        target = named.iter().find_map(|p| found.get(p)).map(|p| TargetApp {
            package: p.clone(),
            source: TargetSource::Description,
        });
    }
    if target.is_none()
        && let Some(h) = hint
        && !h.description.trim().is_empty()
    {
        let mut best: Option<(u8, usize, String)> = None;
        for inc in &incs {
            let Some(p) = inc.process.as_deref() else {
                continue;
            };
            if !package_like(p) || inc.kind == IncidentKind::SystemRestart || shared_process(p) {
                continue;
            }
            let s = hint::app_named_in(&h.description, p);
            let pkg = p.split(':').next().unwrap_or(p).to_owned();
            if s > 0
                && best
                    .as_ref()
                    .is_none_or(|b| (s, inc.occurrences) > (b.0, b.1))
            {
                best = Some((s, inc.occurrences, pkg));
            }
        }
        target = best.map(|(_, _, p)| TargetApp {
            package: p,
            source: TargetSource::Description,
        });
    }
    if target.is_none() {
        let hint_ms = hint.and_then(|h| hint::resolve_time_hint(&h.approx_time, bad));
        let pick = incs
            .iter()
            .filter(|i| i.kind.is_primary() && !i.in_good)
            .filter(|i| {
                i.process
                    .as_deref()
                    .is_some_and(|p| package_like(p) && !shared_process(p))
            })
            .filter_map(|i| Some((i, i.time_ms?)))
            .max_by_key(|(i, t)| match hint_ms {
                Some(h) => (-(t - h).abs(), i.occurrences as i64),
                None => (*t, i.occurrences as i64),
            });
        target = pick.map(|(i, _)| TargetApp {
            package: i
                .process
                .as_deref()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .to_owned(),
            source: TargetSource::LatestCrash,
        });
        // A native crash names only the last 15 characters of the process;
        // take the full name from another incident of the same app.
        if let Some(t) = &mut target
            && let Some(full) = incs.iter().filter_map(|i| i.process.as_deref()).find(|p| {
                p.len() > t.package.len()
                    && process_matches(&t.package, p.split(':').next().unwrap_or(p))
            })
        {
            t.package = full.split(':').next().unwrap_or(full).to_owned();
        }
    }
    if target.is_none()
        && let Some(p) = foreground_app(bad, drain)?
    {
        target = Some(TargetApp {
            package: p,
            source: TargetSource::Foreground,
        });
    }

    // Score.
    let reference = opts
        .capture_time_ms
        .or_else(|| incs.iter().filter_map(|i| i.time_ms).max());
    let terms = hint.map(|h| hint::extract_hint_terms(&h.description));
    let hint_ms = hint.and_then(|h| hint::resolve_time_hint(&h.approx_time, bad));
    let window = hint.and_then(|h| h.time_window_secs).unwrap_or(120).max(5) as i64 * 1000;
    for inc in &mut incs {
        let p = inc.process.clone().unwrap_or_default();
        inc.target = target
            .as_ref()
            .is_some_and(|t| process_matches(&p, &t.package));
        let mut s = inc.kind.weight();
        if inc.target {
            s *= 4.0;
        } else if inc.kind != IncidentKind::SystemRestart && !package_like(&p) {
            s *= 0.6;
        }
        s *= match (inc.time_ms, reference) {
            (Some(t), Some(r)) => {
                let age = r - t;
                if age <= 3_600_000 {
                    1.0
                } else if age <= 86_400_000 {
                    0.8
                } else if age <= 7 * 86_400_000 {
                    0.6
                } else {
                    0.4
                }
            }
            (None, _) => 0.3,
            _ => 1.0,
        };
        if inc.time_ms.is_some() {
            s *= 1.0 + 0.15 * (inc.occurrences.saturating_sub(1).min(4)) as f32;
        }
        if inc.in_good {
            s *= 0.5;
        }
        if let Some(t) = &terms {
            let text = format!("{} {} {}", inc.kind.id().replace('_', " "), p, inc.headline);
            let (d, syn) = t.matches_in(&text);
            s *= 1.0 + 0.4 * d.len().min(3) as f32 + 0.1 * syn.len().min(2) as f32;
        }
        if let Some(h) = hint_ms
            && let Some(&e) = inc.entries.iter().min_by_key(|&&e| {
                bad.entry_timestamps
                    .get(e)
                    .map_or(i64::MAX, |t| (t - h).abs())
            })
            && let Some(t) = bad.entry_timestamps.get(e)
            && (t - h).abs() <= 3 * window
        {
            s *= if (t - h).abs() <= window { 1.6 } else { 1.2 };
            closest_occurrence(bad, inc, h);
        }
        inc.score = s;
    }
    // Window deaths and kills seen only in system lines matter for the
    // target app alone.
    incs.retain(|i| i.target || (i.sig != SIG_WIN_DEATH && i.sig != SIG_KILLED));
    incs.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(a.start_line.cmp(&b.start_line))
    });
    Ok(IncidentScan {
        incidents: incs,
        target,
    })
}

// ---------------------------------------------------------------------------
// Excerpt

/// One line of an incident excerpt. `prio` 0 is always shown; higher
/// numbers go first when the budget is tight.
#[derive(Debug, Clone)]
pub(crate) struct ExLine {
    pub line_no: usize,
    pub text: String,
    pub prio: u8,
    pub marked: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct IncidentExcerpt {
    /// Ascending line numbers.
    pub lines: Vec<ExLine>,
    /// Entries of the record (`start..end`) and of the context before it.
    pub first_entry: usize,
    pub end_entry: usize,
    pub end_line: usize,
}

fn is_frame(m: &str) -> bool {
    let t = m.trim_start();
    t.starts_with("at ") || (t.starts_with('#') && t.contains(" pc "))
}

/// The package's own code: its name, or its first two segments
/// (`org.oxycblt` for `org.oxycblt.auxio`).
fn own_code(m: &str, pkg: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    if m.contains(pkg) {
        return true;
    }
    let segs: Vec<&str> = pkg.split('.').collect();
    segs.len() >= 3 && {
        let pre = format!("{}.{}.", segs[0], segs[1]);
        m.contains(&pre)
            && !["com.android.", "com.google.", "org.chromium."].contains(&pre.as_str())
    }
}

/// Read incident `inc`'s record and the related errors just before it.
pub(crate) fn excerpt(
    f: &IndexedLogFile,
    inc: &Incident,
    target: Option<&str>,
) -> Result<IncidentExcerpt> {
    let n = f.entry_templates.len();
    let e0 = inc.entry.min(n.saturating_sub(1));
    let pkg = target
        .filter(|_| inc.target)
        .or(inc.process.as_deref())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_owned();
    let window = match inc.kind {
        IncidentKind::JavaCrash | IncidentKind::SystemRestart => 300,
        IncidentKind::NativeCrash => 500,
        IncidentKind::Anr => 60,
        _ => 1,
    };
    let ls = read_lines(f, e0, e0 + window)?;
    let mut rec: Vec<ExLine> = Vec::new();
    let Some(head) = ls.first() else {
        return Ok(IncidentExcerpt {
            lines: Vec::new(),
            first_entry: e0,
            end_entry: e0 + 1,
            end_line: inc.start_line,
        });
    };
    let push = |rec: &mut Vec<ExLine>, l: &RLine, prio: u8, marked: bool| {
        rec.push(ExLine {
            line_no: l.line_no,
            text: l.text.clone(),
            prio,
            marked,
        })
    };
    let is_java = head.msg().contains("FATAL EXCEPTION");
    if is_java {
        // Same tag and pid (or unprefixed continuation); a few foreign
        // lines in between are skipped.
        let (tag, pid) = (head.tag.clone(), head.pid);
        push(&mut rec, head, 0, true);
        let mut miss = 0;
        let mut state = 0u8; // 0 before Process, 1 exception next, 2 frames
        let mut frames = 0;
        let mut own = 0;
        let mut after_cause = false;
        let mut other = 0;
        for l in &ls[1..] {
            let belongs = (l.tag == tag && l.pid == pid) || (l.tag.is_none() && tag.is_none());
            if !belongs {
                miss += 1;
                if miss > 6 {
                    break;
                }
                continue;
            }
            miss = 0;
            let m = l.msg();
            if m.contains("FATAL EXCEPTION") || rec.len() > 400 {
                break;
            }
            let t = m.trim();
            if state == 0 && re_process().is_match(m) {
                push(&mut rec, l, 0, true);
                state = 1;
                continue;
            }
            if state == 1 && !t.is_empty() {
                push(&mut rec, l, 0, true);
                state = 2;
                continue;
            }
            if t.starts_with("Caused by:") || t.starts_with("Suppressed:") {
                push(&mut rec, l, if t.starts_with('C') { 0 } else { 2 }, true);
                after_cause = true;
                continue;
            }
            if is_frame(m) {
                frames += 1;
                let mine = own_code(m, &pkg);
                let prio = if mine && own == 0 {
                    // The app's own top frame: kept at any size.
                    own += 1;
                    0
                } else if mine && own < 3 {
                    own += 1;
                    1
                } else if mine && own < 6 {
                    own += 1;
                    2
                } else if after_cause || frames == 1 {
                    1
                } else if frames <= 3 {
                    2
                } else if frames <= 12 {
                    3
                } else {
                    9
                };
                after_cause = false;
                push(&mut rec, l, prio, false);
                continue;
            }
            if t.starts_with("...") && t.ends_with("more") {
                continue;
            }
            other += 1;
            push(&mut rec, l, if other <= 2 { 2 } else { 3 }, false);
        }
    } else if matches!(
        inc.kind,
        IncidentKind::NativeCrash | IncidentKind::SystemRestart
    ) && (re_signal().is_match(head.msg()) || re_tomb().is_match(head.msg()))
    {
        let sig_pid = head.pid;
        let head_is_header = re_tomb().is_match(head.msg());
        let mut dump_pid: Option<u32> = if head_is_header { head.pid } else { None };
        let crash_pid = inc.pid;
        push(&mut rec, head, 0, true);
        let mut seen_header = head_is_header;
        let mut miss = 0;
        let mut frames = 0;
        let mut own = 0;
        let mut in_frames = false;
        for l in &ls[1..] {
            let m = l.msg();
            let t = m.trim();
            if !seen_header
                && let Some(c) = re_tomb().captures(m)
                && c[1].parse::<u32>().ok() == crash_pid
            {
                dump_pid = l.pid;
                seen_header = true;
                push(&mut rec, l, 0, true);
                miss = 0;
                continue;
            }
            if seen_header && re_tomb().is_match(m) {
                // The next thread (or the next tombstone).
                break;
            }
            let ours = l.tag.is_none()
                || (dump_pid.is_some() && l.pid == dump_pid)
                || (l.pid == sig_pid && l.tag.as_deref() == Some("libc"));
            if !ours || !seen_header {
                miss += 1;
                if miss > if seen_header { 12 } else { 400 } {
                    break;
                }
                continue;
            }
            miss = 0;
            if rec.len() > 300 {
                break;
            }
            if is_frame(m) {
                in_frames = true;
                frames += 1;
                let mine = own_code(m, &pkg) || (!pkg.is_empty() && m.contains("/data/app/"));
                let prio = if frames == 1 || (mine && own == 0) {
                    if mine {
                        own += 1;
                    }
                    0
                } else if frames <= 3 {
                    1
                } else if mine && own < 3 {
                    own += 1;
                    1
                } else if frames <= 8 || (mine && own < 6) {
                    if mine {
                        own += 1;
                    }
                    2
                } else if frames <= 16 {
                    3
                } else {
                    9
                };
                push(&mut rec, l, prio, false);
                continue;
            }
            if in_frames {
                // The backtrace is over (memory dumps, maps follow).
                break;
            }
            if t.starts_with("Abort message") || t.starts_with("Cause:") {
                push(&mut rec, l, 0, true);
            } else if t.starts_with("signal ") || t.starts_with("Cmdline:") {
                push(&mut rec, l, 1, false);
            } else if t.starts_with("Build fingerprint") || t.starts_with("backtrace:") {
                push(&mut rec, l, 2, false);
            }
            // Registers, uid, ABI, timestamps: left out.
        }
    } else if inc.kind == IncidentKind::Anr && head.msg().contains("ANR in") {
        let (tag, pid) = (head.tag.clone(), head.pid);
        push(&mut rec, head, 0, true);
        let mut cpu = 0;
        for l in &ls[1..] {
            if l.tag != tag || l.pid != pid {
                break;
            }
            let t = l.msg().trim();
            let prio = if t.starts_with("Reason:") {
                0
            } else if t.starts_with("PID:") {
                1
            } else if t.starts_with("Parent:") || t.starts_with("Load:") {
                2
            } else {
                cpu += 1;
                if cpu <= 4 { 3 } else { 9 }
            };
            push(&mut rec, l, prio, prio == 0);
            if rec.len() > 40 {
                break;
            }
        }
    } else {
        push(&mut rec, head, 0, true);
    }
    rec.retain(|l| l.prio < 9);
    let end_line = rec.last().map_or(inc.start_line, |l| l.line_no);
    let end_entry = ls
        .iter()
        .find(|l| l.line_no == end_line)
        .map_or(e0 + 1, |l| l.entry + 1);

    // Related errors just before: same pid, or kernel / binder / memory /
    // SELinux trouble, within a minute.
    let back = if inc.kind == IncidentKind::SystemRestart {
        400
    } else {
        200
    };
    let start = e0.saturating_sub(back);
    let before = read_lines(f, start, e0)?;
    let t0 = head.ts;
    let pid = inc.pid;
    let short = inc
        .process
        .as_deref()
        .map(|p| {
            let p = p.split(':').next().unwrap_or(p);
            p.chars()
                .rev()
                .take(15)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>()
        })
        .unwrap_or_default();
    let mut ctx: Vec<ExLine> = Vec::new();
    for l in before.iter().rev() {
        if let (Some(a), Some(b)) = (t0, l.ts)
            && a - b > 60_000
        {
            break;
        }
        let m = l.msg();
        let err = matches!(l.level, Some(b'E' | b'F' | b'W'));
        let same_pid = pid.is_some() && l.pid == pid && err;
        let related = re_related().is_match(&l.text)
            && (!l.text.contains("avc:")
                || pid.is_some_and(|p| l.text.contains(&format!("pid={p} ")))
                || (!short.is_empty() && l.text.contains(&short)));
        if (same_pid || related) && !m.contains("FATAL EXCEPTION") && !m.trim().is_empty() {
            ctx.push(ExLine {
                line_no: l.line_no,
                text: l.text.clone(),
                prio: if ctx.len() < 2 { 1 } else { 2 },
                marked: true,
            });
            if ctx.len() >= 4 {
                break;
            }
        }
    }
    let first_entry = ctx
        .last()
        .and_then(|c| before.iter().find(|l| l.line_no == c.line_no))
        .map_or(e0, |l| l.entry);
    ctx.reverse();
    ctx.extend(rec);
    Ok(IncidentExcerpt {
        lines: ctx,
        first_entry,
        end_entry,
        end_line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_registers() {
        assert_eq!(
            level_of("03-31 16:35:21.987 u0_a3 29216 29251 F libc    : "),
            Some(b'F')
        );
        assert_eq!(level_of("E/AndroidRuntime( 123): "), Some(b'E'));
        assert!(is_frame(
            "      #00 pc 0000000000089abc  /system/lib64/libc.so"
        ));
        assert!(is_frame("\tat com.x.Main.run(Main.java:3)"));
    }

    #[test]
    fn process_names() {
        assert!(process_matches("com.x.app", "com.x.app"));
        assert!(process_matches("com.x.app:remote", "com.x.app"));
        // Native crash lines keep the last 15 characters.
        assert!(process_matches(
            "me.mauihttptest",
            "com.companyname.mauihttptest"
        ));
        assert!(!process_matches("com.x.app2", "com.x.app"));
        assert!(!process_matches("app", "com.x.app"));
        assert!(own_code(
            "at org.oxycblt.auxio.Foo.bar(Foo.kt:3)",
            "org.oxycblt.auxio"
        ));
        assert!(!own_code("at com.android.Foo.bar", "com.android.settings"));
        assert_eq!(mask("Fault 0xdeadbeef at 1234"), "Fault # at #");
    }
}
