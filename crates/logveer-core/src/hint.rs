//! User-provided problem hints (approximate timestamp + one-sentence
//! description) to guide both offline diff ranking and AI diagnosis.

use crate::indexer;
use crate::models::IndexedLogFile;
use crate::timestamp::parse_line_prefix;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Brief user context attached to a comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemHint {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub approx_time: String,
    #[serde(default)]
    pub time_window_secs: Option<u64>,
}

impl ProblemHint {
    pub fn is_empty(&self) -> bool {
        self.description.trim().is_empty() && self.approx_time.trim().is_empty()
    }
}

#[derive(Debug, Default)]
pub struct HintTerms {
    pub direct_ascii: Vec<String>,
    pub direct_cjk: Vec<String>,
    pub synonym_terms: Vec<&'static str>,
}

impl HintTerms {
    pub fn is_empty(&self) -> bool {
        self.direct_ascii.is_empty() && self.direct_cjk.is_empty() && self.synonym_terms.is_empty()
    }

    /// Terms of the description found in `text`: `(direct words, synonyms)`.
    /// ASCII terms match case-insensitively and must not sit inside a longer
    /// word (`err` does not match `stderr`); CJK terms match as substrings.
    /// A synonym already found as a direct word is not repeated.
    pub fn matches_in(&self, text: &str) -> (Vec<String>, Vec<&'static str>) {
        let lower = text.to_ascii_lowercase();
        let mut direct: Vec<String> = self
            .direct_ascii
            .iter()
            .filter(|t| contains_word(&lower, t))
            .cloned()
            .collect();
        // Longest CJK runs first; skip bigrams already inside a matched run.
        let mut cjk: Vec<&String> = self.direct_cjk.iter().collect();
        cjk.sort_by_key(|t| std::cmp::Reverse(t.chars().count()));
        let mut cjk_hits: Vec<String> = Vec::new();
        for t in cjk {
            if text.contains(t.as_str()) && !cjk_hits.iter().any(|h| h.contains(t.as_str())) {
                cjk_hits.push(t.clone());
            }
        }
        direct.extend(cjk_hits);
        let syn = self
            .synonym_terms
            .iter()
            .copied()
            .filter(|t| contains_word(&lower, t) && !direct.iter().any(|d| d == t))
            .collect();
        (direct, syn)
    }
}

/// `needle` (lowercase ASCII) occurs in `hay` not glued to other letters or
/// digits on either side.
fn contains_word(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let b = hay.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric();
    let mut from = 0;
    while let Some(p) = hay[from..].find(needle) {
        let s = from + p;
        let e = s + needle.len();
        let left_ok = s == 0 || !word(b[s - 1]) || !word(needle.as_bytes()[0]);
        // A plural `s` is allowed: "timeout" matches "timeouts".
        let plural = b.get(e) == Some(&b's') && b.get(e + 1).is_none_or(|&c| !word(c));
        let right_ok =
            e >= b.len() || !word(b[e]) || !word(needle.as_bytes()[needle.len() - 1]) || plural;
        if left_ok && right_ok {
            return true;
        }
        from = s + 1;
        while from < hay.len() && !hay.is_char_boundary(from) {
            from += 1;
        }
    }
    false
}

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "this", "that", "was", "were", "are", "not", "but",
    "after", "before", "when", "into", "have", "has", "had", "then", "than", "also", "just",
    "only", "some", "user", "click", "clicked", "tap", "tapped", "open", "opened", "log", "logs",
    "run", "app", "issue", "problem", "bug",
];

const SYNONYMS: &[(&[&str], &[&str])] = &[
    (
        &[
            "超时",
            "转圈",
            "卡住",
            "等待",
            "timeout",
            "timed out",
            "hang",
            "タイムアウト",
        ],
        &["timeout", "timed out", "deadline", "elapsed", "504", "wait"],
    ),
    (
        &[
            "断网",
            "离线",
            "无网络",
            "网络断开",
            "offline",
            "disconnect",
            "network",
            "オフライン",
        ],
        &[
            "unreachable",
            "enotconn",
            "econnrefused",
            "econnreset",
            "disconnected",
            "network",
            "offline",
        ],
    ),
    (
        &[
            "重连",
            "重试",
            "死循环",
            "reconnect",
            "retry",
            "backoff",
            "再接続",
        ],
        &["reconnect", "retry", "retrying", "backoff", "attempt"],
    ),
    (
        &[
            "崩溃",
            "闪退",
            "异常退出",
            "crash",
            "fatal",
            "panic",
            "segfault",
            "クラッシュ",
        ],
        &[
            "fatal",
            "exception",
            "panic",
            "sigsegv",
            "sigabrt",
            "crash",
            "died",
            "tombstone",
        ],
    ),
    (
        &[
            "卡死",
            "无响应",
            "掉帧",
            "卡顿",
            "anr",
            "freeze",
            "jank",
            "フリーズ",
        ],
        &[
            "anr",
            "not responding",
            "blocked",
            "main thread",
            "dropped",
            "frames",
            "skipped",
        ],
    ),
    (
        &[
            "内存",
            "爆内存",
            "内存溢出",
            "oom",
            "memory",
            "leak",
            "メモリ",
        ],
        &[
            "oom",
            "outofmemory",
            "lowmemory",
            "lmkd",
            "alloc",
            "heap",
            "gc",
        ],
    ),
    (
        &[
            "权限",
            "拒绝",
            "禁止",
            "permission",
            "denied",
            "forbidden",
            "403",
            "401",
            "権限",
        ],
        &[
            "permission",
            "denied",
            "eperm",
            "eacces",
            "unauthorized",
            "forbidden",
            "403",
            "401",
        ],
    ),
    (
        &[
            "磁盘",
            "存储",
            "空间不足",
            "写满",
            "disk",
            "storage",
            "enospc",
            "容量",
        ],
        &[
            "enospc",
            "no space",
            "disk",
            "storage",
            "quota",
            "full",
            "read-only",
        ],
    ),
    (
        &[
            "证书",
            "握手",
            "tls",
            "ssl",
            "cert",
            "certificate",
            "証明書",
        ],
        &[
            "tls",
            "ssl",
            "certificate",
            "x509",
            "handshake",
            "expired",
            "verify",
        ],
    ),
    (
        &["域名", "解析", "dns", "resolve", "host"],
        &[
            "dns",
            "nodata",
            "nxdomain",
            "unknownhost",
            "getaddrinfo",
            "resolve",
        ],
    ),
    (
        &["登录", "鉴权", "认证", "token", "auth", "login", "認証"],
        &[
            "auth", "login", "token", "expired", "invalid", "401", "session",
        ],
    ),
    (
        &[
            "支付", "下单", "订单", "结账", "pay", "payment", "order", "checkout", "決済",
        ],
        &[
            "pay",
            "payment",
            "order",
            "checkout",
            "billing",
            "transaction",
        ],
    ),
    (
        &[
            "数据库",
            "连接池",
            "sql",
            "db",
            "database",
            "pool",
            "データベース",
        ],
        &[
            "sql",
            "database",
            "db",
            "pool",
            "connection",
            "deadlock",
            "lock",
        ],
    ),
    (
        &["启动", "开机", "初始化", "boot", "startup", "init", "起動"],
        &[
            "boot", "init", "startup", "probe", "register", "ready", "driver",
        ],
    ),
    (
        &[
            "5xx",
            "502",
            "503",
            "500",
            "网关",
            "服务端",
            "gateway",
            "server error",
        ],
        &[
            "500",
            "502",
            "503",
            "504",
            "gateway",
            "upstream",
            "unavailable",
        ],
    ),
    (
        &[
            "蓝牙",
            "usb",
            "i2c",
            "串口",
            "硬件",
            "传感器",
            "bluetooth",
            "sensor",
            "hardware",
        ],
        &[
            "bluetooth",
            "ble",
            "usb",
            "i2c",
            "spi",
            "uart",
            "sensor",
            "device",
            "bus",
        ],
    ),
    (
        &[
            "掉网",
            "脱网",
            "无服务",
            "驻网",
            "驻网失败",
            "注册失败",
            "拨号失败",
            "通话断",
            "掉回4g",
            "信号",
            "通话",
            "基带",
            "切换",
            "4g",
            "5g",
            "lte",
            "nr",
            "nsa",
            "sa",
            "endc",
            "en-dc",
            "scg",
            "volte",
            "vonr",
            "vowifi",
            "srvcc",
            "csfb",
            "ims",
            "modem",
            "baseband",
            "handover",
            "radio",
            "sim",
            "rach",
            "prach",
            "ngap",
            "s1ap",
            "pfcp",
            "gtp",
            "sctp",
            "gnb",
            "enb",
            "attach",
            "registration",
            "pdu",
            "bearer",
            "rlf",
            "oos",
            "圏外",
            "通話",
            "基地局",
        ],
        &[
            "rrc",
            "rlf",
            "scg",
            "nas",
            "5gmm",
            "5gsm",
            "emm",
            "esm",
            "ims",
            "sip",
            "volte",
            "vonr",
            "srvcc",
            "handover",
            "out_of_service",
            "rsrp",
            "ss_rsrp",
            "prach",
            "rach",
            "ngap",
            "s1ap",
            "pfcp",
            "gtp",
            "sctp",
            "amf",
            "smf",
            "upf",
            "pdu",
            "ril",
            "modem",
            "reject",
        ],
    ),
];

fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0x3040..=0x309F | 0x30A0..=0x30FF
    )
}

pub fn extract_hint_terms(description: &str) -> HintTerms {
    let trimmed = description.trim();
    if trimmed.is_empty() {
        return HintTerms::default();
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut ascii = BTreeSet::new();
    for tok in
        lower.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')))
    {
        let tok = tok.trim_matches(|c: char| matches!(c, '.' | '-' | '/'));
        if tok.len() >= 2 && !STOP_WORDS.contains(&tok) {
            ascii.insert(tok.to_owned());
        }
    }

    let mut cjk = BTreeSet::new();
    let mut run = Vec::new();
    for ch in trimmed.chars().chain(std::iter::once(' ')) {
        if is_cjk(ch) {
            run.push(ch);
        } else if run.len() >= 2 {
            let full: String = run.iter().collect();
            cjk.insert(full);
            for w in run.windows(2) {
                cjk.insert(w.iter().collect());
            }
            run.clear();
        } else {
            run.clear();
        }
    }

    let mut syn = BTreeSet::new();
    for &(triggers, expansions) in SYNONYMS {
        if triggers
            .iter()
            .any(|t| lower.contains(t) || trimmed.contains(t))
        {
            for &e in expansions {
                syn.insert(e);
            }
        }
    }

    HintTerms {
        direct_ascii: ascii.into_iter().collect(),
        direct_cjk: cjk.into_iter().collect(),
        synonym_terms: syn.into_iter().collect(),
    }
}

fn parse_rel_offset_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let rest = s
        .strip_prefix("t+")
        .or_else(|| s.strip_prefix("T+"))
        .or_else(|| s.strip_prefix('+'))?;
    let mut total_ms = 0i64;
    let mut num = String::new();
    let mut chars = rest.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let val: f64 = num.parse().ok()?;
        num.clear();
        let unit_ms = match c.to_ascii_lowercase() {
            'h' => 3_600_000.0,
            'm' => {
                if chars.peek().is_some_and(|n| n.eq_ignore_ascii_case(&'s')) {
                    chars.next();
                    1.0
                } else {
                    60_000.0
                }
            }
            's' => 1000.0,
            _ => return None,
        };
        total_ms += (val * unit_ms).round() as i64;
        any = true;
    }
    if !num.is_empty() {
        let val: f64 = num.parse().ok()?;
        total_ms += (val * 1000.0).round() as i64;
        any = true;
    }
    any.then_some(total_ms)
}

fn parse_tod_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let mut parts = s.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let (sec, ms) = match parts.next() {
        None => (0i64, 0i64),
        Some(sec_part) => {
            if let Some((sec_s, frac_s)) = sec_part.split_once(['.', ',']) {
                let sec: i64 = sec_s.parse().ok()?;
                let mut frac_ms = 0i64;
                let mut digits = 0;
                for ch in frac_s.chars().take(3) {
                    if !ch.is_ascii_digit() {
                        return None;
                    }
                    frac_ms = frac_ms * 10 + (ch as u8 - b'0') as i64;
                    digits += 1;
                }
                for _ in digits..3 {
                    frac_ms *= 10;
                }
                (sec, frac_ms)
            } else {
                (sec_part.parse().ok()?, 0)
            }
        }
    };
    if parts.next().is_some()
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    Some(((h * 60 + m) * 60 + sec) * 1000 + ms)
}

fn parse_with_prefix_fallback(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Some(ts) = parse_line_prefix(s).ts_ms {
        return Some(ts);
    }
    // Allow `YYYY-MM-DD HH:MM` or `MM-DD HH:MM` without seconds.
    if s.len() >= 11 && s.matches(':').count() == 1 {
        let with_sec = format!("{s}:00");
        if let Some(ts) = parse_line_prefix(&with_sec).ts_ms {
            return Some(ts);
        }
    }
    None
}

/// Resolve a user's approximate time string into millisecond timestamp space
/// matching `bad.entry_timestamps`.
pub fn resolve_time_hint(raw: &str, bad: &IndexedLogFile) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rel) = parse_rel_offset_ms(s) {
        return bad.meta.start_timestamp_ms.map(|st| st + rel);
    }
    if let Some(ts) = parse_with_prefix_fallback(s) {
        return Some(ts);
    }
    if let Some(tod) = parse_tod_ms(s) {
        let start = bad.meta.start_timestamp_ms?;
        let end = bad.meta.end_timestamp_ms.unwrap_or(start);
        let day_ms = 86_400_000i64;
        let mut candidates = Vec::with_capacity(6);
        let push_day = |out: &mut Vec<i64>, anchor: i64, tod_adj: i64| {
            let base = anchor.div_euclid(day_ms) * day_ms;
            out.push(base + tod_adj - day_ms);
            out.push(base + tod_adj);
            out.push(base + tod_adj + day_ms);
        };
        push_day(&mut candidates, start, tod);
        if let Some(zone_ms) = detect_log_zone_offset_ms(bad) {
            push_day(&mut candidates, start + zone_ms, tod - zone_ms);
        }
        let dist = |t: i64| -> i64 {
            if t < start {
                start - t
            } else if t > end {
                t - end
            } else {
                0
            }
        };
        return candidates.into_iter().min_by_key(|&c| dist(c));
    }
    None
}

fn detect_log_zone_offset_ms(bad: &IndexedLogFile) -> Option<i64> {
    let first = indexer::read_entry_text(bad, 0).ok()?;
    let line = first.lines().next()?;
    let b = line.as_bytes();
    let limit = b.len().min(64);
    for i in 10..limit {
        if !matches!(b[i], b'+' | b'-') || !b[i - 1].is_ascii_digit() {
            continue;
        }
        let sign = if b[i] == b'+' { 1i64 } else { -1i64 };
        let hh = std::str::from_utf8(b.get(i + 1..i + 3)?)
            .ok()?
            .parse::<i64>()
            .ok()?;
        let mm = if b.get(i + 3) == Some(&b':') {
            std::str::from_utf8(b.get(i + 4..i + 6)?)
                .ok()?
                .parse::<i64>()
                .ok()?
        } else {
            std::str::from_utf8(b.get(i + 3..i + 5)?)
                .ok()?
                .parse::<i64>()
                .ok()?
        };
        if hh <= 23 && mm <= 59 {
            return Some(sign * (hh * 60 + mm) * 60_000);
        }
    }
    None
}

/// Words of a package name too common to identify an app (`com`,
/// `android`, ...): a description saying "android" names no app.
const GENERIC_APP_WORDS: &[&str] = &[
    "com",
    "org",
    "net",
    "io",
    "me",
    "dev",
    "app",
    "apps",
    "android",
    "google",
    "mobile",
    "system",
    "service",
    "services",
    "crash",
    "crashes",
    "crashing",
    "phone",
    "device",
    "main",
    "client",
    "lite",
    "pro",
    "plus",
    "debug",
    "release",
    "beta",
    "test",
    "sample",
    "samples",
    "ui",
    "core",
    "the",
    "and",
    "with",
    "when",
    "after",
    "open",
    "opening",
    "process",
    "processes",
];

/// Android package names written in a problem description
/// (`org.example.app`, also inside `(process: org.example.app:remote)`),
/// lower-cased, in order of appearance. File names and web domains are not
/// packages.
pub fn packages_in(description: &str) -> Vec<String> {
    const NOT_LAST: &[&str] = &[
        "log", "txt", "zip", "gz", "tar", "apk", "aab", "so", "java", "kt", "xml", "json", "md",
        "png", "jpg", "html", "com", "org", "net", "io", "dev", "app", "gradle", "kts", "yml",
        "yaml", "toml", "cpp", "h", "c", "rs", "py", "js", "ts",
    ];
    let mut out: Vec<String> = Vec::new();
    for tok in description.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
        let tok = tok.trim_matches('.').to_ascii_lowercase();
        let segs: Vec<&str> = tok.split('.').collect();
        let ok = segs.len() >= 2
            && tok.len() >= 7
            && segs
                .iter()
                .all(|s| s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic())
            && segs[0] != "www"
            && !NOT_LAST.contains(segs.last().unwrap_or(&""));
        if ok && !out.contains(&tok) {
            out.push(tok);
        }
    }
    out
}

/// Score how strongly a problem description names the app `package`
/// (Android package / process name): 3 = the package itself, 2 = a
/// distinctive segment of it, 0 = not named. Case-insensitive. A word only counts as a whole segment
/// ("OsmAnd" names `net.osmand.plus`, "Organic Maps" does not name
/// `app.organicmaps`).
pub fn app_named_in(description: &str, package: &str) -> u8 {
    let d = description.to_ascii_lowercase();
    let p = package.to_ascii_lowercase();
    let p = p.split(':').next().unwrap_or(&p);
    if p.contains('.') && contains_word(&d, p) {
        return 3;
    }
    let words: BTreeSet<&str> = d
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| w.len() >= 4 && !GENERIC_APP_WORDS.contains(w))
        .collect();
    let hit = p
        .split(['.', '_'])
        .filter(|s| s.len() >= 4 && !GENERIC_APP_WORDS.contains(s))
        .any(|s| words.contains(s));
    if hit { 2 } else { 0 }
}

/// Find the entry index in `bad` whose timestamp is closest to `target_ms`.
pub fn closest_entry_for_time(bad: &IndexedLogFile, target_ms: i64) -> Option<usize> {
    let mut best: Option<(usize, i64)> = None;
    for (i, ts) in bad.entry_timestamps.iter().enumerate() {
        let Some(t) = ts else { continue };
        let d = (t - target_ms).abs();
        if best.is_none_or(|(_, bd)| d < bd) {
            best = Some((i, d));
        }
    }
    best.map(|(i, _)| i)
}

/// Compute `(severity_multiplier, human_reasons)` for one diff item.
pub fn score_item_hint(
    hint: &ProblemHint,
    terms: &HintTerms,
    target_ms: Option<i64>,
    tid: u32,
    pattern: &str,
    bad: &IndexedLogFile,
    sample_entries: &[usize],
) -> (f32, Vec<String>) {
    let mut reasons = Vec::new();
    let mut time_mul = 1.0f32;

    if let Some(target) = target_ms {
        let window_ms = hint.time_window_secs.unwrap_or(60).max(5) as i64 * 1000;
        let mut min_delta: Option<i64> = None;
        if bad.meta.low_memory {
            for (e, &t) in bad.entry_templates.iter().enumerate() {
                if t == tid
                    && let Some(ts) = bad.entry_timestamps.get(e)
                {
                    let d = (ts - target).abs();
                    if min_delta.is_none_or(|cur| d < cur) {
                        min_delta = Some(d);
                    }
                }
            }
        } else if let Some(entries) = bad.template_index.get(&tid) {
            let step = (entries.len() / 200).max(1);
            for &e in entries.iter().step_by(step) {
                if let Some(ts) = bad.entry_timestamps.get(e as usize) {
                    let d = (ts - target).abs();
                    if min_delta.is_none_or(|cur| d < cur) {
                        min_delta = Some(d);
                    }
                }
            }
        }
        if let Some(d) = min_delta {
            if d <= window_ms {
                time_mul = 1.0 + 0.9 * (1.0 - d as f32 / window_ms as f32);
                reasons.push(if d < 1000 {
                    "@target".to_owned()
                } else {
                    format!("±{}s", d / 1000)
                });
            } else if d <= window_ms * 3 {
                time_mul = 1.0 + 0.25 * (1.0 - (d - window_ms) as f32 / (2 * window_ms) as f32);
                reasons.push(format!("±{}s", d / 1000));
            }
        }
    }

    let mut kw_bonus = 0.0f32;
    if !terms.is_empty() {
        let pat_lower = pattern.to_ascii_lowercase();
        let mut extra_lower = String::new();
        for (idx, &e) in sample_entries.iter().take(3).enumerate() {
            if let Some(m) = bad.entry_modules.get(e) {
                extra_lower.push_str(&m.to_ascii_lowercase());
                extra_lower.push(' ');
            }
            if idx == 0
                && let Ok(txt) = indexer::read_entry_text(bad, e)
            {
                extra_lower.push_str(&txt.to_ascii_lowercase());
            }
        }

        let mut matched = 0usize;
        for t in &terms.direct_ascii {
            if pat_lower.contains(t) || extra_lower.contains(t) {
                kw_bonus = (kw_bonus + 0.55).min(1.4);
                if matched < 3 {
                    reasons.push(t.clone());
                    matched += 1;
                }
            }
        }
        for t in &terms.direct_cjk {
            if pattern.contains(t) || extra_lower.contains(t) {
                kw_bonus = (kw_bonus + 0.55).min(1.4);
                if matched < 3 {
                    reasons.push(t.clone());
                    matched += 1;
                }
            }
        }
        for &t in &terms.synonym_terms {
            if pat_lower.contains(t) || extra_lower.contains(t) {
                kw_bonus = (kw_bonus + 0.28).min(1.4);
                if matched < 3 && !reasons.iter().any(|r| r == t) {
                    reasons.push(t.to_owned());
                    matched += 1;
                }
            }
        }
    }

    let kw_mul = (1.0 + kw_bonus).min(2.4);
    (time_mul * kw_mul, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_written_in_a_description() {
        assert_eq!(
            packages_in("Crash on a session (process: org.Cagnulen.qdomyoszwift:remote)"),
            vec!["org.cagnulen.qdomyoszwift".to_owned()]
        );
        assert!(packages_in("see crash.log, e.g. www.example.com or Main.java").is_empty());
        assert!(packages_in("Android 11, version 1.3.3").is_empty());
        assert_eq!(
            app_named_in("x (process: org.a.b)", "com.google.process.gapps"),
            0
        );
    }
    use crate::drain::{Drain, DrainConfig};
    use crate::testutil::mock_file;

    #[test]
    fn extracts_bilingual_terms_and_synonyms() {
        let t = extract_hint_terms("点击支付后转圈超时报错 502");
        assert!(t.direct_ascii.contains(&"502".to_owned()));
        assert!(t.synonym_terms.contains(&"timeout"));
        assert!(t.synonym_terms.contains(&"payment"));
        assert!(t.synonym_terms.contains(&"502"));
    }

    #[test]
    fn resolves_time_of_day_and_relative_offsets() {
        let mut d = Drain::new(DrainConfig::default());
        let base = 1_765_069_200_000i64; // 2025-12-07T01:00:00Z
        let f = mock_file(
            "bad.log",
            0,
            &[
                (Some(base), None, "boot"),
                (Some(base + 30_000), None, "mid"),
                (Some(base + 60_000), None, "end"),
            ],
            &mut d,
        );
        assert_eq!(resolve_time_hint("+30s", &f), Some(base + 30_000));
        assert_eq!(resolve_time_hint("01:00:30", &f), Some(base + 30_000));
        assert_eq!(closest_entry_for_time(&f, base + 30_000), Some(1));
    }
}
