//! Local reversible redaction before anything leaves the machine.
//! Covers IPv4/IPv6, emails, tokens / API keys / JWT / bearer, IMEI/IMSI,
//! MAC addresses, user home paths, and user-supplied extra patterns.
//! Owner: wave 1 module D.
//!
//! How it works: every rule is a regex (compiled once, process-wide) plus an
//! optional validator that checks context the regex cannot express (octet
//! ranges, Luhn, MCC table, neighbouring characters). Rules run in priority
//! order; a match is accepted only if it does not overlap anything accepted
//! before it. Existing placeholders (`<IP_1>` ...) are claimed first, so they
//! are never redacted a second time. Accepted spans are then replaced, left
//! to right, by per-kind numbered placeholders.
//!
//! Bias: a leak is worse than an over-redaction, so ambiguous cases redact.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::Regex;

use crate::error::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RedactKind {
    Ipv4,
    Ipv6,
    Email,
    Token,
    Imei,
    Imsi,
    Mac,
    UserPath,
    Phone,
    Custom,
}

impl RedactKind {
    const COUNT: usize = 10;

    /// Placeholder prefix, e.g. `IP` in `<IP_1>`.
    fn label(self) -> &'static str {
        match self {
            RedactKind::Ipv4 => "IP",
            RedactKind::Ipv6 => "IPV6",
            RedactKind::Email => "EMAIL",
            RedactKind::Token => "TOKEN",
            RedactKind::Imei => "IMEI",
            RedactKind::Imsi => "IMSI",
            RedactKind::Mac => "MAC",
            RedactKind::UserPath => "USER",
            RedactKind::Phone => "PHONE",
            RedactKind::Custom => "CUSTOM",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RedactorConfig {
    /// Kinds to skip.
    pub disabled: Vec<RedactKind>,
    /// Extra regexes, redacted as `Custom`.
    pub extra_patterns: Vec<String>,
}

/// Stateful redactor: the same original value always maps to the same
/// placeholder (e.g. `<IP_1>`) within one redactor, so evidence stays readable
/// and AI answers can be mapped back with `restore`.
pub struct Redactor {
    disabled: [bool; RedactKind::COUNT],
    custom: Vec<Rule>,
    entries: Vec<Entry>,
    /// original value -> index into `entries`.
    by_original: HashMap<String, usize>,
    /// placeholder -> index into `entries`.
    by_placeholder: HashMap<String, usize>,
    next_num: [u32; RedactKind::COUNT],
}

struct Entry {
    kind: RedactKind,
    num: u32,
    placeholder: String,
    original: String,
}

impl Redactor {
    pub fn new(config: RedactorConfig) -> crate::Result<Self> {
        let mut disabled = [false; RedactKind::COUNT];
        for k in &config.disabled {
            disabled[*k as usize] = true;
        }
        let mut custom = Vec::with_capacity(config.extra_patterns.len());
        for pat in &config.extra_patterns {
            let re = Regex::new(pat).map_err(|e| {
                CoreError::InvalidArgument(format!("invalid redaction pattern {pat:?}: {e}"))
            })?;
            custom.push(Rule {
                kind: RedactKind::Custom,
                re,
                group: Group::Whole,
                validate: None,
            });
        }
        // Force built-in compilation here rather than on the first redact.
        LazyLock::force(&BUILTIN_RULES);
        Ok(Self {
            disabled,
            custom,
            entries: Vec::new(),
            by_original: HashMap::new(),
            by_placeholder: HashMap::new(),
            next_num: [0; RedactKind::COUNT],
        })
    }

    pub fn redact(&mut self, text: &str) -> String {
        // Existing placeholders are claimed first (kind None = keep verbatim).
        let mut accepted: Vec<Span> = PLACEHOLDER_RE
            .find_iter(text)
            .map(|m| Span {
                start: m.start(),
                end: m.end(),
                kind: None,
            })
            .collect();

        let rules = self.custom.iter().chain(BUILTIN_RULES.iter());
        for rule in rules {
            if self.disabled[rule.kind as usize] && rule.validate.is_none() {
                continue;
            }
            let cands = self.collect(rule, text);
            if !cands.is_empty() {
                accepted = merge(accepted, cands);
            }
        }

        let mut out = String::with_capacity(text.len());
        let mut pos = 0;
        for span in accepted {
            let Some(kind) = span.kind else { continue };
            out.push_str(&text[pos..span.start]);
            let idx = self.entry_for(kind, &text[span.start..span.end]);
            out.push_str(&self.entries[idx].placeholder);
            pos = span.end;
        }
        out.push_str(&text[pos..]);
        out
    }

    /// Replace placeholders produced by this redactor with the originals.
    pub fn restore(&self, text: &str) -> String {
        PLACEHOLDER_RE
            .replace_all(text, |caps: &regex::Captures<'_>| {
                let ph = &caps[0];
                match self.by_placeholder.get(ph) {
                    Some(&i) => self.entries[i].original.clone(),
                    None => ph.to_string(),
                }
            })
            .into_owned()
    }

    /// (kind, placeholder, original) for showing the user what was hidden.
    pub fn mappings(&self) -> Vec<(RedactKind, String, String)> {
        let mut idx: Vec<usize> = (0..self.entries.len()).collect();
        idx.sort_by_key(|&i| (self.entries[i].kind, self.entries[i].num));
        idx.into_iter()
            .map(|i| {
                let e = &self.entries[i];
                (e.kind, e.placeholder.clone(), e.original.clone())
            })
            .collect()
    }

    fn entry_for(&mut self, kind: RedactKind, original: &str) -> usize {
        if let Some(&i) = self.by_original.get(original) {
            return i;
        }
        let slot = &mut self.next_num[kind as usize];
        *slot += 1;
        let num = *slot;
        let placeholder = format!("<{}_{}>", kind.label(), num);
        let i = self.entries.len();
        self.entries.push(Entry {
            kind,
            num,
            placeholder: placeholder.clone(),
            original: original.to_string(),
        });
        self.by_original.insert(original.to_string(), i);
        self.by_placeholder.insert(placeholder, i);
        i
    }

    /// Candidate spans of one rule, sorted and non-overlapping.
    fn collect(&self, rule: &Rule, text: &str) -> Vec<Span> {
        let mut out = Vec::new();
        let mut push = |s: usize, e: usize| {
            if s >= e {
                return;
            }
            let found = match rule.validate {
                Some(v) => v(text, s, e),
                None => Some((s, e, rule.kind)),
            };
            if let Some((s, e, kind)) = found
                && s < e
                && !self.disabled[kind as usize]
            {
                out.push(Span {
                    start: s,
                    end: e,
                    kind: Some(kind),
                });
            }
        };
        match rule.group {
            Group::Whole => {
                for m in rule.re.find_iter(text) {
                    push(m.start(), m.end());
                }
            }
            Group::FirstSet => {
                for caps in rule.re.captures_iter(text) {
                    if let Some(m) = caps.iter().skip(1).flatten().next() {
                        push(m.start(), m.end());
                    }
                }
            }
        }
        out
    }
}

/// Validator: given the matched span, return the (possibly adjusted) span and
/// its kind, or `None` to reject.
type Validator = fn(&str, usize, usize) -> Option<(usize, usize, RedactKind)>;

#[derive(Clone, Copy)]
enum Group {
    /// The whole match.
    Whole,
    /// The first capture group that participated in the match.
    FirstSet,
}

struct Rule {
    /// Kind used for `disabled` filtering when there is no validator; a
    /// validator decides the final kind itself (filtered after validation).
    kind: RedactKind,
    re: Regex,
    group: Group,
    validate: Option<Validator>,
}

#[derive(Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    /// `None`: an existing placeholder, kept verbatim.
    kind: Option<RedactKind>,
}

/// Merge `cands` into `accepted`, dropping any candidate that overlaps an
/// accepted span. Both inputs are sorted by start and internally disjoint.
fn merge(accepted: Vec<Span>, cands: Vec<Span>) -> Vec<Span> {
    let mut out = Vec::with_capacity(accepted.len() + cands.len());
    let mut i = 0;
    for c in cands {
        while i < accepted.len() && accepted[i].end <= c.start {
            out.push(accepted[i]);
            i += 1;
        }
        if i < accepted.len() && accepted[i].start < c.end {
            continue;
        }
        out.push(c);
    }
    out.extend_from_slice(&accepted[i..]);
    out
}

static PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<(?:IP|IPV6|EMAIL|TOKEN|IMEI|IMSI|MAC|USER|PHONE|CUSTOM)_[0-9]+>").unwrap()
});

fn rule(kind: RedactKind, pat: &str, group: Group, validate: Option<Validator>) -> Rule {
    Rule {
        kind,
        re: Regex::new(pat).unwrap_or_else(|e| panic!("built-in pattern {pat:?}: {e}")),
        group,
        validate,
    }
}

/// Built-in rules in priority order (user patterns run before all of them).
static BUILTIN_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Group::{FirstSet, Whole};
    use RedactKind::*;
    vec![
        // --- Tokens: longest / most specific shapes first.
        rule(
            Token,
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            Whole,
            None,
        ),
        // Credentials inside URLs: scheme://user:pass@host
        rule(
            Token,
            r"(?i)[a-z][a-z0-9+.-]*://([^\s:/@<>]+:[^\s/@<>]+)@",
            FirstSet,
            None,
        ),
        // Cookie headers: the whole value (it holds several pairs).
        rule(
            Token,
            r"(?i)(?-u:\b)(?:set-)?cookie[ \t]*:[ \t]*([^\r\n]+)",
            FirstSet,
            None,
        ),
        // Authorization headers, with or without a scheme word.
        rule(
            Token,
            r#"(?i)(?-u:\b)(?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(?:(?:bearer|basic|digest|token|negotiate)[ \t]+)?([^\s"',;]+)"#,
            FirstSet,
            None,
        ),
        rule(
            Token,
            r"(?i)(?-u:\b)bearer[ \t]+([A-Za-z0-9\-._~+/]+=*)",
            FirstSet,
            Some(min_len_8),
        ),
        // JWT: header and payload are base64url JSON, so they start with eyJ.
        rule(
            Token,
            r"(?-u:\b)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
            Whole,
            None,
        ),
        // Well-known API key shapes.
        rule(
            Token,
            concat!(
                r"(?-u:\b)(?:",
                r"sk-[A-Za-z0-9_-]{16,}",
                r"|gh[pousr]_[A-Za-z0-9]{30,}",
                r"|github_pat_[A-Za-z0-9_]{30,}",
                r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|AIPA)[0-9A-Z]{16}",
                r"|xox[abposr]-[A-Za-z0-9-]{10,}",
                r"|AIza[0-9A-Za-z_-]{35}",
                r"|glpat-[A-Za-z0-9_-]{20,}",
                r"|[rsp]k_(?:live|test)_[A-Za-z0-9]{16,}",
                r"|hf_[A-Za-z0-9]{30,}",
                r"|npm_[A-Za-z0-9]{36}",
                r")"
            ),
            Whole,
            None,
        ),
        // key=value / key: value / "key": "value" for secret-ish keys.
        rule(
            Token,
            concat!(
                r#"(?i)(?-u:\b)[A-Za-z0-9_.-]*?"#,
                r#"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey"#,
                r#"|access[_-]?key|private[_-]?key|session[_-]?id|sessionid|cookie"#,
                r#"|credentials?|auth[_-]?key|signature)"#,
                r#"["']?[ \t]*[:=][ \t]*"#,
                r#"(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"',;&})\]]+))"#,
            ),
            FirstSet,
            None,
        ),
        // --- Email.
        rule(
            Email,
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}",
            Whole,
            None,
        ),
        // --- User home directories: only the user-name segment.
        rule(
            UserPath,
            r#"(?i)(?:/Users/|/home/|[A-Za-z]:[\\/]+Users[\\/]+)([^/\\\s"'<>:|*?]+)"#,
            FirstSet,
            Some(validate_user),
        ),
        // --- MAC addresses (colon, dash, Cisco dotted).
        rule(
            Mac,
            r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}",
            Whole,
            Some(validate_mac),
        ),
        rule(
            Mac,
            r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}",
            Whole,
            Some(validate_mac_dotted),
        ),
        // --- IPv6 candidates (validated by the std parser).
        rule(
            Ipv6,
            r"[0-9A-Fa-f.]*(?::[0-9A-Fa-f.]*){2,}",
            Whole,
            Some(validate_ipv6),
        ),
        // --- IPv4.
        rule(
            Ipv4,
            r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}",
            Whole,
            Some(validate_ipv4),
        ),
        // --- IMEI / IMSI: keyed forms first (no checksum needed), then bare.
        rule(
            Imei,
            r#"(?i)imei(?:sv)?[0-9]?["']?[ \t]*[:=]?[ \t]*["']?([0-9]{14,17})"#,
            FirstSet,
            None,
        ),
        rule(
            Imsi,
            r#"(?i)(?:imsi|subscriber_?id)["']?[ \t]*[:=]?[ \t]*["']?([0-9]{6,15})"#,
            FirstSet,
            None,
        ),
        rule(
            Imei,
            r"[0-9]{2}-[0-9]{6}-[0-9]{6}-[0-9]",
            Whole,
            Some(validate_imei_dashed),
        ),
        rule(Imei, r"[0-9]{15}", Whole, Some(validate_bare_15)),
        // --- Phone numbers (after IMEI/IMSI so 15-digit device ids win).
        rule(
            Phone,
            r#"(?i)(?-u:\b)(?:phone|mobile|tel|telephone|cell|msisdn|caller|callee)["']?[ \t]*[:=][ \t]*["']?(\+?[0-9][0-9 \-]{6,16}[0-9])"#,
            FirstSet,
            Some(validate_keyed_phone),
        ),
        rule(
            Phone,
            r"(?:\+?86[- ]?)?1[3-9][0-9][- ]?[0-9]{4}[- ]?[0-9]{4}",
            Whole,
            Some(validate_cn_mobile),
        ),
    ]
});

// ---------------------------------------------------------------------------
// Validators

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn byte_before(b: &[u8], s: usize, back: usize) -> Option<u8> {
    s.checked_sub(back).map(|i| b[i])
}

/// True if a digit-dot-digit sequence continues across `s` (backward) or `e`.
fn dotted_continues(b: &[u8], s: usize, e: usize) -> bool {
    let before = byte_before(b, s, 1);
    if before.is_some_and(|c| c.is_ascii_digit()) {
        return true;
    }
    if before == Some(b'.') && byte_before(b, s, 2).is_some_and(|c| c.is_ascii_digit()) {
        return true;
    }
    let after = b.get(e).copied();
    if after.is_some_and(|c| c.is_ascii_digit()) {
        return true;
    }
    after == Some(b'.') && b.get(e + 1).is_some_and(|c| c.is_ascii_digit())
}

fn min_len_8(_t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    (e - s >= 8).then_some((s, e, RedactKind::Token))
}

fn validate_user(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let name = &t[s..e];
    const SKIP: [&str; 5] = ["shared", "public", "default", "all", "default user"];
    if SKIP.iter().any(|k| name.eq_ignore_ascii_case(k)) {
        return None;
    }
    Some((s, e, RedactKind::UserPath))
}

fn validate_mac(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    let sep = b[s + 2];
    let before = byte_before(b, s, 1);
    if before.is_some_and(is_hex) {
        return None;
    }
    if before == Some(sep) && byte_before(b, s, 2).is_some_and(is_hex) {
        return None;
    }
    let after = b.get(e).copied();
    if after.is_some_and(is_hex) {
        return None;
    }
    if after == Some(sep) && b.get(e + 1).copied().is_some_and(is_hex) {
        return None;
    }
    Some((s, e, RedactKind::Mac))
}

fn validate_mac_dotted(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    // Must contain a hex letter, otherwise it is a dotted number.
    if !b[s..e].iter().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if byte_before(b, s, 1).is_some_and(|c| is_word(c) || c == b'.') {
        return None;
    }
    if b.get(e).copied().is_some_and(is_word)
        || (b.get(e) == Some(&b'.') && b.get(e + 1).copied().is_some_and(is_word))
    {
        return None;
    }
    Some((s, e, RedactKind::Mac))
}

fn validate_ipv6(t: &str, mut s: usize, mut e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    while e > s && b[e - 1] == b'.' {
        e -= 1;
    }
    if e - s >= 2 && b[e - 1] == b':' && b[e - 2] != b':' {
        e -= 1;
    }
    if e - s >= 2 && b[s] == b':' && b[s + 1] != b':' {
        s += 1;
    }
    let cand = &t[s..e];
    if cand == "::" || cand.parse::<Ipv6Addr>().is_err() {
        return None;
    }
    // `a::b`, `dead::beef`: compressed forms made only of letters are almost
    // always C++ / Rust paths, not addresses. Real ones (`fe80::1`, `::1`)
    // carry a digit.
    if cand.contains("::") && !cand.bytes().any(|c| c.is_ascii_digit()) {
        return None;
    }
    // Reject `Class::member` style hits: the address must not be glued to a
    // word on either side.
    if byte_before(b, s, 1).is_some_and(is_word) || b.get(e).copied().is_some_and(is_word) {
        return None;
    }
    Some((s, e, RedactKind::Ipv6))
}

fn validate_ipv4(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    if t[s..e]
        .split('.')
        .any(|o| o.parse::<u16>().map_or(true, |v| v > 255))
    {
        return None;
    }
    if dotted_continues(b, s, e) || preceded_by_version_word(b, s) {
        return None;
    }
    Some((s, e, RedactKind::Ipv4))
}

/// `v1.2.3.4`, `version 1.2.3.4`, `Version: 1.2.3.4`, `appVersion="1.2.3.4"`, `versionName=1.2.3.4`.
fn preceded_by_version_word(b: &[u8], s: usize) -> bool {
    let mut i = s;
    let mut skipped = 0;
    while i > 0 && skipped < 4 && matches!(b[i - 1], b' ' | b'\t' | b'=' | b':' | b'"' | b'\'') {
        i -= 1;
        skipped += 1;
    }
    let end = i;
    while i > 0 && (b[i - 1].is_ascii_alphabetic() || b[i - 1] == b'_' || b[i - 1] == b'.') {
        i -= 1;
    }
    let word: String = b[i..end]
        .iter()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase() as char)
        .collect();
    // The token may end in '.', as in `ver. 1.2.3.4`; letters before it count.
    matches!(word.as_str(), "v" | "ver" | "fw" | "firmware") || word.contains("version")
}

fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(d - b'0');
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn all_same(digits: &[u8]) -> bool {
    digits.iter().all(|&d| d == digits[0])
}

fn validate_imei_dashed(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    if byte_before(b, s, 1).is_some_and(|c| is_word(c) || c == b'-')
        || b.get(e).copied().is_some_and(|c| is_word(c) || c == b'-')
    {
        return None;
    }
    let digits: Vec<u8> = b[s..e].iter().copied().filter(u8::is_ascii_digit).collect();
    (luhn_ok(&digits) && !all_same(&digits)).then_some((s, e, RedactKind::Imei))
}

/// A standalone 15-digit number: IMEI if the Luhn check passes, else IMSI if
/// it starts with an assigned MCC.
fn validate_bare_15(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    if dotted_continues(b, s, e)
        || byte_before(b, s, 1).is_some_and(|c| c.is_ascii_alphabetic())
        || b.get(e).copied().is_some_and(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    let digits = &b[s..e];
    if all_same(digits) {
        return None;
    }
    if luhn_ok(digits) {
        return Some((s, e, RedactKind::Imei));
    }
    let mcc = digits[..3]
        .iter()
        .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
    MCC_LIST
        .binary_search(&mcc)
        .is_ok()
        .then_some((s, e, RedactKind::Imsi))
}

fn validate_keyed_phone(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let digits: Vec<u8> = t.as_bytes()[s..e]
        .iter()
        .copied()
        .filter(u8::is_ascii_digit)
        .collect();
    ((7..=15).contains(&digits.len()) && !all_same(&digits)).then_some((s, e, RedactKind::Phone))
}

fn validate_cn_mobile(t: &str, s: usize, e: usize) -> Option<(usize, usize, RedactKind)> {
    let b = t.as_bytes();
    let bad_neighbor = |c: u8| c.is_ascii_digit() || c.is_ascii_alphabetic() || c == b'.';
    if byte_before(b, s, 1).is_some_and(bad_neighbor) || b.get(e).copied().is_some_and(bad_neighbor)
    {
        return None;
    }
    let digits: Vec<u8> = b[s..e].iter().copied().filter(u8::is_ascii_digit).collect();
    (!digits.is_empty() && !all_same(&digits)).then_some((s, e, RedactKind::Phone))
}

/// ITU-T E.212 mobile country codes (sorted, for binary search).
const MCC_LIST: &[u16] = &[
    202, 204, 206, 208, 212, 213, 214, 216, 218, 219, 220, 221, 222, 225, 226, 228, 230, 231, 232,
    234, 235, 238, 240, 242, 244, 246, 247, 248, 250, 255, 257, 259, 260, 262, 266, 268, 270, 272,
    274, 276, 278, 280, 282, 283, 284, 286, 288, 289, 290, 292, 293, 294, 295, 297, 302, 308, 310,
    311, 312, 313, 314, 315, 316, 330, 332, 334, 338, 340, 342, 344, 346, 348, 350, 352, 354, 356,
    358, 360, 362, 363, 364, 365, 366, 368, 370, 372, 374, 376, 400, 401, 402, 404, 405, 406, 410,
    412, 413, 414, 415, 416, 417, 418, 419, 420, 421, 422, 424, 425, 426, 427, 428, 429, 430, 431,
    432, 434, 436, 437, 438, 440, 441, 450, 452, 454, 455, 456, 457, 460, 461, 466, 467, 470, 472,
    502, 505, 510, 514, 515, 520, 525, 528, 530, 536, 537, 539, 540, 541, 542, 543, 544, 545, 546,
    547, 548, 549, 550, 551, 552, 553, 554, 555, 602, 603, 604, 605, 606, 607, 608, 609, 610, 611,
    612, 613, 614, 615, 616, 617, 618, 619, 620, 621, 622, 623, 624, 625, 626, 627, 628, 629, 630,
    631, 632, 633, 634, 635, 636, 637, 638, 639, 640, 641, 642, 643, 645, 646, 647, 648, 649, 650,
    651, 652, 653, 654, 655, 657, 658, 659, 702, 704, 706, 708, 710, 712, 714, 716, 722, 724, 730,
    732, 734, 736, 738, 740, 742, 744, 746, 748, 750, 901,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Redactor {
        Redactor::new(RedactorConfig::default()).unwrap()
    }

    fn red(text: &str) -> String {
        r().redact(text)
    }

    fn kinds(text: &str) -> Vec<RedactKind> {
        let mut rd = r();
        rd.redact(text);
        rd.mappings().into_iter().map(|m| m.0).collect()
    }

    fn with_luhn(prefix14: &str) -> String {
        for d in 0..10 {
            let s = format!("{prefix14}{d}");
            if luhn_ok(s.as_bytes()) {
                return s;
            }
        }
        unreachable!()
    }

    #[test]
    fn mcc_list_sorted() {
        assert!(MCC_LIST.windows(2).all(|w| w[0] < w[1]));
    }

    // ---- IPv4
    #[test]
    fn ipv4_positive() {
        assert_eq!(red("connect to 10.0.0.12 ok"), "connect to <IP_1> ok");
        assert_eq!(red("peer=192.168.1.20:8443"), "peer=<IP_1>:8443");
        assert_eq!(red("[203.0.113.7]"), "[<IP_1>]");
        assert_eq!(red("host_10.1.2.3 up"), "host_<IP_1> up");
        assert_eq!(red("ip10.1.2.3"), "ip<IP_1>");
    }

    #[test]
    fn ipv4_negative() {
        for s in [
            "v1.2.3.4",
            "V10.0.0.1",
            "version 1.2.3.4",
            "Version: 10.0.0.1",
            "appVersion=\"2.3.4.5\"",
            "ver. 1.2.3.4",
            "firmware 1.2.3.4",
            "oid 1.3.6.1.4.1.2021",
            "build 1.2.3.4.5",
            "300.1.1.1",
            "1.2.3.456",
            "2024-12-05 10:20:30.123",
            "12.34.56",
            "sha 3f786850e387550fdab836ed7e6dc881de23001b",
        ] {
            assert_eq!(red(s), s, "{s}");
        }
    }

    // ---- IPv6
    #[test]
    fn ipv6_positive() {
        assert_eq!(red("addr 2001:db8::8a2e:370:7334 up"), "addr <IPV6_1> up");
        assert_eq!(red("[2001:db8::1]:8080"), "[<IPV6_1>]:8080");
        assert_eq!(red("fe80::1%wlan0"), "<IPV6_1>%wlan0");
        assert_eq!(red("src=::ffff:10.0.0.1"), "src=<IPV6_1>");
        assert_eq!(
            red("full 2001:0db8:0000:0000:0000:ff00:0042:8329."),
            "full <IPV6_1>."
        );
        assert_eq!(red("addr:fe80::abcd:1"), "addr:<IPV6_1>");
        assert_eq!(red("lo ::1"), "lo <IPV6_1>");
    }

    #[test]
    fn ipv6_negative() {
        for s in [
            "12:34:56",
            "10:20:30.123",
            "std::vector",
            "Base::add()",
            "a::b",
            "Foo::bar::baz",
            "ratio 1:2:3",
            "::",
        ] {
            assert_eq!(red(s), s, "{s}");
        }
    }

    // ---- Email
    #[test]
    fn email() {
        assert_eq!(
            red("from alice.w+test@example.co.jp to bob@test.example"),
            "from <EMAIL_1> to <EMAIL_2>"
        );
        for s in ["Foo@1a2b3c", "a @ b.com", "user@localhost"] {
            assert_eq!(red(s), s, "{s}");
        }
    }

    // ---- Tokens
    #[test]
    fn token_bearer_and_jwt() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlX2Zha2U";
        assert_eq!(red(&format!("token {jwt} end")), "token <TOKEN_1> end");
        assert_eq!(
            red("Authorization: Bearer abcDEF123456.xyz"),
            "Authorization: Bearer <TOKEN_1>"
        );
        assert_eq!(red("hdr bearer QWxhZGRpbjpvcGVu"), "hdr bearer <TOKEN_1>");
        assert_eq!(
            red("authorization=Basic dXNlcjpwYXNz"),
            "authorization=Basic <TOKEN_1>"
        );
        // too short to be a credential
        assert_eq!(red("a bearer bond"), "a bearer bond");
    }

    #[test]
    fn token_api_keys() {
        for key in [
            "sk-FAKEfake0123456789abcdef",
            "sk-ant-api03-FAKE0123456789abcdef",
            "ghp_FAKE0123456789abcdefghijklmnopqrstu",
            "AKIAFAKE0123456789AB",
            "xoxb-0000-FAKE-token-abc",
            "glpat-FAKE0123456789abcdefg",
            "sk_test_FAKE0123456789abcd",
        ] {
            assert_eq!(
                red(&format!("key {key} used")),
                "key <TOKEN_1> used",
                "{key}"
            );
        }
        for s in ["task-1234567890abcdefgh", "disk-cache-0123456789abcdef"] {
            assert_eq!(red(s), s, "{s}");
        }
    }

    #[test]
    fn token_key_values() {
        let cases = [
            ("password=hunter2 next", "password=<TOKEN_1> next"),
            ("PASSWORD: s3cr3t!", "PASSWORD: <TOKEN_1>"),
            (
                r#"{"password":"p a s s","user":"x"}"#,
                r#"{"password":"<TOKEN_1>","user":"x"}"#,
            ),
            ("secret='abc def'", "secret='<TOKEN_1>'"),
            ("?access_token=abc123&x=1", "?access_token=<TOKEN_1>&x=1"),
            ("api_key = K-123, y", "api_key = <TOKEN_1>, y"),
            ("apiKey:\"q1w2e3\"", "apiKey:\"<TOKEN_1>\""),
            ("client_secret=zzz;", "client_secret=<TOKEN_1>;"),
            ("x_auth_token=tok_1", "x_auth_token=<TOKEN_1>"),
            ("Cookie: SID=abc; theme=dark", "Cookie: <TOKEN_1>"),
            (
                "url https://admin:pa55@db.example.com/x",
                "url https://<TOKEN_1>@db.example.com/x",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(red(input), want, "{input}");
        }
        for s in [
            "token_count=5",
            "tokens=12",
            "password=\"\"",
            "no secrets here",
        ] {
            assert_eq!(red(s), s, "{s}");
        }
    }

    #[test]
    fn token_private_key_block() {
        let t =
            "k -----BEGIN RSA PRIVATE KEY-----\nMIIFAKE\nabc\n-----END RSA PRIVATE KEY----- done";
        assert_eq!(red(t), "k <TOKEN_1> done");
    }

    // ---- IMEI / IMSI
    #[test]
    fn imei() {
        let imei = with_luhn("86012300456789");
        assert_eq!(red(&format!("dev {imei} ok")), "dev <IMEI_1> ok");
        assert_eq!(kinds(&format!("dev {imei} ok")), vec![RedactKind::Imei]);
        // keyed form: no checksum required, 14-16 digits
        assert_eq!(red("imei=86012300456781"), "imei=<IMEI_1>");
        assert_eq!(red("IMEISV: 8601230045678912"), "IMEISV: <IMEI_1>");
        let d = with_luhn("35000011122233");
        let dashed = format!("{}-{}-{}-{}", &d[..2], &d[2..8], &d[8..14], &d[14..]);
        assert_eq!(red(&format!("({dashed})")), "(<IMEI_1>)");
    }

    #[test]
    fn imsi() {
        // 460 = valid MCC; make sure it is not Luhn-valid by construction.
        let mut imsi = "46000123456789".to_string();
        let good = with_luhn(&imsi);
        let last = (good.as_bytes()[14] - b'0' + 1) % 10;
        imsi.push(char::from(b'0' + last));
        assert_eq!(kinds(&format!("sub {imsi}")), vec![RedactKind::Imsi]);
        assert_eq!(red("imsi=310150123456789"), "imsi=<IMSI_1>");
        assert_eq!(
            red("subscriberId: 001010123456789"),
            "subscriberId: <IMSI_1>"
        );
    }

    #[test]
    fn imei_imsi_negative() {
        let not_luhn_bad_mcc = {
            // MCC 100 does not exist; adjust last digit so Luhn fails.
            let good = with_luhn("10012345678901");
            let last = (good.as_bytes()[14] - b'0' + 1) % 10;
            format!("{}{}", &good[..14], last)
        };
        for s in [
            "ts=1733390000123".to_string(),       // 13-digit epoch ms
            "ns=1733390000123456789".to_string(), // 19 digits
            "id 1234567890123456".to_string(),    // 16 digits
            "000000000000000".to_string(),        // all same (Luhn-valid)
            not_luhn_bad_mcc,
            "hash a860123004567896b".to_string(), // glued to hex
            "0.860123004567896".to_string(),      // decimal fraction
            "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string(),
        ] {
            assert_eq!(red(&s), s, "{s}");
        }
    }

    // ---- MAC
    #[test]
    fn mac() {
        assert_eq!(red("wlan0 aa:bb:cc:00:11:22 up"), "wlan0 <MAC_1> up");
        assert_eq!(red("bt=00-1A-2B-3C-4D-5E;"), "bt=<MAC_1>;");
        assert_eq!(red("cisco 001a.2b3c.4d5e"), "cisco <MAC_1>");
        for s in ["12:34:56", "2024.1205.1030"] {
            assert_eq!(red(s), s, "{s}");
        }
        // Eight groups is not a MAC, but it is a valid full IPv6 address;
        // redacting it as one is the intended leak-averse outcome.
        assert_eq!(red("aa:bb:cc:dd:ee:ff:00:11"), "<IPV6_1>");
    }

    // ---- user paths
    #[test]
    fn user_path() {
        assert_eq!(red("/Users/alice/Library/x"), "/Users/<USER_1>/Library/x");
        assert_eq!(red("open /home/bob/.ssh/id"), "open /home/<USER_1>/.ssh/id");
        assert_eq!(red(r"C:\Users\Carol\AppData"), r"C:\Users\<USER_1>\AppData");
        assert_eq!(
            red(r#""d:\\users\\carol\\x""#),
            r#""d:\\users\\<USER_1>\\x""#
        );
        assert_eq!(red("HOME=/home/dave"), "HOME=/home/<USER_1>");
        assert_eq!(red("/Users/Shared/x"), "/Users/Shared/x");
        // same user, same placeholder
        assert_eq!(
            red("/Users/alice/a /Users/alice/b"),
            "/Users/<USER_1>/a /Users/<USER_1>/b"
        );
    }

    // ---- custom / config
    #[test]
    fn custom_patterns_and_disabled() {
        let mut rd = Redactor::new(RedactorConfig {
            disabled: vec![RedactKind::Ipv4, RedactKind::Email],
            extra_patterns: vec![r"ORDER-[0-9]{6}".into()],
        })
        .unwrap();
        assert_eq!(
            rd.redact("ORDER-123456 from 10.0.0.1 by a@b.com"),
            "<CUSTOM_1> from 10.0.0.1 by a@b.com"
        );
    }

    #[test]
    fn disabled_dynamic_kind() {
        let imei = with_luhn("86012300456789");
        let mut rd = Redactor::new(RedactorConfig {
            disabled: vec![RedactKind::Imei],
            extra_patterns: vec![],
        })
        .unwrap();
        assert_eq!(rd.redact(&imei), imei);
    }

    #[test]
    fn invalid_pattern() {
        let err = Redactor::new(RedactorConfig {
            disabled: vec![],
            extra_patterns: vec!["(".into()],
        })
        .err()
        .unwrap();
        assert!(matches!(err, CoreError::InvalidArgument(_)));
    }

    #[test]
    fn custom_cannot_eat_placeholders() {
        let mut rd = Redactor::new(RedactorConfig {
            disabled: vec![],
            extra_patterns: vec![r"[A-Z]+_[0-9]+".into(), r"<[^>]*>".into()],
        })
        .unwrap();
        let once = rd.redact("ip 10.0.0.1");
        assert_eq!(once, "ip <IP_1>");
        assert_eq!(rd.redact(&once), once);
    }

    // ---- consistency, numbering, restore
    #[test]
    fn consistent_numbering_across_calls() {
        let mut rd = r();
        assert_eq!(
            rd.redact("10.0.0.1 10.0.0.2 10.0.0.1 a@b.io"),
            "<IP_1> <IP_2> <IP_1> <EMAIL_1>"
        );
        assert_eq!(rd.redact("x 10.0.0.2 c@d.io"), "x <IP_2> <EMAIL_2>");
        let m = rd.mappings();
        let ph: Vec<&str> = m.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(ph, ["<IP_1>", "<IP_2>", "<EMAIL_1>", "<EMAIL_2>"]);
        assert_eq!(m[0], (RedactKind::Ipv4, "<IP_1>".into(), "10.0.0.1".into()));
    }

    #[test]
    fn mappings_sorted_numerically() {
        let mut rd = r();
        let text: String = (1..=12).map(|i| format!("10.0.0.{i} ")).collect();
        rd.redact(&text);
        let ph: Vec<String> = rd.mappings().into_iter().map(|x| x.1).collect();
        let want: Vec<String> = (1..=12).map(|i| format!("<IP_{i}>")).collect();
        assert_eq!(ph, want);
    }

    #[test]
    fn placeholders_not_redacted_twice() {
        let mut rd = r();
        let text = "user a@b.com at 10.0.0.1 token=abc /Users/al/x";
        let once = rd.redact(text);
        assert_eq!(rd.redact(&once), once);
        assert_eq!(rd.restore(&once), text);
        // a fresh redactor leaves foreign placeholders alone too
        assert_eq!(r().redact(&once), once);
    }

    #[test]
    fn restore_round_trip_and_unknown_placeholders() {
        let mut rd = r();
        let text = "a 10.0.0.1 b aa:bb:cc:dd:ee:ff c x@y.org";
        let red = rd.redact(text);
        assert_eq!(rd.restore(&red), text);
        // AI answer reusing placeholders, plus one we never issued
        assert_eq!(
            rd.restore("check <IP_1> and <MAC_1>; ignore <IP_9>"),
            "check 10.0.0.1 and aa:bb:cc:dd:ee:ff; ignore <IP_9>"
        );
    }

    #[test]
    fn mixed_text() {
        let imei = with_luhn("99001234567890");
        let text = format!(
            "2024-12-05 10:20:30.123 I/Net(1234): v2.3.4.5 user=a.b@corp.example \
             ip=172.16.0.9 v6=[fd00::5]:443 mac=02:00:00:aa:bb:cc imei {imei} \
             path=/home/eve/app token=\"t0k\" Authorization: Bearer abcdefgh12345 \
             hash=3f786850e387550fdab836ed7e6dc881de23001b"
        );
        let mut rd = r();
        let out = rd.redact(&text);
        for secret in [
            "a.b@corp.example",
            "172.16.0.9",
            "fd00::5",
            "02:00:00:aa:bb:cc",
            imei.as_str(),
            "eve",
            "t0k",
            "abcdefgh12345",
        ] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        for kept in [
            "2024-12-05 10:20:30.123",
            "v2.3.4.5",
            "3f786850e387550fdab836ed7e6dc881de23001b",
            "I/Net(1234)",
        ] {
            assert!(out.contains(kept), "{kept} lost: {out}");
        }
        assert_eq!(rd.restore(&out), text);
    }

    #[test]
    fn unicode_text_is_safe() {
        let text = "用户 alice@example.com 登录自 10.0.0.1，路径 /Users/张三/文档";
        let mut rd = r();
        let out = rd.redact(text);
        assert_eq!(
            out,
            "用户 <EMAIL_1> 登录自 <IP_1>，路径 /Users/<USER_1>/文档"
        );
        assert_eq!(rd.restore(&out), text);
    }
}
