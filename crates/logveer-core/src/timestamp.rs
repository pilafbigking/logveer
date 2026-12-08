//! Line prefix parsing: timestamp, pid / tid, module (tag), and where the
//! message starts. Owner: wave 1 module A (indexer).
//!
//! Formats to support in v0.1 (SPEC.md §4): ISO-8601 (with or without zone),
//! `YYYY-MM-DD HH:MM:SS.mmm`, Android `logcat` (threadtime and brief),
//! Syslog (RFC 3164 and RFC 5424).
//!
//! The parser is hand-written over bytes (no regex) because it runs once per
//! raw line during indexing.
//!
//! Recognised shapes (an optional `[` ... `]` may wrap the date-time):
//!
//! | Format | Example |
//! | :--- | :--- |
//! | ISO-8601 / date-time | `2024-12-05T10:00:00.123+08:00 INFO [main] msg` |
//! | | `2024-12-05 10:00:00,123 - mod - INFO - msg` (Python logging) |
//! | logcat threadtime | `12-05 10:00:00.123  1234  5678 E Tag: msg` |
//! | logcat time | `12-05 10:00:00.123 E/Tag( 1234): msg` |
//! | logcat brief | `E/Tag( 1234): msg` |
//! | RFC 3164 | `<34>Dec  5 10:00:00 host sshd[123]: msg` (PRI optional) |
//! | RFC 5424 | `<34>1 2024-12-05T10:00:00Z host app 123 ID47 - msg` |
//!
//! Timestamps without a year (logcat, RFC 3164) are placed in year 2000 so they
//! order correctly within one file (a Dec → Jan wrap is not corrected).
//! Timestamps without a zone are taken as UTC.

/// Result of parsing the beginning of one raw line.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParsedPrefix {
    /// Milliseconds. Absolute epoch ms when the year/zone is known; for
    /// formats without a year (logcat, RFC 3164) a consistent ms value that
    /// still orders correctly within one file.
    pub ts_ms: Option<i64>,
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    /// Logcat tag, syslog program, or `[module]` style token.
    pub module: Option<String>,
    /// Byte offset in the line where the message part begins.
    pub message_start: usize,
}

impl ParsedPrefix {
    /// True when some prefix (timestamp, logcat brief header, ...) was found.
    pub fn has_prefix(&self) -> bool {
        self.message_start > 0 || self.ts_ms.is_some()
    }
}

/// Year used for formats that carry no year.
const DEFAULT_YEAR: i64 = 2000;

/// Parse the prefix of one line (no trailing newline, ANSI codes already removed).
pub fn parse_line_prefix(line: &str) -> ParsedPrefix {
    let b = line.as_bytes();
    let parsed = match b.first() {
        Some(b'<') => parse_syslog(b).or_else(|| parse_xml_event_prefix(line)),
        Some(b'{') => parse_json_prefix(line),
        Some(b'0'..=b'9') => parse_dated(b, 0)
            .or_else(|| parse_redis(b))
            .or_else(|| parse_clf_access(b))
            .or_else(|| parse_source_prefixed(b))
            .or_else(|| parse_embedded_epoch(b)),
        Some(b'[') => parse_dated(b, 1).or_else(|| parse_source_prefixed(b)),
        Some(b'A'..=b'Z') => parse_rfc3164_body(b, 0)
            .or_else(|| parse_logcat_brief(b, 0))
            .or_else(|| parse_source_prefixed(b)),
        Some(_) => parse_auditd_prefix(b)
            .or_else(|| parse_clf_access(b))
            .or_else(|| parse_source_prefixed(b)),
        _ => None,
    };
    let mut p = parsed.unwrap_or_default();
    // Never point past the end, and always at a char boundary (all prefix
    // delimiters are ASCII, but be defensive).
    p.message_start = p.message_start.min(b.len());
    while !line.is_char_boundary(p.message_start) {
        p.message_start -= 1;
    }
    p
}

/// True when `line` continues the previous entry (stack trace frames,
/// "Caused by:", indented lines, lines with no recognisable prefix while the
/// file otherwise has prefixes).
///
/// This function sees one line only. It recognises:
/// * Java / Kotlin frames (`at pkg.Cls.method(File.java:12)`), `Caused by:`,
///   `Suppressed:`, `... N more`;
/// * Python `Traceback (most recent call last):`, `File "x.py", line N`, and
///   the chained-exception separator sentences;
/// * for lines without a prefix: indented lines and blank lines.
///
/// For prefixed lines (e.g. logcat, where each stack frame carries its own
/// header) only the structural patterns above count, checked on the message
/// part. The file-level rule — an unprefixed line inside a file that otherwise
/// has prefixes — and the Python exception summary line after a traceback
/// need context and are applied by the indexer.
pub fn is_continuation_line(line: &str, prefix: &ParsedPrefix) -> bool {
    if prefix.has_prefix() {
        let body = line.get(prefix.message_start..).unwrap_or("");
        return is_structural_continuation(body);
    }
    let first = line.as_bytes().first();
    match first {
        None => true,
        Some(b' ' | b'\t') => true,
        _ => is_structural_continuation(line),
    }
}

/// Stack trace shapes that never start a new record.
fn is_structural_continuation(body: &str) -> bool {
    let indented = body.starts_with([' ', '\t']);
    let t = body.trim_start();
    if t.is_empty() {
        return false;
    }
    if let Some(rest) = t.strip_prefix("at ") {
        // `at com.foo.Bar.baz(Bar.java:10)`; unindented "at ..." prose is
        // only accepted when it ends like a frame.
        let rest = rest.trim_end();
        return indented || (rest.ends_with(')') && rest.contains('('));
    }
    if t.starts_with("Caused by:")
        || t.starts_with("Suppressed:")
        || t.starts_with("Traceback (most recent call last)")
        || t.starts_with("During handling of the above exception")
        || t.starts_with("The above exception was the direct cause")
    {
        return true;
    }
    if let Some(rest) = t.strip_prefix("... ") {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        return digits > 0 && rest[digits..].trim() == "more";
    }
    if let Some(rest) = t.strip_prefix("File \"") {
        return indented && rest.contains("\", line ");
    }
    false
}

/// `Name: text` / `pkg.Name` — the last line of a Python traceback. Only used
/// by the indexer while inside a traceback.
pub fn looks_like_exception_summary(line: &str) -> bool {
    let head = match line.find(':') {
        Some(i) => &line[..i],
        None => line.trim_end(),
    };
    !head.is_empty()
        && head
            .split('.')
            .all(|s| !s.is_empty() && is_identifier(s.as_bytes()))
}

fn is_identifier(s: &[u8]) -> bool {
    matches!(s.first(), Some(c) if c.is_ascii_alphabetic() || *c == b'_')
        && s.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

// ---------------------------------------------------------------------------
// Low-level byte helpers

/// Parse exactly `n` ASCII digits at `pos`.
fn digits(b: &[u8], pos: usize, n: usize) -> Option<u32> {
    let s = b.get(pos..pos + n)?;
    let mut v = 0u32;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    Some(v)
}

/// Parse 1..=10 digits at `pos`; returns (value, end).
fn number(b: &[u8], pos: usize) -> Option<(u32, usize)> {
    let mut end = pos;
    let mut v: u64 = 0;
    while end < b.len() && b[end].is_ascii_digit() && end - pos < 10 {
        v = v * 10 + (b[end] - b'0') as u64;
        end += 1;
    }
    if end == pos || v > u32::MAX as u64 {
        return None;
    }
    Some((v as u32, end))
}

fn skip_spaces(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && b[pos] == b' ' {
        pos += 1;
    }
    pos
}

fn token_end(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && b[pos] != b' ' {
        pos += 1;
    }
    pos
}

fn str_of(b: &[u8], from: usize, to: usize) -> String {
    String::from_utf8_lossy(&b[from..to]).into_owned()
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn epoch_ms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32, ms: u32) -> Option<i64> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    Some(((days * 24 + h as i64) * 60 + mi as i64) * 60_000 + s as i64 * 1000 + ms as i64)
}

/// `HH:MM:SS` followed by an optional `.fff` / `,fff` fraction (1–9 digits).
/// Returns (h, m, s, ms, end).
fn parse_time(b: &[u8], pos: usize) -> Option<(u32, u32, u32, u32, usize)> {
    let h = digits(b, pos, 2)?;
    if b.get(pos + 2) != Some(&b':') {
        return None;
    }
    let mi = digits(b, pos + 3, 2)?;
    if b.get(pos + 5) != Some(&b':') {
        return None;
    }
    let s = digits(b, pos + 6, 2)?;
    let mut end = pos + 8;
    let mut ms = 0;
    if matches!(b.get(end), Some(b'.' | b',')) && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        let start = end;
        while end < b.len() && b[end].is_ascii_digit() && end - start < 9 {
            if end - start < 3 {
                ms = ms * 10 + (b[end] - b'0') as u32;
            }
            end += 1;
        }
        for _ in (end - start)..3 {
            ms *= 10;
        }
    }
    if b.get(end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((h, mi, s, ms, end))
}

/// Optional zone right after the time: `Z`, `+HH`, `+HHMM`, `+HH:MM`.
/// Returns (offset ms to subtract, end).
fn parse_zone(b: &[u8], pos: usize) -> (i64, usize) {
    match b.get(pos) {
        Some(b'Z') => (0, pos + 1),
        Some(&sign @ (b'+' | b'-')) => {
            let Some(hh) = digits(b, pos + 1, 2) else {
                return (0, pos);
            };
            let (mm, end) = if b.get(pos + 3) == Some(&b':') {
                match digits(b, pos + 4, 2) {
                    Some(mm) => (mm, pos + 6),
                    None => return (0, pos),
                }
            } else if let Some(mm) = digits(b, pos + 3, 2) {
                (mm, pos + 5)
            } else {
                (0, pos + 3)
            };
            if hh > 23 || mm > 59 || b.get(end).is_some_and(u8::is_ascii_digit) {
                return (0, pos);
            }
            let off = (hh as i64 * 60 + mm as i64) * 60_000;
            (if sign == b'+' { off } else { -off }, end)
        }
        _ => (0, pos),
    }
}

/// `YYYY-MM-DD[T ]HH:MM:SS[.fff][zone]` (also `/` as date separator).
/// Returns (epoch ms, end).
fn parse_iso(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let y = digits(b, pos, 4)?;
    let sep = *b.get(pos + 4)?;
    if sep != b'-' && sep != b'/' {
        return None;
    }
    let mo = digits(b, pos + 5, 2)?;
    if b.get(pos + 7) != Some(&sep) {
        return None;
    }
    let d = digits(b, pos + 8, 2)?;
    if !matches!(b.get(pos + 10), Some(b'T' | b' ')) {
        return None;
    }
    let (h, mi, s, ms, end) = parse_time(b, pos + 11)?;
    let (zone, end) = parse_zone(b, end);
    Some((epoch_ms(y as i64, mo, d, h, mi, s, ms)? - zone, end))
}

/// logcat `MM-DD HH:MM:SS.mmm` or Proxifier `MM.DD HH:MM:SS` (no year). Returns (ms, end).
fn parse_month_day(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let mo = digits(b, pos, 2)?;
    if !matches!(b.get(pos + 2), Some(b'-' | b'.')) {
        return None;
    }
    let d = digits(b, pos + 3, 2)?;
    if b.get(pos + 5) != Some(&b' ') {
        return None;
    }
    let (h, mi, s, ms, end) = parse_time(b, pos + 6)?;
    Some((epoch_ms(DEFAULT_YEAR, mo, d, h, mi, s, ms)?, end))
}

/// 2-digit year `YY/MM/DD HH:MM:SS[.fff]` or `YY-MM-DD HH:MM:SS[.fff]` (e.g. Spark).
fn parse_short_year_date(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let yy = digits(b, pos, 2)?;
    let sep = *b.get(pos + 2)?;
    if sep != b'/' && sep != b'-' {
        return None;
    }
    let mo = digits(b, pos + 3, 2)?;
    if b.get(pos + 5) != Some(&sep) {
        return None;
    }
    let d = digits(b, pos + 6, 2)?;
    if b.get(pos + 8) != Some(&b' ') {
        return None;
    }
    let (h, mi, s, ms, end) = parse_time(b, pos + 9)?;
    Some((epoch_ms(2000 + yy as i64, mo, d, h, mi, s, ms)?, end))
}

/// MySQL / MariaDB 6-digit short date `YYMMDD [ H|HH]:MM:SS[.fff]`
/// (e.g. `161209 13:08:33` or `191015  9:46:45`).
fn parse_mysql_yymmdd(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let yy = digits(b, pos, 2)?;
    let mo = digits(b, pos + 2, 2)?;
    let d = digits(b, pos + 4, 2)?;
    if b.get(pos + 6) != Some(&b' ') {
        return None;
    }
    let mut p = pos + 7;
    if b.get(p) == Some(&b' ') {
        p += 1;
    }
    let (h, p) = digits_1_2(b, p)?;
    if b.get(p) != Some(&b':') {
        return None;
    }
    let mi = digits(b, p + 1, 2)?;
    if b.get(p + 3) != Some(&b':') {
        return None;
    }
    let s = digits(b, p + 4, 2)?;
    let mut end = p + 6;
    let mut ms = 0u32;
    if matches!(b.get(end), Some(b'.' | b',')) && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        let start = end;
        while end < b.len() && b[end].is_ascii_digit() && end - start < 9 {
            if end - start < 3 {
                ms = ms * 10 + (b[end] - b'0') as u32;
            }
            end += 1;
        }
        for _ in (end - start)..3 {
            ms *= 10;
        }
    }
    if b.get(end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((epoch_ms(2000 + yy as i64, mo, d, h, mi, s, ms)?, end))
}

/// Compact `YYMMDD HHMMSS` (e.g. HDFS `081109 203615`).
fn parse_compact_yymmdd(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let yy = digits(b, pos, 2)?;
    let mo = digits(b, pos + 2, 2)?;
    let d = digits(b, pos + 4, 2)?;
    if b.get(pos + 6) != Some(&b' ') {
        return None;
    }
    let h = digits(b, pos + 7, 2)?;
    let mi = digits(b, pos + 9, 2)?;
    let s = digits(b, pos + 11, 2)?;
    let end = pos + 13;
    if b.get(end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((epoch_ms(2000 + yy as i64, mo, d, h, mi, s, 0)?, end))
}

/// Parse 1 or 2 ASCII digits at `pos` (rejects 3+ consecutive digits).
fn digits_1_2(b: &[u8], pos: usize) -> Option<(u32, usize)> {
    let first = *b.get(pos)?;
    if !first.is_ascii_digit() {
        return None;
    }
    let mut v = (first - b'0') as u32;
    let mut end = pos + 1;
    if let Some(&second) = b.get(end)
        && second.is_ascii_digit()
    {
        if b.get(end + 1).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        v = v * 10 + (second - b'0') as u32;
        end += 1;
    }
    Some((v, end))
}

/// Compact `YYYYMMDD[- T]H:M:S[:fff]` (e.g. HealthApp `20171223-22:15:29:606`
/// or unpadded `20171224-0:10:9:443`).
fn parse_compact_yyyymmdd(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let y = digits(b, pos, 4)?;
    if !(1970..=2100).contains(&y) {
        return None;
    }
    let mo = digits(b, pos + 4, 2)?;
    let d = digits(b, pos + 6, 2)?;
    if !matches!(b.get(pos + 8), Some(b'-' | b' ' | b'T')) {
        return None;
    }
    let (h, p) = digits_1_2(b, pos + 9)?;
    if b.get(p) != Some(&b':') {
        return None;
    }
    let (mi, p) = digits_1_2(b, p + 1)?;
    if b.get(p) != Some(&b':') {
        return None;
    }
    let (s, mut end) = digits_1_2(b, p + 1)?;
    let mut ms = 0u32;
    if matches!(b.get(end), Some(b'.' | b',')) && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        let start = end;
        while end < b.len() && b[end].is_ascii_digit() && end - start < 9 {
            if end - start < 3 {
                ms = ms * 10 + (b[end] - b'0') as u32;
            }
            end += 1;
        }
        for _ in (end - start)..3 {
            ms *= 10;
        }
        if b.get(end).is_some_and(u8::is_ascii_digit) {
            return None;
        }
    } else if b.get(end) == Some(&b':') && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
        let mut p = end + 1;
        let start = p;
        let mut colon_ms = 0u32;
        while p < b.len() && b[p].is_ascii_digit() && p - start < 3 {
            colon_ms = colon_ms * 10 + (b[p] - b'0') as u32;
            p += 1;
        }
        if b.get(p).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        ms = colon_ms;
        end = p;
    }
    Some((epoch_ms(y as i64, mo, d, h, mi, s, ms)?, end))
}

const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// RFC 3164 `Mmm dd HH:MM:SS` (day may be space padded). Returns (ms, end).
fn parse_bsd_time(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let mon = b.get(pos..pos + 3)?;
    let mo = MONTHS.iter().position(|m| &m[..] == mon)? as u32 + 1;
    if b.get(pos + 3) != Some(&b' ') {
        return None;
    }
    let mut p = pos + 4;
    if b.get(p) == Some(&b' ') {
        p += 1;
    }
    let (d, p) = number(b, p)?;
    if p - pos > 6 || b.get(p) != Some(&b' ') {
        return None;
    }
    let (h, mi, s, ms, end) = parse_time(b, p + 1)?;
    Some((epoch_ms(DEFAULT_YEAR, mo, d, h, mi, s, ms)?, end))
}

// ---------------------------------------------------------------------------
// Format parsers. Each returns None when the line does not match.

/// Nginx / Apache CLF: `DD/Mon/YYYY:HH:MM:SS[.fff][ ±HHMM]`.
/// Returns `(epoch_ms, end_before_closing_bracket)`.
fn parse_clf_time(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let d = digits(b, pos, 2)?;
    if b.get(pos + 2) != Some(&b'/') {
        return None;
    }
    let mon = b.get(pos + 3..pos + 6)?;
    let mo = MONTHS.iter().position(|m| &m[..] == mon)? as u32 + 1;
    if b.get(pos + 6) != Some(&b'/') {
        return None;
    }
    let y = digits(b, pos + 7, 4)?;
    if b.get(pos + 11) != Some(&b':') {
        return None;
    }
    let (h, mi, s, ms, mut end) = parse_time(b, pos + 12)?;
    let mut zone = 0i64;
    if b.get(end) == Some(&b' ') {
        let (z, z_end) = parse_zone(b, end + 1);
        if z_end > end + 1 {
            zone = z;
            end = z_end;
        }
    }
    Some((epoch_ms(y as i64, mo, d, h, mi, s, ms)? - zone, end))
}

/// Standard Nginx / Apache access log: `<host> <ident> <user> [DD/Mon/YYYY:HH:MM:SS +0900] ...`.
fn parse_clf_access(b: &[u8]) -> Option<ParsedPrefix> {
    let limit = b.len().min(96);
    let open = memchr::memchr(b'[', &b[..limit])?;
    if open == 0 || b[open - 1] != b' ' {
        return None;
    }
    let (ts, end) = parse_clf_time(b, open + 1)?;
    if b.get(end) != Some(&b']') {
        return None;
    }
    let msg = skip_ws(b, end + 1);
    Some(ParsedPrefix {
        ts_ms: Some(ts),
        pid: None,
        tid: None,
        module: None,
        message_start: msg,
    })
}

/// Unix epoch seconds (10 digits, optional `.frac`), milliseconds (13 digits),
/// microseconds (16 digits), or nanoseconds (19 digits).
fn parse_epoch(b: &[u8], pos: usize) -> Option<(i64, usize)> {
    let mut end = pos;
    while end < b.len() && b[end].is_ascii_digit() && end - pos < 20 {
        end += 1;
    }
    let len = end - pos;
    if len == 10 {
        let secs: i64 = std::str::from_utf8(&b[pos..end]).ok()?.parse().ok()?;
        if !(1_000_000_000..=4_102_444_800).contains(&secs) {
            return None;
        }
        let mut ms = 0i64;
        if b.get(end) == Some(&b'.') && b.get(end + 1).is_some_and(u8::is_ascii_digit) {
            end += 1;
            let f_start = end;
            while end < b.len() && b[end].is_ascii_digit() && end - f_start < 9 {
                if end - f_start < 3 {
                    ms = ms * 10 + (b[end] - b'0') as i64;
                }
                end += 1;
            }
            for _ in (end - f_start)..3 {
                ms *= 10;
            }
            if b.get(end).is_some_and(u8::is_ascii_digit) {
                return None;
            }
        }
        Some((secs * 1000 + ms, end))
    } else if len == 13 && !b.get(end).is_some_and(u8::is_ascii_digit) {
        let ms: i64 = std::str::from_utf8(&b[pos..end]).ok()?.parse().ok()?;
        if !(1_000_000_000_000..=4_102_444_800_000).contains(&ms) {
            return None;
        }
        Some((ms, end))
    } else if len == 16 && !b.get(end).is_some_and(u8::is_ascii_digit) {
        let us: i64 = std::str::from_utf8(&b[pos..end]).ok()?.parse().ok()?;
        if !(1_000_000_000_000_000..=4_102_444_800_000_000).contains(&us) {
            return None;
        }
        Some((us / 1_000, end))
    } else if len == 19 && !b.get(end).is_some_and(u8::is_ascii_digit) {
        let ns: i64 = std::str::from_utf8(&b[pos..end]).ok()?.parse().ok()?;
        if !(1_000_000_000_000_000_000..=4_102_444_800_000_000_000).contains(&ns) {
            return None;
        }
        Some((ns / 1_000_000, end))
    } else {
        None
    }
}

/// Redis log lines:
/// - Redis 4+: `26571:M 27 Dec 2018 11:19:18.874 * msg`
/// - Redis 3:  `4961:M 30 May 12:50:13.457 * msg`
/// - Redis 1/2: `30 May 10:03:19 - msg`
fn parse_redis(b: &[u8]) -> Option<ParsedPrefix> {
    let mut p = 0usize;
    let mut pid = None;
    if let Some((n, end)) = number(b, 0)
        && b.get(end) == Some(&b':')
        && matches!(b.get(end + 1), Some(b'M' | b'S' | b'C' | b'X'))
        && b.get(end + 2) == Some(&b' ')
    {
        pid = Some(n);
        p = skip_spaces(b, end + 3);
    }
    let (d, p) = digits_1_2(b, p)?;
    if b.get(p) != Some(&b' ') {
        return None;
    }
    let mon_pos = p + 1;
    let mon = b.get(mon_pos..mon_pos + 3)?;
    let mo = MONTHS.iter().position(|m| &m[..] == mon)? as u32 + 1;
    if b.get(mon_pos + 3) != Some(&b' ') {
        return None;
    }
    let after_mon = skip_spaces(b, mon_pos + 4);
    let (y, time_pos) = if let Some(yr) = digits(b, after_mon, 4)
        && (1970..=2100).contains(&yr)
        && b.get(after_mon + 4) == Some(&b' ')
    {
        (yr as i64, skip_spaces(b, after_mon + 5))
    } else {
        (DEFAULT_YEAR, after_mon)
    };
    let (h, mi, s, ms, end) = parse_time(b, time_pos)?;
    if !matches!(b.get(end), None | Some(b' ' | b'\t')) {
        return None;
    }
    let ts = epoch_ms(y, mo, d, h, mi, s, ms)?;
    let mut msg = skip_ws(b, end);
    if matches!(b.get(msg), Some(b'*' | b'#' | b'-' | b'.'))
        && matches!(b.get(msg + 1), None | Some(b' ' | b'\t'))
    {
        msg = skip_ws(b, msg + 1);
    }
    Some(ParsedPrefix {
        ts_ms: Some(ts),
        pid,
        tid: None,
        module: None,
        message_start: msg,
    })
}

/// Linux `auditd` line: `type=SYSCALL msg=audit(1642724221.475:149): ...`.
/// Keeps `message_start = 0` so `type=...` stays part of the Drain template.
fn parse_auditd_prefix(b: &[u8]) -> Option<ParsedPrefix> {
    if !b.starts_with(b"type=") {
        return None;
    }
    let limit = b.len().min(64);
    let needle = b"msg=audit(";
    let idx = memchr::memmem::find(&b[..limit], needle)?;
    let ep_start = idx + needle.len();
    let (ts, ep_end) = parse_epoch(b, ep_start)?;
    if b.get(ep_end) != Some(&b':') {
        return None;
    }
    Some(ParsedPrefix {
        ts_ms: Some(ts),
        pid: None,
        tid: None,
        module: Some("auditd".to_owned()),
        message_start: 0,
    })
}

/// Lines that start with a date-time (optionally inside `[` `]`).
fn parse_dated(b: &[u8], start: usize) -> Option<ParsedPrefix> {
    let (ts, mut pos, iso, from_epoch) = if let Some((ts, end)) = parse_iso(b, start) {
        (ts, end, true, false)
    } else if let Some((ts, end)) = parse_short_year_date(b, start) {
        (ts, end, false, false)
    } else if let Some((ts, end)) = parse_compact_yyyymmdd(b, start) {
        (ts, end, false, false)
    } else if let Some((ts, end)) = parse_mysql_yymmdd(b, start) {
        (ts, end, false, false)
    } else if let Some((ts, end)) = parse_compact_yymmdd(b, start) {
        (ts, end, false, false)
    } else if let Some((ts, end)) = parse_month_day(b, start) {
        (ts, end, false, false)
    } else if start == 1
        && let Some((ts, end)) = parse_clf_time(b, start)
    {
        (ts, end, false, false)
    } else {
        let (ts, end) = parse_epoch(b, start)?;
        (ts, end, false, true)
    };
    if start == 1 {
        if b.get(pos) != Some(&b']') {
            return None;
        }
        pos += 1;
    }
    // The timestamp must be followed by a separator or the end of the line.
    match b.get(pos) {
        None | Some(b' ' | b'\t' | b':' | b'|' | b'[' | b']' | b',') => {}
        _ => return None,
    }
    let mut p = if from_epoch && let Some(inner) = strip_embedded_bsd_syslog(b, skip_ws(b, pos)) {
        inner
    } else {
        parse_tail(b, pos, iso)
    };
    p.ts_ms = Some(ts);
    Some(p)
}

/// Supercomputer / dual-header syslog after an outer epoch (e.g. Thunderbird
/// `- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond[2915]: msg`).
/// Skips up to 3 intermediate header tokens to locate the inner RFC 3164 body.
fn strip_embedded_bsd_syslog(b: &[u8], mut pos: usize) -> Option<ParsedPrefix> {
    let limit = b.len().min(pos + 48);
    for _ in 0..3 {
        if pos >= limit {
            break;
        }
        if let Some(p) = parse_rfc3164_body(b, pos)
            && p.module.is_some()
        {
            return Some(p);
        }
        pos = skip_ws(b, token_end(b, pos));
    }
    None
}

/// Embedded Unix epoch after a leading numeric record ID (e.g. HPC
/// `134681 node-246 unix.hw state_change.unavailable 1077804742 1 ...`).
/// Keeps `message_start = 0` so Drain clusters the full body normally.
fn parse_embedded_epoch(b: &[u8]) -> Option<ParsedPrefix> {
    let (_, mut pos) = number(b, 0)?;
    if b.get(pos) != Some(&b' ') {
        return None;
    }
    let limit = b.len().min(96);
    let mut tok_idx = 0usize;
    let mut module = None;
    while pos < limit && tok_idx < 5 {
        pos = skip_ws(b, pos);
        if pos >= limit {
            break;
        }
        let end = token_end(b, pos);
        tok_idx += 1;
        if tok_idx == 2 && b[pos..end].contains(&b'.') {
            module = Some(str_of(b, pos, end));
        }
        if let Some((ts, ep_end)) = parse_epoch(b, pos)
            && ep_end == end
        {
            return Some(ParsedPrefix {
                ts_ms: Some(ts),
                pid: None,
                tid: None,
                module,
                message_start: 0,
            });
        }
        pos = end;
    }
    None
}

/// Whatever follows a timestamp: logcat headers, syslog host/program, or a
/// generic `LEVEL [module]` run.
fn parse_tail(b: &[u8], pos: usize, iso: bool) -> ParsedPrefix {
    let pos = skip_ws(b, pos);
    if let Some(p) = parse_logcat_threadtime_tail(b, pos) {
        return p;
    }
    if let Some(p) = parse_logcat_brief(b, pos) {
        return p;
    }
    if iso && let Some(p) = parse_syslog_host_tag(b, pos, true) {
        return p;
    }
    parse_generic_tail(b, pos)
}

fn skip_ws(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && (b[pos] == b' ' || b[pos] == b'\t') {
        pos += 1;
    }
    pos
}

fn is_logcat_level(c: u8) -> bool {
    matches!(c, b'V' | b'D' | b'I' | b'W' | b'E' | b'F' | b'A' | b'S')
}

/// `PID TID L Tag: msg` after a logcat threadtime timestamp.
fn parse_logcat_threadtime_tail(b: &[u8], pos: usize) -> Option<ParsedPrefix> {
    let (pid, p) = number(b, pos)?;
    if b.get(p) != Some(&b' ') {
        return None;
    }
    let (tid, p) = number(b, skip_spaces(b, p))?;
    if b.get(p) != Some(&b' ') {
        return None;
    }
    let p = skip_spaces(b, p);
    if !is_logcat_level(*b.get(p)?) || b.get(p + 1) != Some(&b' ') {
        return None;
    }
    let tag_start = p + 2;
    let colon = memchr::memchr(b':', &b[tag_start..])? + tag_start;
    let mut tag_end = colon;
    while tag_end > tag_start && b[tag_end - 1] == b' ' {
        tag_end -= 1;
    }
    let mut msg = colon + 1;
    if b.get(msg) == Some(&b' ') {
        msg += 1;
    }
    Some(ParsedPrefix {
        ts_ms: None,
        pid: Some(pid),
        tid: Some(tid),
        module: (tag_end > tag_start).then(|| str_of(b, tag_start, tag_end)),
        message_start: msg,
    })
}

/// `L/Tag( PID): msg` (logcat brief, also the tail of `-v time`).
fn parse_logcat_brief(b: &[u8], pos: usize) -> Option<ParsedPrefix> {
    if !is_logcat_level(*b.get(pos)?) || b.get(pos + 1) != Some(&b'/') {
        return None;
    }
    let tag_start = pos + 2;
    let open = memchr::memchr(b'(', &b[tag_start..])? + tag_start;
    let (pid, p) = number(b, skip_spaces(b, open + 1))?;
    if b.get(p) != Some(&b')') || b.get(p + 1) != Some(&b':') {
        return None;
    }
    let mut tag_end = open;
    while tag_end > tag_start && b[tag_end - 1] == b' ' {
        tag_end -= 1;
    }
    let mut msg = p + 2;
    if b.get(msg) == Some(&b' ') {
        msg += 1;
    }
    Some(ParsedPrefix {
        ts_ms: None,
        pid: Some(pid),
        tid: None,
        module: (tag_end > tag_start).then(|| str_of(b, tag_start, tag_end)),
        message_start: msg,
    })
}

/// `<PRI>` then RFC 5424 (`VERSION SP ...`) or RFC 3164.
fn parse_syslog(b: &[u8]) -> Option<ParsedPrefix> {
    let close = b.iter().take(5).position(|&c| c == b'>')?;
    let (_pri, end) = number(b, 1)?;
    if end != close || close < 2 {
        return None;
    }
    let pos = close + 1;
    if let Some((_v, vend)) = number(b, pos)
        && b.get(vend) == Some(&b' ')
        && vend - pos <= 2
    {
        return parse_rfc5424(b, vend + 1);
    }
    if let Some(p) = parse_rfc3164_body(b, pos) {
        return Some(p);
    }
    // Some relays send an ISO timestamp after PRI.
    let (ts, end) = parse_iso(b, pos)?;
    let mut p = parse_syslog_host_tag(b, skip_spaces(b, end), false)
        .unwrap_or_else(|| parse_generic_tail(b, end));
    p.ts_ms = Some(ts);
    Some(p)
}

/// `Mmm dd HH:MM:SS host tag[pid]: msg`.
fn parse_rfc3164_body(b: &[u8], pos: usize) -> Option<ParsedPrefix> {
    let (ts, end) = parse_bsd_time(b, pos)?;
    if !matches!(b.get(end), None | Some(b' ')) {
        return None;
    }
    let p = skip_spaces(b, end);
    let mut out = parse_syslog_host_tag(b, p, false).unwrap_or_else(|| {
        // No recognisable tag: message starts after the host name.
        let host_end = token_end(b, p);
        ParsedPrefix {
            message_start: skip_spaces(b, host_end).max(end),
            ..Default::default()
        }
    });
    out.ts_ms = Some(ts);
    Some(out)
}

/// `host tag[pid]: msg`, `host tag: msg`, or macOS `host tag[pid] <Level>: msg`.
/// With `require_pid`, only the `tag[pid]` form is accepted (used after ISO
/// timestamps, where `host tag:` would be ambiguous with ordinary logs).
fn parse_syslog_host_tag(b: &[u8], pos: usize, require_pid: bool) -> Option<ParsedPrefix> {
    let host_end = token_end(b, pos);
    if host_end == pos || host_end >= b.len() {
        return None;
    }
    let tag_start = host_end + 1;
    let mut p = tag_start;
    while p < b.len() && !matches!(b[p], b'[' | b':' | b' ') {
        p += 1;
    }
    if p == tag_start || p >= b.len() {
        return None;
    }
    let tag_end = p;
    let mut pid = None;
    if b[p] == b'[' {
        let (n, e) = number(b, p + 1)?;
        if b.get(e) != Some(&b']') {
            return None;
        }
        pid = Some(n);
        p = e + 1;
        // macOS: ` <Notice>` between `]` and `:`.
        if b.get(p) == Some(&b' ') && b.get(p + 1) == Some(&b'<') {
            let close = memchr::memchr(b'>', &b[p + 1..])? + p + 1;
            p = close + 1;
        }
    } else if require_pid {
        return None;
    }
    if b.get(p) != Some(&b':') {
        return None;
    }
    let mut msg = p + 1;
    if b.get(msg) == Some(&b' ') {
        msg += 1;
    }
    Some(ParsedPrefix {
        ts_ms: None,
        pid,
        tid: None,
        module: Some(str_of(b, tag_start, tag_end)),
        message_start: msg,
    })
}

/// Compound prefix where a source/filename/container tag precedes the timestamp:
/// - `nova-api.log.1.2017-05-16_13:53:08 2017-05-16 00:00:00.008 25746 INFO ...`
/// - `api-1 | 2026-12-07T10:00:00.123Z INFO started`
/// - `[pod/web-1/app] 2026-12-07T10:00:00Z WARN retry`
/// - `app.log:2026-12-07 10:00:00 ERROR boom`
fn parse_source_prefixed(b: &[u8]) -> Option<ParsedPrefix> {
    if matches!(b.first(), None | Some(b' ' | b'\t')) {
        return None;
    }
    let limit = b.len().min(96);
    let mut sep = 0usize;
    let mut saw_source_char = false;
    while sep < limit {
        match b[sep] {
            b' ' | b'\t' | b'|' => break,
            b':' if (b.get(sep + 1) == Some(&b'[') && parse_dated(b, sep + 2).is_some())
                || (b.get(sep + 1).is_some_and(u8::is_ascii_digit)
                    && parse_dated(b, sep + 1).is_some()) =>
            {
                break;
            }
            c => {
                if matches!(c, b'.' | b'/' | b'-' | b'_' | b'[' | b']' | b':') {
                    saw_source_char = true;
                }
                sep += 1;
            }
        }
    }
    if sep == 0 || sep >= limit {
        return None;
    }
    let mut next = skip_ws(b, sep);
    let has_pipe = b.get(next) == Some(&b'|');
    if has_pipe {
        next = skip_ws(b, next + 1);
    } else if b.get(next) == Some(&b':') {
        next += 1;
    }
    if !has_pipe && !saw_source_char {
        return None;
    }
    let mut p = match b.get(next) {
        Some(b'[') => parse_dated(b, next + 1)?,
        Some(b'0'..=b'9') => parse_dated(b, next)?,
        Some(b'A'..=b'Z') => parse_rfc3164_body(b, next)?,
        _ => return None,
    };
    if p.module.is_none() {
        let src = str_of(b, 0, sep);
        let cleaned = src.trim_matches(|c: char| c == '[' || c == ']' || c == ':');
        if !cleaned.is_empty() {
            p.module = Some(cleaned.to_owned());
        }
    }
    Some(p)
}

/// `TIMESTAMP HOST APP PROCID MSGID SD [MSG]` after `<PRI>VERSION `.
fn parse_rfc5424(b: &[u8], pos: usize) -> Option<ParsedPrefix> {
    let (ts, mut p) = if b.get(pos) == Some(&b'-') {
        (None, pos + 1)
    } else {
        let (ts, end) = parse_iso(b, pos)?;
        (Some(ts), end)
    };
    let mut fields = [(0usize, 0usize); 4]; // host, app, procid, msgid
    for f in fields.iter_mut() {
        if b.get(p) != Some(&b' ') {
            return None;
        }
        let s = p + 1;
        let e = token_end(b, s);
        if e == s {
            return None;
        }
        *f = (s, e);
        p = e;
    }
    if b.get(p) != Some(&b' ') {
        return None;
    }
    p += 1;
    // Structured data: `-` or one or more `[...]` blocks.
    if b.get(p) == Some(&b'-') {
        p += 1;
    } else {
        if b.get(p) != Some(&b'[') {
            return None;
        }
        while b.get(p) == Some(&b'[') {
            let mut in_quotes = false;
            p += 1;
            loop {
                match b.get(p)? {
                    b'\\' if in_quotes => p += 1,
                    b'"' => in_quotes = !in_quotes,
                    b']' if !in_quotes => break,
                    _ => {}
                }
                p += 1;
            }
            p += 1;
        }
    }
    if b.get(p) == Some(&b' ') {
        p += 1;
    }
    if b[p..].starts_with(&[0xEF, 0xBB, 0xBF]) {
        p += 3;
    }
    let field = |(s, e): (usize, usize)| (&b[s..e] != b"-").then_some((s, e));
    Some(ParsedPrefix {
        ts_ms: ts,
        pid: field(fields[2]).and_then(|(s, e)| {
            let (n, end) = number(b, s)?;
            (end == e).then_some(n)
        }),
        tid: None,
        module: field(fields[1]).map(|(s, e)| str_of(b, s, e)),
        message_start: p,
    })
}

const LEVELS: [&[u8]; 14] = [
    b"TRACE",
    b"DEBUG",
    b"INFO",
    b"NOTICE",
    b"WARN",
    b"WARNING",
    b"ERROR",
    b"ERR",
    b"SEVERE",
    b"FATAL",
    b"CRITICAL",
    b"CRIT",
    b"VERBOSE",
    b"ALERT",
];

const TZ_ABBREVS: [&[u8]; 34] = [
    b"UTC", b"GMT", b"CET", b"CEST", b"EET", b"EEST", b"WET", b"WEST", b"BST", b"IST", b"JST",
    b"KST", b"CST", b"CDT", b"EST", b"EDT", b"MST", b"MDT", b"PST", b"PDT", b"AKST", b"AKDT",
    b"HST", b"AEST", b"AEDT", b"ACST", b"AWST", b"NZST", b"NZDT", b"SGT", b"HKT", b"MSK", b"BRT",
    b"SAST",
];

fn is_tz_abbrev(w: &[u8]) -> bool {
    TZ_ABBREVS.contains(&w)
}

fn is_level(w: &[u8]) -> bool {
    LEVELS.contains(&w)
}

/// After a timestamp: optional abbreviated timezone (e.g. PostgreSQL `UTC`/`CEST`),
/// then up to a few `LEVEL`, `[module]` / `[pid]`, `pid` tokens,
/// or the Python `- name - LEVEL - ` run.
fn parse_generic_tail(b: &[u8], pos: usize) -> ParsedPrefix {
    let mut out = ParsedPrefix::default();
    let mut p = skip_ws(b, pos);
    // Strip abbreviated timezone immediately following the timestamp (e.g. `UTC`, `CEST`).
    let tz_end = p + b[p..].iter().take_while(|c| c.is_ascii_uppercase()).count();
    if tz_end > p
        && is_tz_abbrev(&b[p..tz_end])
        && matches!(b.get(tz_end), None | Some(b' ' | b'\t'))
    {
        p = skip_ws(b, tz_end);
    }
    // Optional `|`/`:`/`,` separator straight after the timestamp (including CSV `,val`).
    if matches!(b.get(p), Some(b'|' | b':' | b',')) && b.get(p + 1) == Some(&b' ') {
        p = skip_ws(b, p + 1);
    } else if b.get(p) == Some(&b',') && b.get(p + 1).is_some() {
        p += 1;
    }
    for _ in 0..4 {
        match b.get(p) {
            Some(b'[') => {
                let Some(close) = b[p + 1..].iter().take(80).position(|&c| c == b']') else {
                    break;
                };
                let inner = &b[p + 1..p + 1 + close];
                let trimmed = inner.trim_ascii();
                if trimmed.is_empty() {
                    break;
                }
                if is_level(trimmed) {
                    // `[INFO]`: consumed, not a module.
                } else if trimmed.iter().all(u8::is_ascii_digit) {
                    if out.pid.is_none() {
                        out.pid = number(trimmed, 0).map(|(n, _)| n);
                    }
                } else if out.module.is_none() {
                    out.module = Some(String::from_utf8_lossy(trimmed).into_owned());
                }
                p = p + 2 + close;
                if b.get(p) == Some(&b':') {
                    p += 1;
                }
                p = skip_ws(b, p);
            }
            Some(b'-') if b.get(p + 1) == Some(&b' ') => {
                let rest = &b[p + 2..];
                // Log4j / Zookeeper: `- INFO  [main:Class@101] - msg`.
                let lead_lvl = rest.iter().take_while(|c| c.is_ascii_uppercase()).count();
                if lead_lvl > 0
                    && is_level(&rest[..lead_lvl])
                    && matches!(rest.get(lead_lvl), Some(b' ' | b'\t'))
                {
                    p = skip_ws(b, p + 2 + lead_lvl);
                    if b.get(p) == Some(&b'[')
                        && let Some(close) = b[p + 1..].iter().take(80).position(|&c| c == b']')
                    {
                        let trimmed = b[p + 1..p + 1 + close].trim_ascii();
                        if !trimmed.is_empty() && out.module.is_none() {
                            out.module = Some(String::from_utf8_lossy(trimmed).into_owned());
                        }
                        p = skip_ws(b, p + 2 + close);
                    }
                    if b.get(p) == Some(&b'-') && b.get(p + 1) == Some(&b' ') {
                        p = skip_ws(b, p + 2);
                    }
                    break;
                }
                // Python logging: `- name - LEVEL - msg`.
                let Some(i) = memchr::memmem::find(rest, b" - ") else {
                    break;
                };
                let after = &rest[i + 3..];
                let lvl_len = after.iter().take_while(|c| c.is_ascii_uppercase()).count();
                if !is_level(&after[..lvl_len]) || !after[lvl_len..].starts_with(b" - ") {
                    break;
                }
                out.module = Some(String::from_utf8_lossy(&rest[..i]).trim().to_owned());
                p = p + 2 + i + 3 + lvl_len + 3;
                break;
            }
            Some(c) if c.is_ascii_uppercase() => {
                let e = p + b[p..].iter().take_while(|c| c.is_ascii_uppercase()).count();
                if !is_level(&b[p..e]) || !matches!(b.get(e), None | Some(b' ' | b':' | b'\t')) {
                    break;
                }
                p = e;
                if b.get(p) == Some(&b':') {
                    p += 1;
                }
                p = skip_ws(b, p);
            }
            Some(c) if c.is_ascii_digit() => {
                // Bare pid, e.g. `2024-... 1234 INFO ...`, only before a level.
                let Some((n, e)) = number(b, p) else { break };
                let next = skip_ws(b, e);
                let w = b[next..]
                    .iter()
                    .take_while(|c| c.is_ascii_uppercase())
                    .count();
                if e == next || !is_level(&b[next..next + w]) || out.pid.is_some() {
                    break;
                }
                out.pid = Some(n);
                p = next;
            }
            _ => break,
        }
    }
    out.message_start = p;
    out
}

/// Windows Event XML single-line prefix (`<Event ... SystemTime="..." ...>`).
fn parse_xml_event_prefix(line: &str) -> Option<ParsedPrefix> {
    if !line.starts_with("<Event") {
        return None;
    }
    let mut ts_ms = None;
    if let Some(i) = line.find("SystemTime=") {
        let rest = &line[i + "SystemTime=".len()..];
        if let Some(q) = rest.as_bytes().first().copied()
            && (q == b'"' || q == b'\'')
        {
            let inner = &rest[1..];
            if let Some(end) = inner.find(q as char) {
                ts_ms = parse_iso(&inner.as_bytes()[..end], 0).map(|(ms, _)| ms);
            }
        }
    }
    let mut module = None;
    if let Some(i) = line.find("Provider Name=") {
        let rest = &line[i + "Provider Name=".len()..];
        if let Some(q) = rest.as_bytes().first().copied()
            && (q == b'"' || q == b'\'')
        {
            let inner = &rest[1..];
            if let Some(end) = inner.find(q as char) {
                let name = inner[..end].trim();
                if !name.is_empty() {
                    module = Some(name.to_owned());
                }
            }
        }
    }
    if ts_ms.is_none() && module.is_none() {
        return None;
    }
    Some(ParsedPrefix {
        ts_ms,
        pid: None,
        tid: None,
        module,
        message_start: 0,
    })
}

/// JSONL line prefix: extracts timestamp, module/service/logger, and pid from
/// top-level JSON fields while keeping `message_start = 0` so the JSON body
/// stays intact for display and canonicalization.
fn parse_json_prefix(line: &str) -> Option<ParsedPrefix> {
    let trimmed = line.trim_end();
    if !trimmed.ends_with('}') {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let map = val.as_object()?;

    let mut ts_ms = None;
    for k in [
        "timestamp",
        "ts",
        "time",
        "@timestamp",
        "datetime",
        "date",
        "eventTime",
        "time_ms",
        "created_at",
        "t",
    ] {
        if let Some(v) = map.get(k)
            && let Some(ms) = parse_json_ts_value(v)
        {
            ts_ms = Some(ms);
            break;
        }
    }

    let mut module = None;
    for k in [
        "service",
        "logger",
        "component",
        "module",
        "tag",
        "subsystem",
        "app",
        "source",
        "category",
        "name",
    ] {
        if let Some(s) = map.get(k).and_then(|v| v.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                module = Some(s.to_owned());
                break;
            }
        }
    }

    let mut pid = None;
    for k in ["pid", "process_id"] {
        if let Some(n) = map.get(k).and_then(|v| v.as_u64())
            && let Ok(p) = u32::try_from(n)
        {
            pid = Some(p);
            break;
        }
    }

    if ts_ms.is_none() && module.is_none() && pid.is_none() {
        return None;
    }

    Some(ParsedPrefix {
        ts_ms,
        pid,
        tid: None,
        module,
        message_start: 0,
    })
}

fn parse_json_ts_value(v: &serde_json::Value) -> Option<i64> {
    match v {
        serde_json::Value::String(s) => {
            let b = s.trim().as_bytes();
            parse_iso(b, 0)
                .or_else(|| parse_clf_time(b, 0))
                .or_else(|| parse_epoch(b, 0))
                .or_else(|| parse_month_day(b, 0))
                .map(|(ms, _)| ms)
        }
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_epoch_num(i)
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return None;
                }
                if (1_000_000_000.0..=4_102_444_800.0).contains(&f) {
                    Some((f * 1000.0).round() as i64)
                } else {
                    normalize_epoch_num(f.round() as i64)
                }
            } else {
                None
            }
        }
        serde_json::Value::Object(map) => map.get("$date").and_then(parse_json_ts_value),
        _ => None,
    }
}

fn normalize_epoch_num(n: i64) -> Option<i64> {
    if (1_000_000_000_000_000_000..=4_102_444_800_000_000_000).contains(&n) {
        Some(n / 1_000_000)
    } else if (1_000_000_000_000_000..=4_102_444_800_000_000).contains(&n) {
        Some(n / 1_000)
    } else if (1_000_000_000_000..=4_102_444_800_000).contains(&n) {
        Some(n)
    } else if (1_000_000_000..=4_102_444_800).contains(&n) {
        Some(n * 1000)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32, milli: u32) -> i64 {
        epoch_ms(y, mo, d, h, mi, s, milli).unwrap()
    }

    fn msg<'a>(line: &'a str, p: &ParsedPrefix) -> &'a str {
        &line[p.message_start..]
    }

    #[test]
    fn epoch_matches_known_values() {
        assert_eq!(ms(1970, 1, 1, 0, 0, 0, 0), 0);
        assert_eq!(ms(2024, 12, 5, 10, 0, 0, 0), 1_733_392_800_000);
        assert_eq!(ms(2000, 2, 29, 0, 0, 0, 0), 951_782_400_000);
    }

    #[test]
    fn wave2_redis_mysql_pg_auditd_mongo_formats() {
        // 1. Redis 4/5/6/7, Redis 3, Redis 1/2
        let r5 = "26571:M 27 Dec 2018 11:19:18.874 * Synchronization with replica succeeded";
        let pr5 = parse_line_prefix(r5);
        assert_eq!(pr5.ts_ms, Some(ms(2018, 12, 27, 11, 19, 18, 874)));
        assert_eq!(pr5.pid, Some(26571));
        assert_eq!(msg(r5, &pr5), "Synchronization with replica succeeded");

        let r3 = "4961:M 30 May 12:50:13.457 * Increased maximum number of open files";
        let pr3 = parse_line_prefix(r3);
        assert_eq!(pr3.ts_ms, Some(ms(2000, 5, 30, 12, 50, 13, 457)));
        assert_eq!(pr3.pid, Some(4961));
        assert_eq!(msg(r3, &pr3), "Increased maximum number of open files");

        let r1 = "30 May 10:03:19 - Server started, Redis version 1.2.6";
        let pr1 = parse_line_prefix(r1);
        assert_eq!(pr1.ts_ms, Some(ms(2000, 5, 30, 10, 3, 19, 0)));
        assert_eq!(msg(r1, &pr1), "Server started, Redis version 1.2.6");

        // 2. MySQL / MariaDB 6-digit YYMMDD (including double-space single-digit hour)
        let my1 = "161209 13:08:33 mysqld_safe Starting mysqld daemon";
        let pmy1 = parse_line_prefix(my1);
        assert_eq!(pmy1.ts_ms, Some(ms(2016, 12, 9, 13, 8, 33, 0)));
        assert_eq!(msg(my1, &pmy1), "mysqld_safe Starting mysqld daemon");

        let my2 = "191015  9:46:45\t    13 Query\tSHOW STATUS";
        let pmy2 = parse_line_prefix(my2);
        assert_eq!(pmy2.ts_ms, Some(ms(2019, 10, 15, 9, 46, 45, 0)));
        assert!(msg(my2, &pmy2).starts_with("13 Query"));

        // 3. PostgreSQL abbreviated timezone stripped cleanly
        let pg = "2020-04-15 12:02:55.244 CEST [23922] LOG:  database system was shut down";
        let ppg = parse_line_prefix(pg);
        assert_eq!(ppg.ts_ms, Some(ms(2020, 4, 15, 12, 2, 55, 244)));
        assert_eq!(ppg.pid, Some(23922));
        assert_eq!(msg(pg, &ppg), "LOG:  database system was shut down");

        // 4. Linux auditd embedded epoch
        let au = r#"type=USER_ACCT msg=audit(1642724221.475:149): pid=1716 uid=0 msg='ok'"#;
        let pau = parse_line_prefix(au);
        assert_eq!(pau.ts_ms, Some(1_642_724_221_475));
        assert_eq!(pau.module.as_deref(), Some("auditd"));
        assert_eq!(pau.message_start, 0);

        // 5. MongoDB 4.4+ JSON {"$date": ...}
        let mg =
            r#"{"t":{"$date":"2021-03-22T21:21:20.349+00:00"},"s":"I","c":"STORAGE","msg":"ok"}"#;
        let pmg = parse_line_prefix(mg);
        assert_eq!(pmg.ts_ms, Some(ms(2021, 3, 22, 21, 21, 20, 349)));

        // 6. Zookeeper / Log4j `- LEVEL [module] - msg`
        let zk =
            "2015-07-29 17:41:41,536 - INFO  [main:QuorumPeerConfig@101] - Reading configuration";
        let pzk = parse_line_prefix(zk);
        assert_eq!(pzk.ts_ms, Some(ms(2015, 7, 29, 17, 41, 41, 536)));
        assert_eq!(pzk.module.as_deref(), Some("main:QuorumPeerConfig@101"));
        assert_eq!(msg(zk, &pzk), "Reading configuration");
    }

    #[test]
    fn iso_utc_z() {
        let l = "2024-12-05T10:00:00.123Z connected to host";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(1_733_392_800_123));
        assert_eq!(msg(l, &p), "connected to host");
    }

    #[test]
    fn iso_with_offset_and_micros() {
        let l = "2024-12-05T18:00:00.123456+08:00 hello";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(1_733_392_800_123));
        assert_eq!(msg(l, &p), "hello");
        let l2 = "2024-12-05T05:00:00-0500 hello";
        assert_eq!(parse_line_prefix(l2).ts_ms, Some(1_733_392_800_000));
    }

    #[test]
    fn iso_without_zone_is_utc() {
        let p = parse_line_prefix("2024-12-05T10:00:00 x");
        assert_eq!(p.ts_ms, Some(1_733_392_800_000));
    }

    #[test]
    fn space_separated_with_dot_or_comma_millis() {
        for l in [
            "2024-12-05 10:00:00.250 INFO [main] started server",
            "2024-12-05 10:00:00,250 INFO [main] started server",
        ] {
            let p = parse_line_prefix(l);
            assert_eq!(p.ts_ms, Some(1_733_392_800_250), "{l}");
            assert_eq!(p.module.as_deref(), Some("main"));
            assert_eq!(msg(l, &p), "started server");
        }
    }

    #[test]
    fn bracketed_timestamp_and_levels() {
        let l = "[2024-12-05 10:00:00.001] [ERROR] [net] socket closed";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(1_733_392_800_001));
        assert_eq!(p.module.as_deref(), Some("net"));
        assert_eq!(msg(l, &p), "socket closed");
    }

    #[test]
    fn level_then_pid_bracket() {
        let l = "2024-12-05 10:00:00.001 1234 WARN [worker-3]: queue full";
        let p = parse_line_prefix(l);
        assert_eq!(p.pid, Some(1234));
        assert_eq!(p.module.as_deref(), Some("worker-3"));
        assert_eq!(msg(l, &p), "queue full");
    }

    #[test]
    fn python_logging_format() {
        let l = "2024-12-05 10:00:00,123 - app.db - ERROR - query failed";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(1_733_392_800_123));
        assert_eq!(p.module.as_deref(), Some("app.db"));
        assert_eq!(msg(l, &p), "query failed");
    }

    #[test]
    fn plain_word_after_timestamp_is_kept_in_message() {
        let l = "2024-12-05 10:00:00 Error connecting";
        let p = parse_line_prefix(l);
        assert_eq!(msg(l, &p), "Error connecting");
    }

    #[test]
    fn logcat_threadtime() {
        let l = "12-05 10:00:00.123  1234  5678 E ActivityManager: ANR in com.foo";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(ms(2000, 12, 5, 10, 0, 0, 123)));
        assert_eq!(p.pid, Some(1234));
        assert_eq!(p.tid, Some(5678));
        assert_eq!(p.module.as_deref(), Some("ActivityManager"));
        assert_eq!(msg(l, &p), "ANR in com.foo");
    }

    #[test]
    fn logcat_threadtime_padded_tag_and_year() {
        let l = "2024-12-05 10:00:00.123   99   100 I chatty  : uid=1000 expire";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(1_733_392_800_123));
        assert_eq!(p.module.as_deref(), Some("chatty"));
        assert_eq!((p.pid, p.tid), (Some(99), Some(100)));
        assert_eq!(msg(l, &p), "uid=1000 expire");
    }

    #[test]
    fn logcat_brief() {
        let l = "W/System.err( 4321): java.io.IOException: closed";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, None);
        assert_eq!(p.pid, Some(4321));
        assert_eq!(p.module.as_deref(), Some("System.err"));
        assert_eq!(msg(l, &p), "java.io.IOException: closed");
        assert!(p.has_prefix());
    }

    #[test]
    fn logcat_time_format() {
        let l = "12-05 10:00:01.000 D/Wifi(  77): scan done";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(ms(2000, 12, 5, 10, 0, 1, 0)));
        assert_eq!(p.pid, Some(77));
        assert_eq!(p.module.as_deref(), Some("Wifi"));
        assert_eq!(msg(l, &p), "scan done");
    }

    #[test]
    fn rfc3164_with_and_without_pri() {
        let l = "<34>Dec  5 10:00:00 myhost sshd[123]: Failed password";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(ms(2000, 12, 5, 10, 0, 0, 0)));
        assert_eq!(p.module.as_deref(), Some("sshd"));
        assert_eq!(p.pid, Some(123));
        assert_eq!(msg(l, &p), "Failed password");

        let l = "Dec 15 01:02:03 myhost kernel: usb 1-1: new device";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(ms(2000, 12, 15, 1, 2, 3, 0)));
        assert_eq!(p.module.as_deref(), Some("kernel"));
        assert_eq!(p.pid, None);
        assert_eq!(msg(l, &p), "usb 1-1: new device");
    }

    #[test]
    fn rfc3164_macos_and_untagged() {
        let l = "Dec  5 10:00:00 mac-mini configd[55] <Notice>: network changed";
        let p = parse_line_prefix(l);
        assert_eq!(p.module.as_deref(), Some("configd"));
        assert_eq!(p.pid, Some(55));
        assert_eq!(msg(l, &p), "network changed");

        let l = "Dec  5 10:00:00 host just some text";
        let p = parse_line_prefix(l);
        assert!(p.ts_ms.is_some());
        assert_eq!(p.module, None);
        assert_eq!(msg(l, &p), "just some text");
    }

    #[test]
    fn rfc5424() {
        let l = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(ms(2003, 10, 11, 22, 14, 15, 3)));
        assert_eq!(p.module.as_deref(), Some("su"));
        assert_eq!(p.pid, None);
        assert_eq!(msg(l, &p), "'su root' failed");

        let l = r#"<165>1 2003-10-11T22:14:15.003+02:00 host evntslog 8710 ID47 [exampleSDID@32473 iut="3" eventSource="App]lication"][x@1 a="b"] An application event"#;
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(ms(2003, 10, 11, 20, 14, 15, 3)));
        assert_eq!(p.module.as_deref(), Some("evntslog"));
        assert_eq!(p.pid, Some(8710));
        assert_eq!(msg(l, &p), "An application event");

        let l = "<13>1 - host app - - -";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, None);
        assert_eq!(msg(l, &p), "");
    }

    #[test]
    fn rsyslog_iso_with_pid_tag() {
        let l = "2024-12-05T10:00:00.5+00:00 web01 nginx[880]: GET /";
        let p = parse_line_prefix(l);
        assert_eq!(p.ts_ms, Some(1_733_392_800_500));
        assert_eq!(p.module.as_deref(), Some("nginx"));
        assert_eq!(p.pid, Some(880));
        assert_eq!(msg(l, &p), "GET /");
    }

    #[test]
    fn non_matching_lines() {
        for l in [
            "",
            "hello world",
            "12345 not a date",
            "2024-13-05 10:00:00 bad month",
            "2024-12-05T25:00:00 bad hour",
            "2024-12-05T10:00:00123 glued digits",
            "Decimal 5 is a number",
            "E/not logcat",
        ] {
            let p = parse_line_prefix(l);
            assert_eq!(p.ts_ms, None, "{l}");
            assert_eq!(p.message_start, 0, "{l}");
            assert!(!p.has_prefix(), "{l}");
        }
    }

    #[test]
    fn non_ascii_message() {
        let l = "2024-12-05 10:00:00.000 [网络] 连接失败";
        let p = parse_line_prefix(l);
        assert_eq!(p.module.as_deref(), Some("网络"));
        assert_eq!(msg(l, &p), "连接失败");
    }

    fn cont(l: &str) -> bool {
        is_continuation_line(l, &parse_line_prefix(l))
    }

    #[test]
    fn java_frames() {
        assert!(cont("\tat com.foo.Bar.baz(Bar.java:10)"));
        assert!(cont(
            "    at kotlinx.coroutines.DispatchedTask.run(DispatchedTask.kt:108)"
        ));
        assert!(cont("at com.foo.Bar.baz(Bar.java:10)"));
        assert!(!cont("at noon the job started"));
    }

    #[test]
    fn caused_by_and_more() {
        assert!(cont("Caused by: java.lang.IllegalStateException: boom"));
        assert!(cont("\t... 12 more"));
        assert!(cont("... 3 more"));
        assert!(!cont("... and more"));
        assert!(cont("Suppressed: java.io.IOException"));
    }

    #[test]
    fn python_traceback() {
        assert!(cont("Traceback (most recent call last):"));
        assert!(cont("  File \"app.py\", line 3, in <module>"));
        assert!(cont("    main()"));
        assert!(cont(
            "During handling of the above exception, another exception occurred:"
        ));
        assert!(looks_like_exception_summary("ValueError: bad value"));
        assert!(looks_like_exception_summary(
            "requests.exceptions.ConnectionError: x"
        ));
        assert!(looks_like_exception_summary("KeyboardInterrupt"));
        assert!(!looks_like_exception_summary("some prose: here"));
    }

    #[test]
    fn indented_and_blank_lines() {
        assert!(cont("    continuation of a message"));
        assert!(cont("\tkey = value"));
        assert!(cont(""));
        assert!(!cont("a normal unprefixed line"));
    }

    #[test]
    fn prefixed_lines() {
        // Logcat stack frame lines carry their own header.
        assert!(cont(
            "12-05 10:00:00.123  1234  1234 E AndroidRuntime: \tat com.foo.Main.onCreate(Main.java:5)"
        ));
        assert!(cont(
            "12-05 10:00:00.123  1234  1234 E AndroidRuntime: Caused by: java.lang.NullPointerException"
        ));
        assert!(!cont(
            "12-05 10:00:00.123  1234  1234 E AndroidRuntime: FATAL EXCEPTION: main"
        ));
        // Indentation after a prefix does not make a continuation.
        assert!(!cont("2024-12-05 10:00:00.000    padded message"));
    }

    #[test]
    fn jsonl_prefix_extracts_ts_module_pid() {
        let iso = r#"{"ts":"2024-12-05T10:00:00.123Z","service":"auth","pid":42,"msg":"login ok"}"#;
        let p = parse_line_prefix(iso);
        assert_eq!(p.ts_ms, Some(1_733_392_800_123));
        assert_eq!(p.module.as_deref(), Some("auth"));
        assert_eq!(p.pid, Some(42));
        assert_eq!(p.message_start, 0);

        let ep_ms = r#"{"time_ms":1733392800250,"logger":"db","msg":"ok"}"#;
        let p2 = parse_line_prefix(ep_ms);
        assert_eq!(p2.ts_ms, Some(1_733_392_800_250));
        assert_eq!(p2.module.as_deref(), Some("db"));

        let ep_ns = r#"{"ts":1733392800123000000,"component":"net"}"#;
        let p3 = parse_line_prefix(ep_ns);
        assert_eq!(p3.ts_ms, Some(1_733_392_800_123));
        assert_eq!(p3.module.as_deref(), Some("net"));
    }

    #[test]
    fn compound_source_prefixed_timestamps() {
        let os = "nova-api.log.1.2017-05-16_13:53:08 2017-05-16 00:00:00.008 25746 INFO nova.osapi_compute.wsgi.server [req-1] ok";
        let p = parse_line_prefix(os);
        assert_eq!(p.ts_ms, Some(ms(2017, 5, 16, 0, 0, 0, 8)));
        assert_eq!(p.pid, Some(25746));
        assert!(msg(os, &p).contains("[req-1] ok"));

        let dc = "api-1 | 2026-12-07T10:00:00.123Z INFO started";
        let p2 = parse_line_prefix(dc);
        assert_eq!(p2.ts_ms, Some(ms(2026, 12, 7, 10, 0, 0, 123)));
        assert_eq!(p2.module.as_deref(), Some("api-1"));
        assert_eq!(msg(dc, &p2), "started");

        let k8s = "[pod/web-1/app] 2026-12-07T10:00:00Z WARN retry";
        let p3 = parse_line_prefix(k8s);
        assert_eq!(p3.ts_ms, Some(ms(2026, 12, 7, 10, 0, 0, 0)));
        assert_eq!(p3.module.as_deref(), Some("pod/web-1/app"));
        assert_eq!(msg(k8s, &p3), "retry");

        let grep_h = "app.log:2026-12-07 10:00:00 ERROR boom";
        let p4 = parse_line_prefix(grep_h);
        assert_eq!(p4.ts_ms, Some(ms(2026, 12, 7, 10, 0, 0, 0)));
        assert_eq!(p4.module.as_deref(), Some("app.log"));
        assert_eq!(msg(grep_h, &p4), "boom");
    }

    #[test]
    fn six_blind_test_timestamp_formats_and_thunderbird_header() {
        // 1. Windows CBS/CSI
        let win = "2016-09-28 04:30:30, Info                  CBS    Loaded Servicing Stack";
        let pw = parse_line_prefix(win);
        assert_eq!(pw.ts_ms, Some(ms(2016, 9, 28, 4, 30, 30, 0)));
        assert!(msg(win, &pw).starts_with("Info"));

        // 2. Proxifier [MM.DD HH:MM:SS]
        let prox = "[10.30 16:49:06] chrome.exe - proxy.cse.cuhk.edu.hk:5070 close";
        let pp = parse_line_prefix(prox);
        assert_eq!(pp.ts_ms, Some(ms(2000, 10, 30, 16, 49, 6, 0)));
        assert!(msg(prox, &pp).starts_with("chrome.exe"));

        // 3. Spark YY/MM/DD HH:MM:SS
        let spark = "17/06/09 20:10:40 INFO spark.SecurityManager: Changing view acls";
        let ps = parse_line_prefix(spark);
        assert_eq!(ps.ts_ms, Some(ms(2017, 6, 9, 20, 10, 40, 0)));
        assert!(msg(spark, &ps).starts_with("spark.SecurityManager"));

        // 4. HDFS YYMMDD HHMMSS
        let hdfs = "081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1";
        let ph = parse_line_prefix(hdfs);
        assert_eq!(ph.ts_ms, Some(ms(2008, 11, 9, 20, 36, 15, 0)));
        assert_eq!(ph.pid, Some(148));
        assert!(msg(hdfs, &ph).starts_with("dfs.DataNode"));

        // 5. HealthApp YYYYMMDD-HH:MM:SS:ms (1-3 digit integer ms)
        let ha = "20171223-22:15:29:606|Step_LSC|30002312|onStandStepChanged 3579";
        let pha = parse_line_prefix(ha);
        assert_eq!(pha.ts_ms, Some(ms(2017, 12, 23, 22, 15, 29, 606)));
        assert!(msg(ha, &pha).contains("Step_LSC"));

        let ha2 = "20171223-22:15:35:11|Step_SPUtils|30002312|getTodayTotalDetailSteps";
        let ha2_b = "20171223-22:15:35:96|Step_StandReportReceiver|30002312|onReceive";
        let pha2 = parse_line_prefix(ha2);
        let pha2_b = parse_line_prefix(ha2_b);
        assert_eq!(pha2.ts_ms, Some(ms(2017, 12, 23, 22, 15, 35, 11)));
        assert_eq!(pha2_b.ts_ms, Some(ms(2017, 12, 23, 22, 15, 35, 96)));
        assert!(pha2.ts_ms < pha2_b.ts_ms);

        let ha3 = "20171224-0:10:9:443|Step_LSC|30002312|onStandStepChanged 3626";
        let pha3 = parse_line_prefix(ha3);
        assert_eq!(pha3.ts_ms, Some(ms(2017, 12, 24, 0, 10, 9, 443)));

        // 6. HPC embedded Unix epoch
        let hpc =
            "134681 node-246 unix.hw state_change.unavailable 1077804742 1 Component State Change";
        let phpc = parse_line_prefix(hpc);
        assert_eq!(phpc.ts_ms, Some(1_077_804_742_000));
        assert_eq!(phpc.message_start, 0);

        // 7. Thunderbird double-header
        let tb = "- 1131566461 2005.11.09 dn228 Nov 9 12:01:01 dn228/dn228 crond(pam_unix)[2915]: session closed for user root";
        let ptb = parse_line_prefix(tb);
        assert_eq!(ptb.ts_ms, Some(1_131_566_461_000));
        assert_eq!(ptb.module.as_deref(), Some("crond(pam_unix)"));
        assert_eq!(ptb.pid, Some(2915));
        assert_eq!(msg(tb, &ptb), "session closed for user root");
    }
}
