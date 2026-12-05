//! Line prefix parsing: timestamp, pid / tid, module (tag), and where the
//! message starts. Owner: wave 1 module A (indexer).
//!
//! Formats to support in v0.1 (SPEC.md §4): ISO-8601 (with or without zone),
//! `YYYY-MM-DD HH:MM:SS.mmm`, Android `logcat` (threadtime and brief),
//! Syslog (RFC 3164 and RFC 5424).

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

/// Parse the prefix of one line (no trailing newline, ANSI codes already removed).
pub fn parse_line_prefix(line: &str) -> ParsedPrefix {
    let _ = line;
    todo!("module A: timestamp / pid / module prefix parsing")
}

/// True when `line` continues the previous entry (stack trace frames,
/// "Caused by:", indented lines, lines with no recognisable prefix while the
/// file otherwise has prefixes).
pub fn is_continuation_line(line: &str, prefix: &ParsedPrefix) -> bool {
    let _ = (line, prefix);
    todo!("module A: multi-line entry merging rule")
}
