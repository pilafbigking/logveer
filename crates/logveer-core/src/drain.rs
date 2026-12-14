//! Drain-style template clustering shared across all files of one analysis,
//! plus per-file numeric parameter statistics for drift detection.
//! Owner: wave 1 module B.
//!
//! # How it works
//!
//! 1. **Tokenise + mask.** A message is split on whitespace (first
//!    [`MAX_TOKENS`] tokens). Tokens that look like variables (numbers, hex,
//!    ids, durations) become `<*>`; `key=value` tokens with a variable value
//!    become `key=<*>`. Inside structured tokens with a real word, variable
//!    runs are masked one by one (`fd/107` -> `fd/<*>`). Masking happens
//!    before clustering, so PIDs, ports and timestamps inside messages never
//!    split templates.
//! 2. **Tree lookup.** Candidates are the clusters with the same token count
//!    and the same first `depth - 2` (masked) tokens, found through one hash.
//! 3. **Similarity.** Share of positions that agree (a template `<*>` agrees
//!    with anything). The best cluster at or above `sim_threshold` wins, but
//!    only if no *status word* (`ok`, `failed`, `timeout`, `...Exception`,
//!    ...) differs: "connect ok" and "connect failed" must never merge, since
//!    that difference is exactly what a log diff is for.
//! 4. **Merge.** Positions that disagree become `<*>` in the template. The
//!    template id never changes; only its pattern widens.
//! 5. **Numeric stats.** For every masked numeric token, the value is
//!    recorded under (template, file, token position). Id-like keys (`id=`,
//!    `seq=`, `pid=`, ...) are skipped: they grow with log length and would
//!    look like drift.

use crate::TemplateAssigner;
use crate::models::FxBuild;
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

/// Tokens beyond this are ignored for clustering (long stack traces).
pub const MAX_TOKENS: usize = 128;

#[derive(Debug, Clone)]
pub struct DrainConfig {
    /// Parse tree depth: the first `depth - 2` tokens must match exactly for
    /// two messages to share a template. Default 3 (first token only), so a
    /// variable second word such as a user name does not split templates.
    pub depth: usize,
    /// Similarity threshold for joining an existing cluster (0..1).
    pub sim_threshold: f32,
    /// Max clusters compared per tree leaf; beyond it a new message that
    /// matches none of them still gets its own cluster.
    pub max_children: usize,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            depth: 3,
            sim_threshold: 0.5,
            max_children: 100,
        }
    }
}

/// Running statistics of one numeric parameter slot of one template in one file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SlotStats {
    pub count: u64,
    pub sum: f64,
    pub max: f64,
    pub min: f64,
}

impl SlotStats {
    fn add(&mut self, v: f64) {
        if self.count == 0 {
            self.min = v;
            self.max = v;
        } else {
            self.min = self.min.min(v);
            self.max = self.max.max(v);
        }
        self.count += 1;
        self.sum += v;
    }

    pub fn mean(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.sum / self.count as f64
        }
    }

    pub fn merge(&mut self, o: &SlotStats) {
        if o.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = o.clone();
            return;
        }
        self.count += o.count;
        self.sum += o.sum;
        self.min = self.min.min(o.min);
        self.max = self.max.max(o.max);
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TTok {
    Lit(Box<str>),
    Wild,
    KeyWild(Box<str>),
}

#[derive(Debug, Clone, Copy)]
enum MTok<'a> {
    Lit(&'a str),
    Wild,
    KeyWild(&'a str),
}

struct Cluster {
    tokens: Vec<TTok>,
    pattern: String,
    /// stats[file_idx][token position]
    stats: Vec<Vec<SlotStats>>,
}

/// Max exact masked-token fingerprints cached in `Drain::exact`.
const EXACT_CAP: usize = 250_000;

pub struct Drain {
    pub config: DrainConfig,
    clusters: Vec<Cluster>,
    leaves: HashMap<u64, Vec<u32>, FxBuild>,
    /// Exact masked-token fingerprint -> template id, so high-cardinality
    /// leaves past `max_children` still match identical shapes deterministically.
    exact: HashMap<(u64, u64), u32, FxBuild>,
    exact_cap: usize,
    /// Token buffer reused across calls (empty between calls).
    tok_buf: Vec<MTok<'static>>,
    /// Scratch for single-message `assign`.
    one: PreparedBatch,
}

/// An empty `Vec<U>` reusing `v`'s allocation (same size and alignment), so
/// per-message token buffers are not allocated and freed for every line.
fn recycle<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().map(|_| unreachable!()).collect()
}

impl Drain {
    pub fn new(config: DrainConfig) -> Self {
        Self {
            config,
            clusters: Vec::new(),
            leaves: HashMap::default(),
            exact: HashMap::default(),
            exact_cap: EXACT_CAP,
            tok_buf: Vec::new(),
            one: PreparedBatch::default(),
        }
    }

    pub fn set_low_memory(&mut self, on: bool) {
        self.exact_cap = if on { 16_384 } else { EXACT_CAP };
    }

    /// Number of templates created so far. Ids are `0..template_count()`.
    pub fn template_count(&self) -> usize {
        self.clusters.len()
    }

    /// Current pattern of a template, variables shown as `<*>`.
    pub fn template_pattern(&self, template_id: u32) -> &str {
        self.clusters
            .get(template_id as usize)
            .map_or("", |c| c.pattern.as_str())
    }

    /// Numeric slot statistics for (template, file). Slot `i` is token
    /// position `i` of the template (positions stay fixed when a template
    /// widens); non-numeric positions have `count == 0`. Empty when the file
    /// never hit the template.
    pub fn numeric_stats(&self, template_id: u32, file_idx: usize) -> &[SlotStats] {
        self.clusters
            .get(template_id as usize)
            .and_then(|c| c.stats.get(file_idx))
            .map_or(&[], Vec::as_slice)
    }
}

/// Tree leaf of a message: token count and its first `depth - 2` tokens.
fn leaf_key(depth: usize, toks: &[MTok<'_>]) -> u64 {
    let mut h = FxBuild.build_hasher();
    h.write_usize(toks.len());
    for t in toks.iter().take(depth.saturating_sub(2)) {
        match t {
            MTok::Lit(s) => {
                h.write_u8(1);
                h.write(s.as_bytes());
            }
            MTok::Wild => h.write_u8(2),
            MTok::KeyWild(k) => {
                h.write_u8(3);
                h.write(k.as_bytes());
            }
        }
        h.write_u8(0xff);
    }
    h.finish()
}

/// 128-bit fingerprint of masked tokens (forward + reverse), used by `Drain::exact`.
fn exact_fingerprint(toks: &[MTok<'_>]) -> (u64, u64) {
    let mut h1 = FxBuild.build_hasher();
    let mut h2 = FxBuild.build_hasher();
    h1.write_usize(toks.len());
    h2.write_usize(toks.len() ^ 0x9e37_79b9_7f4a_7c15);
    let feed = |h: &mut crate::models::FxHasher, t: &MTok<'_>| {
        match t {
            MTok::Lit(s) => {
                h.write_u8(1);
                h.write(s.as_bytes());
            }
            MTok::Wild => h.write_u8(2),
            MTok::KeyWild(k) => {
                h.write_u8(3);
                h.write(k.as_bytes());
            }
        }
        h.write_u8(0xff);
    };
    for t in toks {
        feed(&mut h1, t);
    }
    for t in toks.iter().rev() {
        feed(&mut h2, t);
    }
    (h1.finish(), h2.finish())
}

/// Returns `(similarity, exact_non_wild_matches)`.
fn similarity(tpl: &[TTok], msg: &[MTok<'_>]) -> Option<(f32, usize)> {
    if tpl.len() != msg.len() {
        return None;
    }
    if tpl.is_empty() {
        return Some((1.0, 0));
    }
    // Positions that are variables on both sides (timestamps, node ids in a
    // header the prefix parser did not strip) say nothing about whether two
    // messages are alike: leave them out, or a long variable header makes
    // every message with the same few words look 50 % similar.
    let mut same = 0usize;
    let mut exact_non_wild = 0usize;
    let mut counted = 0usize;
    for (t, m) in tpl.iter().zip(msg) {
        if matches!((t, m), (TTok::Wild, MTok::Wild)) {
            continue;
        }
        counted += 1;
        let agree = match (t, m) {
            (TTok::Wild, _) => true,
            (TTok::Lit(a), MTok::Lit(b)) => &**a == *b,
            (TTok::KeyWild(a), MTok::KeyWild(b)) => &**a == *b,
            (TTok::KeyWild(a), MTok::Lit(b)) => key_of(b) == Some(&**a),
            _ => false,
        };
        if agree {
            same += 1;
            if !matches!(t, TTok::Wild) {
                exact_non_wild += 1;
            }
        } else if is_status_word(t) || is_status_mtok(m) {
            return None;
        }
    }
    if counted == 0 {
        return Some((1.0, 0));
    }
    Some((same as f32 / counted as f32, exact_non_wild))
}

fn merge_into(tpl: &mut [TTok], msg: &[MTok<'_>]) -> bool {
    let mut changed = false;
    for (t, m) in tpl.iter_mut().zip(msg) {
        let keep = match (&*t, m) {
            (TTok::Wild, _) => true,
            (TTok::Lit(a), MTok::Lit(b)) => &**a == *b,
            (TTok::KeyWild(a), MTok::KeyWild(b)) => &**a == *b,
            (TTok::KeyWild(a), MTok::Lit(b)) => key_of(b) == Some(&**a),
            _ => false,
        };
        if !keep {
            // Keep the key when both sides are `key=...` with the same key.
            let new = match (&*t, m) {
                (TTok::Lit(a), MTok::KeyWild(k)) if key_of(a) == Some(*k) => {
                    TTok::KeyWild((*k).into())
                }
                (TTok::Lit(a), MTok::Lit(b)) => match (key_of(a), key_of(b)) {
                    (Some(x), Some(y)) if x == y => TTok::KeyWild(x.into()),
                    _ => TTok::Wild,
                },
                _ => TTok::Wild,
            };
            *t = new;
            changed = true;
        }
    }
    changed
}

fn render(tpl: &[TTok]) -> String {
    let mut s = String::new();
    for (i, t) in tpl.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        match t {
            TTok::Lit(x) => s.push_str(x),
            TTok::Wild => s.push_str("<*>"),
            TTok::KeyWild(k) => {
                s.push_str(k);
                s.push_str("=<*>");
            }
        }
    }
    s
}

/// Messages prepared for [`Drain::commit`]: their tokens, tree key and the
/// numbers in variable positions. Preparing needs no shared state, so the
/// indexer does it on worker threads; committing (matching and merging
/// templates) stays in file order, which keeps results identical to
/// assigning one message at a time.
#[derive(Debug, Default)]
pub struct PreparedBatch {
    /// Token text of every message (literal tokens and keys).
    arena: String,
    toks: Vec<PTok>,
    msgs: Vec<PMsg>,
    nums: Vec<(u32, f64)>,
    /// Scratch reused between messages (empty between calls).
    raw_buf: Vec<&'static str>,
    tok_buf: Vec<MTok<'static>>,
}

#[derive(Debug, Clone, Copy)]
enum PTok {
    Lit(u32, u32),
    Wild,
    KeyWild(u32, u32),
}

#[derive(Debug)]
struct PMsg {
    toks: (usize, usize),
    key: u64,
    exact_fp: (u64, u64),
    nums: (usize, usize),
}

impl PreparedBatch {
    pub fn clear(&mut self) {
        self.arena.clear();
        self.toks.clear();
        self.msgs.clear();
        self.nums.clear();
    }

    pub fn len(&self) -> usize {
        self.msgs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.msgs.is_empty()
    }

    /// Numbers in variable positions of message `i`, as (token position,
    /// value): the values [`Drain::numeric_stats`] aggregates.
    pub fn numbers(&self, i: usize) -> &[(u32, f64)] {
        self.msgs
            .get(i)
            .map_or(&[], |m| &self.nums[m.nums.0..m.nums.1])
    }

    /// Prepare one message for a Drain with tree depth `depth`.
    pub fn push(&mut self, depth: usize, message: &str) {
        let canon = canonicalize_message(message);
        let msg_str: &str = canon.as_ref();
        let mut raw: Vec<&str> = recycle(std::mem::take(&mut self.raw_buf));
        raw.extend(msg_str.split_ascii_whitespace().take(MAX_TOKENS));
        // Rewritten tokens only (rare): no allocation for most messages.
        let mut shaped: Vec<(usize, String)> = Vec::new();
        for (i, t) in raw.iter().enumerate() {
            if let Cow::Owned(o) = shape(t) {
                shaped.push((i, o));
            }
        }
        let has_http_method = raw.iter().any(|t| is_http_method(t));
        // Detect contiguous hex byte-dump runs (>= 4 two-hex-digit tokens with >= 1 digit)
        // so pure-letter hex bytes like `cf`, `ad`, `fe`, `be` don't split PDU dumps.
        let mut hex_mask = [false; MAX_TOKENS];
        {
            let mut i = 0;
            while i < raw.len() {
                if is_hex_byte_tok(raw[i]) {
                    let start = i;
                    let mut has_digit = false;
                    while i < raw.len() && is_hex_byte_tok(raw[i]) {
                        has_digit |= raw[i].bytes().any(|c| c.is_ascii_digit());
                        i += 1;
                    }
                    if i - start >= 4 && has_digit {
                        for m in &mut hex_mask[start..i] {
                            *m = true;
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
        let mut next = shaped.iter().peekable();
        let mut toks: Vec<MTok<'_>> = recycle(std::mem::take(&mut self.tok_buf));
        toks.extend(raw.iter().enumerate().map(|(i, t)| {
            if hex_mask[i] {
                let _ = next.next_if(|(j, _)| *j == i);
                MTok::Wild
            } else if let Some((_, o)) = next.next_if(|(j, _)| *j == i) {
                mask(o)
            } else if (i > 0
                && (is_http_protocol(raw[i - 1]) || is_haproxy_timers(raw[i - 1]))
                && is_http_status_lit(t))
                || (has_http_method
                    && is_common_http_status(t)
                    && !label_before(&raw, i).is_some_and(is_counter_label))
            {
                MTok::Lit(t)
            } else {
                mask(t)
            }
        }));
        let key = leaf_key(depth, &toks);
        let exact_fp = exact_fingerprint(&toks);

        // Numbers in variable positions, for the per-slot statistics.
        let n0 = self.nums.len();
        for (pos, (t, r)) in toks.iter().zip(&raw).enumerate() {
            let value_src = match t {
                MTok::Wild if label_before(&raw, pos).is_some_and(is_counter_label) => continue,
                MTok::Wild => *r,
                MTok::KeyWild(k) => {
                    if is_id_key(k) {
                        continue;
                    }
                    &r[k.len() + 1..]
                }
                MTok::Lit(_) => continue,
            };
            if let Some(v) = parse_number(value_src) {
                self.nums.push((pos as u32, v));
            }
        }

        let t0 = self.toks.len();
        for t in &toks {
            let mut put = |s: &str| {
                let a = self.arena.len() as u32;
                self.arena.push_str(s);
                (a, self.arena.len() as u32)
            };
            self.toks.push(match t {
                MTok::Lit(x) => {
                    let (a, b) = put(x);
                    PTok::Lit(a, b)
                }
                MTok::Wild => PTok::Wild,
                MTok::KeyWild(k) => {
                    let (a, b) = put(k);
                    PTok::KeyWild(a, b)
                }
            });
        }
        self.msgs.push(PMsg {
            toks: (t0, self.toks.len()),
            key,
            exact_fp,
            nums: (n0, self.nums.len()),
        });
        drop(next);
        self.tok_buf = recycle(toks);
        self.raw_buf = recycle(raw);
    }
}

/// Canonicalize structured messages (JSONL objects, CSV rows, and SQL statements)
/// before Drain tokenization. Normal text lines return `Cow::Borrowed` in O(1).
fn canonicalize_message(message: &str) -> Cow<'_, str> {
    let trimmed = message.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return canonicalize_json(trimmed);
    }
    if looks_sql_like(message) {
        return normalize_sql(message);
    }
    if looks_like_csv_row(trimmed) {
        return normalize_csv_row(trimmed);
    }
    Cow::Borrowed(message)
}

fn looks_like_csv_row(s: &str) -> bool {
    if s.is_empty() || matches!(s.as_bytes()[0], b'{' | b'[' | b'<' | b'#') {
        return false;
    }
    let first_tok = s.split_ascii_whitespace().next().unwrap_or("");
    first_tok.bytes().filter(|&b| b == b',').count() >= 3
}

fn normalize_csv_row(s: &str) -> Cow<'_, str> {
    let mut out = String::with_capacity(s.len() + 16);
    let mut in_quotes = false;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                out.push(ch);
            }
            ',' if !in_quotes => out.push(' '),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

fn is_json_ts_key(k: &str) -> bool {
    matches!(
        k,
        "timestamp"
            | "ts"
            | "time"
            | "@timestamp"
            | "datetime"
            | "date"
            | "eventTime"
            | "time_ms"
            | "created_at"
            | "t"
    )
}

fn is_json_prose_key(k: &str) -> bool {
    let leaf = k.rsplit('.').next().unwrap_or(k);
    matches!(leaf, "msg" | "message" | "error" | "err" | "reason")
}

fn flatten_json_value(
    prefix: &str,
    val: &serde_json::Value,
    depth: usize,
    fields: &mut Vec<(String, String)>,
    msgs: &mut Vec<(String, String)>,
) {
    match val {
        serde_json::Value::Object(map) if depth < 5 => {
            for (k, v) in map {
                if depth == 0 && is_json_ts_key(k) {
                    continue;
                }
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json_value(&next, v, depth + 1, fields, msgs);
            }
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return;
            }
            if is_json_prose_key(prefix) && t.contains(char::is_whitespace) {
                msgs.push((prefix.to_owned(), t.to_owned()));
            } else {
                let mut clean = String::with_capacity(t.len());
                let mut prev_ws = false;
                for ch in t.chars() {
                    if ch.is_whitespace() {
                        if !prev_ws {
                            clean.push('_');
                            prev_ws = true;
                        }
                    } else {
                        clean.push(ch);
                        prev_ws = false;
                    }
                }
                fields.push((prefix.to_owned(), clean));
            }
        }
        serde_json::Value::Number(n) => {
            fields.push((prefix.to_owned(), n.to_string()));
        }
        serde_json::Value::Bool(b) => {
            fields.push((prefix.to_owned(), b.to_string()));
        }
        serde_json::Value::Array(arr) => {
            fields.push((prefix.to_owned(), format!("[len={}]", arr.len())));
        }
        serde_json::Value::Object(map) => {
            fields.push((prefix.to_owned(), format!("{{len={}}}", map.len())));
        }
        serde_json::Value::Null => {}
    }
}

fn canonicalize_json(trimmed: &str) -> Cow<'_, str> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Cow::Borrowed(trimmed);
    };
    if !val.is_object() {
        return Cow::Borrowed(trimmed);
    }
    let mut fields = Vec::new();
    let mut msgs = Vec::new();
    flatten_json_value("", &val, 0, &mut fields, &mut msgs);
    if fields.is_empty() && msgs.is_empty() {
        return Cow::Borrowed(trimmed);
    }
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    msgs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::with_capacity(trimmed.len());
    for (k, v) in fields {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&k);
        out.push('=');
        out.push_str(&v);
    }
    for (k, v) in msgs {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&k);
        out.push_str(": ");
        out.push_str(&v);
    }
    Cow::Owned(out)
}

fn looks_sql_like(msg: &str) -> bool {
    let has_trigger = memchr::memchr(b'\'', msg.as_bytes()).is_some()
        || contains_ascii_ci(msg, " in (")
        || contains_ascii_ci(msg, " in(")
        || contains_ascii_ci(msg, " values (")
        || contains_ascii_ci(msg, " values(");
    if !has_trigger {
        return false;
    }
    contains_ascii_ci(msg, "select ")
        || contains_ascii_ci(msg, "insert ")
        || contains_ascii_ci(msg, "update ")
        || contains_ascii_ci(msg, "delete ")
        || contains_ascii_ci(msg, "where ")
        || contains_ascii_ci(msg, " from ")
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn normalize_sql(msg: &str) -> Cow<'_, str> {
    let b = msg.as_bytes();
    let mut out = String::with_capacity(msg.len());
    let mut changed = false;
    let mut i = 0usize;

    while i < b.len() {
        if b[i] == b'\'' {
            let mut j = i + 1;
            while j < b.len() {
                if b[j] == b'\'' {
                    if b.get(j + 1) == Some(&b'\'') {
                        j += 2;
                    } else {
                        j += 1;
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            out.push_str("'<*>'");
            i = j;
            changed = true;
            continue;
        }

        // Collapse SQL `IN (...)` or `VALUES (...)` value lists without nested subqueries.
        let kw_len = if i + 2 <= b.len()
            && b[i..i + 2].eq_ignore_ascii_case(b"IN")
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            Some(2)
        } else if i + 6 <= b.len()
            && b[i..i + 6].eq_ignore_ascii_case(b"VALUES")
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            Some(6)
        } else {
            None
        };

        if let Some(kl) = kw_len {
            let mut ws = i + kl;
            while ws < b.len() && b[ws].is_ascii_whitespace() {
                ws += 1;
            }
            if b.get(ws) == Some(&b'(') {
                let mut j = ws + 1;
                let mut in_sq = false;
                let mut nested = false;
                while j < b.len() {
                    match b[j] {
                        b'\'' => {
                            in_sq = !in_sq;
                        }
                        b'(' if !in_sq => {
                            nested = true;
                            break;
                        }
                        b')' if !in_sq => break,
                        _ => {}
                    }
                    j += 1;
                }
                if !nested
                    && j < b.len()
                    && b[j] == b')'
                    && !contains_ascii_ci(&msg[ws + 1..j], "select")
                {
                    out.push_str(&msg[i..ws]);
                    out.push_str("(<*>)");
                    i = j + 1;
                    changed = true;
                    continue;
                }
            }
        }

        let ch_len = msg[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&msg[i..i + ch_len]);
        i += ch_len;
    }

    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(msg)
    }
}

impl Drain {
    /// Assign message `i` of a prepared batch (in file order).
    pub fn commit(&mut self, file_idx: usize, b: &PreparedBatch, i: usize) -> u32 {
        let m = &b.msgs[i];
        let arena = |x: u32, y: u32| &b.arena[x as usize..y as usize];
        let mut toks: Vec<MTok<'_>> = recycle(std::mem::take(&mut self.tok_buf));
        toks.extend(b.toks[m.toks.0..m.toks.1].iter().map(|t| match *t {
            PTok::Lit(x, y) => MTok::Lit(arena(x, y)),
            PTok::Wild => MTok::Wild,
            PTok::KeyWild(x, y) => MTok::KeyWild(arena(x, y)),
        }));
        let key = m.key;

        let mut best: Option<(u32, f32, usize)> = None;
        if let Some(&id) = self.exact.get(&m.exact_fp)
            && similarity(&self.clusters[id as usize].tokens, &toks)
                .is_some_and(|(s, _)| s >= 1.0 - f32::EPSILON)
        {
            best = Some((id, 1.0, toks.len()));
        } else if let Some(ids) = self.leaves.get(&key) {
            for &id in ids.iter().take(self.config.max_children) {
                if let Some((s, exact_nw)) = similarity(&self.clusters[id as usize].tokens, &toks)
                    && s >= self.config.sim_threshold
                    && best.is_none_or(|(_, bs, bnw)| s > bs || (s == bs && exact_nw > bnw))
                {
                    best = Some((id, s, exact_nw));
                }
            }
        }

        let id = match best {
            Some((id, _, _)) => {
                let c = &mut self.clusters[id as usize];
                if merge_into(&mut c.tokens, &toks) {
                    c.pattern = render(&c.tokens);
                }
                id
            }
            None => {
                let id = self.clusters.len() as u32;
                let tokens: Vec<TTok> = toks
                    .iter()
                    .map(|t| match t {
                        MTok::Lit(s) => TTok::Lit((*s).into()),
                        MTok::Wild => TTok::Wild,
                        MTok::KeyWild(k) => TTok::KeyWild((*k).into()),
                    })
                    .collect();
                let pattern = render(&tokens);
                self.clusters.push(Cluster {
                    tokens,
                    pattern,
                    stats: Vec::new(),
                });
                self.leaves.entry(key).or_default().push(id);
                id
            }
        };
        if self.exact.len() < self.exact_cap {
            self.exact.entry(m.exact_fp).or_insert(id);
        }

        // Numeric stats per token position.
        let c = &mut self.clusters[id as usize];
        if c.stats.len() <= file_idx {
            c.stats.resize_with(file_idx + 1, Vec::new);
        }
        let slots = &mut c.stats[file_idx];
        for &(pos, v) in &b.nums[m.nums.0..m.nums.1] {
            let pos = pos as usize;
            if slots.len() <= pos {
                slots.resize(toks.len(), SlotStats::default());
            }
            slots[pos].add(v);
        }
        self.tok_buf = recycle(toks);
        id
    }
}

impl TemplateAssigner for Drain {
    fn assign(&mut self, file_idx: usize, message: &str) -> u32 {
        let mut one = std::mem::take(&mut self.one);
        one.clear();
        one.push(self.config.depth, message);
        let id = self.commit(file_idx, &one, 0);
        self.one = one;
        id
    }

    fn as_drain(&mut self) -> Option<&mut Drain> {
        Some(self)
    }
}

// ---------------------------------------------------------------------------
// Token classification

fn key_of(tok: &str) -> Option<&str> {
    let i = tok.find('=')?;
    let k = &tok[..i];
    (!k.is_empty()
        && k.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')))
    .then_some(k)
}

fn is_code_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "rc" | "ret"
            | "retval"
            | "code"
            | "err"
            | "errno"
            | "errcode"
            | "error_code"
            | "exit"
            | "exitcode"
            | "exit_code"
            | "status"
            | "status_code"
            | "statuscode"
            | "http"
            | "http_status"
            | "http_code"
            | "resp_code"
            | "response_code"
            | "result_code"
            | "eventid"
            | "event_id"
            | "sqlstate"
            | "ntstatus"
            | "hresult"
            | "winerror"
    )
}

fn is_short_code_value(v: &str) -> bool {
    let t = v.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
    if t.is_empty() {
        return false;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return (1..=8).contains(&hex.len()) && hex.bytes().all(|c| c.is_ascii_hexdigit());
    }
    let digits = t.strip_prefix('-').unwrap_or(t);
    (1..=5).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
}

fn is_http_protocol(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| "\"',;()[]".contains(c));
    t.starts_with("HTTP/")
}

fn is_hex_byte_tok(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| ",;:()[]".contains(c));
    let hex = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    hex.len() == 2 && hex.bytes().all(|c| c.is_ascii_hexdigit())
}

fn is_http_method(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| "\"',;()[]".contains(c));
    matches!(
        t,
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
    )
}

/// HAProxy 5-part timing field like `1/0/2/45/48` or `0/-1/-1/-1/0`.
fn is_haproxy_timers(tok: &str) -> bool {
    let mut parts = 0usize;
    for p in tok.split('/') {
        let d = p.strip_prefix('-').unwrap_or(p);
        if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts == 5
}

fn is_http_status_lit(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
    t.len() == 3
        && t.bytes().all(|c| c.is_ascii_digit())
        && (100..=599).contains(&t.parse::<u16>().unwrap_or(0))
}

fn is_common_http_status(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
    matches!(
        t,
        "200"
            | "201"
            | "204"
            | "301"
            | "302"
            | "304"
            | "400"
            | "401"
            | "403"
            | "404"
            | "405"
            | "408"
            | "409"
            | "422"
            | "429"
            | "500"
            | "502"
            | "503"
            | "504"
    )
}

/// Base64 / nanoid / opaque alphanumeric IDs under explicit `*.uuid` / `*.id`
/// keys (e.g. Elasticsearch `cluster.uuid=sh0FdC0tRUGgzD6U7OsO3g` or GCP
/// `insertId=yonau3dc2zi`) whose digit ratio is below 40%.
fn is_opaque_id_kv(k: &str, v: &str) -> bool {
    let kl = k.to_ascii_lowercase();
    let is_id_field = kl.ends_with("uuid")
        || kl.ends_with("guid")
        || kl.ends_with(".id")
        || kl.ends_with("_id")
        || matches!(
            kl.as_str(),
            "insertid" | "requestid" | "traceid" | "spanid" | "correlationid" | "auditid"
        );
    if !is_id_field {
        return false;
    }
    let t = v.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
    if t.len() < 8
        || !t
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'+' | b'='))
    {
        return false;
    }
    let has_digit = t.bytes().any(|c| c.is_ascii_digit());
    let has_upper = t.bytes().any(|c| c.is_ascii_uppercase());
    let has_lower = t.bytes().any(|c| c.is_ascii_lowercase());
    has_digit || (has_upper && has_lower)
}

fn mask(tok: &str) -> MTok<'_> {
    if let Some(k) = key_of(tok) {
        let v = &tok[k.len() + 1..];
        if is_code_key(k) && is_short_code_value(v) {
            return MTok::Lit(tok);
        }
        if is_variable(v) || is_opaque_id_kv(k, v) {
            return MTok::KeyWild(k);
        }
        return MTok::Lit(tok);
    }
    if is_variable(tok) {
        MTok::Wild
    } else {
        MTok::Lit(tok)
    }
}

/// Masks variable parts *inside* a structured token:
/// `readlink(/proc/self/fd/107)` -> `readlink(/proc/self/fd/<*>)`,
/// `[VRI[Main]@8a1c5b8#0]` -> `[VRI[Main]@<*>#<*>]`. Applies when the token
/// has a real word (3+ letters, digit-free, one outside a-f) next to runs
/// with digits; each run is then judged on its own with [`is_variable`].
/// Deciding per run keeps such tokens stable across runs, where the
/// whole-token digit ratio would flip between `<*>` and a literal.
/// `key=value` tokens, `wlan0` and `sha256sum` are left alone.
fn shape(tok: &str) -> Cow<'_, str> {
    let b = tok.as_bytes();
    if !b.iter().any(u8::is_ascii_digit) || key_of(tok).is_some() {
        return Cow::Borrowed(tok);
    }
    // Pass 1 (cheap): a real word and more than one run?
    let (mut runs, mut word, mut i) = (0, false, 0);
    while i < b.len() {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        let (mut digit, mut non_hex) = (false, false);
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            digit |= b[i].is_ascii_digit();
            non_hex |= !b[i].is_ascii_hexdigit();
            i += 1;
        }
        runs += 1;
        word |= i - start >= 3 && !digit && non_hex;
    }
    if runs < 2 || !word {
        return Cow::Borrowed(tok);
    }
    // Pass 2: replace variable runs.
    let mut out = String::with_capacity(tok.len());
    let (mut done, mut i) = (0, 0);
    while i < b.len() {
        if !b[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if b[start..i].iter().any(u8::is_ascii_digit) && is_variable(&tok[start..i]) {
            // Absorb a leading `-` on signed numeric IDs after a separator
            // (e.g. `blk_-1012693624914027144` -> `blk_<*>`), while keeping
            // host/id delimiters like `node-246` -> `node-<*>`.
            let rep_start = if b[start].is_ascii_digit()
                && start >= 2
                && b[start - 1] == b'-'
                && !b[start - 2].is_ascii_alphanumeric()
            {
                start - 1
            } else {
                start
            };
            out.push_str(&tok[done..rep_start]);
            out.push_str("<*>");
            done = i;
        }
    }
    if done == 0 {
        return Cow::Borrowed(tok);
    }
    out.push_str(&tok[done..]);
    Cow::Owned(out)
}

/// Numbers, hex, ids, durations, IPs, version-like strings with digits.
fn is_variable(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| ",;:()[]{}\"'<>".contains(c));
    if t.is_empty() {
        return false;
    }
    let b = t.as_bytes();
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return false;
    }
    let first = b[0];
    if first.is_ascii_digit()
        || ((first == b'-' || first == b'+') && b.get(1).is_some_and(u8::is_ascii_digit))
    {
        return true;
    }
    let alnum = b.iter().filter(|c| c.is_ascii_alphanumeric()).count();
    if digits * 10 >= alnum * 4 {
        return true;
    }
    // Long hex runs (hashes, addresses) even when letters dominate.
    let hex = b.iter().filter(|c| c.is_ascii_hexdigit()).count();
    if hex >= 8 && hex * 10 >= b.len() * 8 {
        return true;
    }
    // Short pure-hex ids such as `a2f3fc` (object ids in Android logs).
    b.len() >= 6 && digits >= 2 && hex == b.len()
}

/// Leading number (including scientific notation like `2.0E-4`) with an
/// optional short unit: `42`, `-3.5`, `120ms`, `98%`, `2.0E-4`.
fn parse_number(tok: &str) -> Option<f64> {
    let t = tok.trim_matches(|c: char| ",;()[]{}\"'<>".contains(c));
    let b = t.as_bytes();
    let mut i = 0;
    if matches!(b.first(), Some(b'-' | b'+')) {
        i = 1;
    }
    let start_digits = i;
    let mut dot = false;
    while i < b.len() && (b[i].is_ascii_digit() || (b[i] == b'.' && !dot)) {
        if b[i] == b'.' {
            dot = true;
        }
        i += 1;
    }
    if i == start_digits || !b[start_digits].is_ascii_digit() {
        return None;
    }
    // Optional scientific notation exponent: `e-4`, `E+3`, `e5`.
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let mut e = i + 1;
        if matches!(b.get(e), Some(b'+' | b'-')) {
            e += 1;
        }
        let exp_start = e;
        while e < b.len() && b[e].is_ascii_digit() {
            e += 1;
        }
        if e > exp_start {
            i = e;
        }
    }
    let unit = &t[i..];
    if unit.len() > 4 || !unit.bytes().all(|c| c.is_ascii_alphabetic() || c == b'%') {
        return None;
    }
    // `0x1f` / `12ab34`: the "unit" is really part of a hex id.
    if unit.starts_with(['x', 'X'])
        || unit.bytes().any(|c| matches!(c, b'a'..=b'f')) && unit.len() > 2
    {
        return None;
    }
    t[..i].trim_end_matches('.').parse().ok()
}

/// The label in front of a bare value: `hash: 123` -> `hash`,
/// `frameNr = 5` -> `frameNr`. None when the previous token is no label.
fn label_before<'a>(raw: &[&'a str], pos: usize) -> Option<&'a str> {
    let prev = *raw.get(pos.checked_sub(1)?)?;
    let label = if prev == "=" || prev == ":" {
        *raw.get(pos.checked_sub(2)?)?
    } else {
        prev.strip_suffix(':').or_else(|| prev.strip_suffix('='))?
    };
    (!label.is_empty()).then_some(label)
}

/// Labels of values that identify or count rather than measure: hashes,
/// sequence and frame numbers, ids. Their "drift" between runs is noise.
/// Narrower than [`is_id_key`]: a bare `time: 300` is a duration here.
fn is_counter_label(k: &str) -> bool {
    let k = k
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_lowercase();
    matches!(
        k.as_str(),
        "hash"
            | "seq"
            | "id"
            | "pid"
            | "tid"
            | "uid"
            | "port"
            | "addr"
            | "address"
            | "handle"
            | "serial"
            | "token"
            | "nonce"
            | "frame"
            | "index"
            | "idx"
    ) || [
        "hash",
        "hashcode",
        "nr",
        "seq",
        "id",
        "serial",
        "frameno",
        "framenumber",
    ]
    .iter()
    .any(|s| k.ends_with(s))
}

fn is_id_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    let k = k.trim_start_matches('-');
    matches!(
        k,
        "id" | "seq"
            | "sn"
            | "pid"
            | "tid"
            | "uid"
            | "gid"
            | "port"
            | "idx"
            | "index"
            | "no"
            | "num"
            | "ts"
            | "time"
            | "timestamp"
            | "offset"
            | "addr"
            | "address"
            | "handle"
            | "session"
            | "token"
            | "nonce"
            | "serial"
            | "frame"
            | "line"
    ) || k.ends_with("id")
        || k.ends_with("_seq")
        || k.ends_with("seq")
        || k.ends_with("_ts")
        || k.ends_with("time")
        || k.ends_with("timestamp")
}

const STATUS_WORDS: &[&str] = &[
    "error",
    "err",
    "errors",
    "fail",
    "failed",
    "fails",
    "failure",
    "fatal",
    "timeout",
    "timed",
    "exception",
    "denied",
    "refused",
    "reject",
    "rejected",
    "abort",
    "aborted",
    "crash",
    "crashed",
    "panic",
    "invalid",
    "unable",
    "cannot",
    "can't",
    "not",
    "no",
    "null",
    "none",
    "ok",
    "okay",
    "success",
    "succeeded",
    "successful",
    "successfully",
    "true",
    "false",
    "warn",
    "warning",
    "lost",
    "connected",
    "disconnected",
    "closed",
    "open",
    "opened",
    "start",
    "started",
    "stop",
    "stopped",
    "retry",
    "retrying",
    "drop",
    "dropped",
    "unknown",
    "missing",
    "killed",
    "oom",
    "unreachable",
    "reset",
    "busy",
    "idle",
    "up",
    "down",
    "enabled",
    "disabled",
    "on",
    "off",
    "granted",
    "expired",
];

fn word_is_status(w: &str) -> bool {
    let w = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '\'');
    if w.is_empty() {
        return false;
    }
    if w.ends_with("Exception") || w.ends_with("Error") || w.ends_with("Failure") {
        return true;
    }
    let lower = w.to_ascii_lowercase();
    STATUS_WORDS.contains(&lower.as_str())
}

fn is_status_literal(s: &str) -> bool {
    word_is_status(s)
        || is_http_status_lit(s)
        || key_of(s).is_some_and(|k| {
            let v = &s[k.len() + 1..];
            word_is_status(v) || (is_code_key(k) && is_short_code_value(v))
        })
}

fn is_status_word(t: &TTok) -> bool {
    match t {
        TTok::Lit(s) => is_status_literal(s),
        _ => false,
    }
}

fn is_status_mtok(m: &MTok<'_>) -> bool {
    match m {
        MTok::Lit(s) => is_status_literal(s),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> Drain {
        Drain::new(DrainConfig::default())
    }

    #[test]
    fn masks_digits_inside_words() {
        let mut dr = d();
        let a = dr.assign(
            0,
            "readlink(/proc/self/fd/107) failed: Operation not permitted",
        );
        let b = dr.assign(
            1,
            "readlink(/proc/self/fd/135) failed: Operation not permitted",
        );
        assert_eq!(a, b);
        assert_eq!(
            dr.template_pattern(a),
            "readlink(/proc/self/fd/<*>) failed: Operation not permitted"
        );
        let c = dr.assign(0, "[VRI[Main]@8a1c5b8#0](f:0,a:0) first frame");
        let e = dr.assign(1, "[VRI[Main]@b83e734#1](f:0,a:2) first frame");
        assert_eq!(c, e);
        assert_eq!(
            dr.template_pattern(c),
            "[VRI[Main]@<*>#<*>](f:<*>,a:<*>) first frame"
        );
        // Node names: `NA` is too short to count as a word.
        let n1 = dr.assign(0, "R02-M1-NA-C:J12-U11 node up");
        let n2 = dr.assign(0, "R17-M0-N4-C:J03-U01 node up");
        assert_eq!(n1, n2);
        let x = dr.assign(0, "Input channel constructed: 'a2f3fc ', fd=7");
        let y = dr.assign(1, "Input channel constructed: '9be01d ', fd=9");
        assert_eq!(x, y, "short hex object ids are variables");
        let w = dr.assign(0, "sha256sum of wlan0 ok");
        assert_eq!(dr.template_pattern(w), "sha256sum of wlan0 ok");
    }

    #[test]
    fn masks_variables_before_clustering() {
        let mut dr = d();
        let a = dr.assign(0, "connect to 10.0.0.1:443 port=8080 took 12ms");
        let b = dr.assign(1, "connect to 192.168.1.9:80 port=9090 took 340ms");
        assert_eq!(a, b);
        assert_eq!(dr.template_pattern(a), "connect to <*> port=<*> took <*>");
    }

    #[test]
    fn status_words_never_merge() {
        let mut dr = d();
        let ok = dr.assign(0, "open file config.json ok");
        let bad = dr.assign(0, "open file config.json failed");
        let exc = dr.assign(0, "open file config.json IOException");
        assert_ne!(ok, bad);
        assert_ne!(ok, exc);
        assert_ne!(bad, exc);
        assert_eq!(
            dr.assign(0, "state=CONNECTED wlan"),
            dr.assign(0, "state=CONNECTED wlan")
        );
        assert_ne!(
            dr.assign(0, "link up wlan0 now"),
            dr.assign(0, "link down wlan0 now")
        );
    }

    #[test]
    fn plain_words_generalise_and_id_stays() {
        let mut dr = d();
        let a = dr.assign(0, "user alice logged in from web");
        let b = dr.assign(0, "user bob logged in from web");
        let c = dr.assign(0, "user carol logged in from app");
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(dr.template_pattern(a), "user <*> logged in from <*>");
        assert_eq!(dr.template_count(), 1);
    }

    #[test]
    fn short_messages_with_different_words_stay_apart() {
        let mut dr = d();
        // 1 of 3 positions agree: below threshold.
        assert_ne!(
            dr.assign(0, "alpha beta gamma"),
            dr.assign(0, "alpha delta epsilon")
        );
    }

    #[test]
    fn variable_header_does_not_glue_different_messages() {
        let mut dr = d();
        let h = "1118811265 2005.06.14 R36-M0-N9-C:J12-U11 2005-06-14-21.54.25.815220 R36-M0-N9-C:J12-U11 RAS KERNEL FATAL";
        let a = dr.assign(0, &format!("{h} data TLB error interrupt"));
        let b = dr.assign(0, &format!("{h} rts panic! - stopping"));
        assert_ne!(a, b);
        // Same message, different header values: still one template.
        let h2 = "1118811999 2005.06.15 R27-M0-NF-C:J16-U11 2005-06-15-23.02.14.102364 R27-M0-NF-C:J16-U11 RAS KERNEL FATAL";
        assert_eq!(dr.assign(1, &format!("{h2} data TLB error interrupt")), a);
    }

    #[test]
    fn identifiers_like_ipv4_are_not_variables() {
        assert!(!is_variable("IPv4"));
        assert!(!is_variable("sha256sum"));
        assert!(is_variable("a3f9c2d1e0"));
        assert!(is_variable("0x7ffe"));
        assert!(is_variable("-40"));
        assert!(is_variable("(12)"));
        assert!(is_variable("d4adbeefcafebabe"));
    }

    #[test]
    fn numeric_stats_by_position_skip_ids() {
        let mut dr = d();
        let t = dr.assign(0, "rx seq=1 rssi=-40 latency=12ms");
        dr.assign(0, "rx seq=2 rssi=-60 latency=30ms");
        dr.assign(1, "rx seq=3 rssi=-90 latency=900ms");
        let s0 = dr.numeric_stats(t, 0);
        assert_eq!(s0[1].count, 0, "seq is id-like");
        assert_eq!(s0[2].count, 2);
        assert_eq!(s0[2].mean(), -50.0);
        assert_eq!(s0[3].max, 30.0);
        assert_eq!(dr.numeric_stats(t, 1)[3].mean(), 900.0);
        assert!(dr.numeric_stats(t, 7).is_empty());
        // Hashes and counters behind a label are not measurements.
        let h = dr.assign(0, "Intent hash: 238928761 frameNr = 42 took 12 ms");
        let st = dr.numeric_stats(h, 0);
        assert_eq!(st.get(2).map_or(0, |s| s.count), 0, "hash");
        assert_eq!(st.get(5).map_or(0, |s| s.count), 0, "frameNr");
        assert_eq!(st[7].count, 1, "duration");
    }

    #[test]
    fn parse_numbers() {
        assert_eq!(parse_number("12ms"), Some(12.0));
        assert_eq!(parse_number("-3.5"), Some(-3.5));
        assert_eq!(parse_number("98%,"), Some(98.0));
        assert_eq!(parse_number("2.0E-4"), Some(0.0002));
        assert_eq!(parse_number("1.5e+3"), Some(1500.0));
        assert_eq!(parse_number("0x1f"), None);
        assert_eq!(parse_number("12ab34"), None);
        assert_eq!(parse_number("abc"), None);
        assert_eq!(parse_number("1.2.3"), None);
    }

    #[test]
    fn ids_stable_after_widening() {
        let mut dr = d();
        let a = dr.assign(0, "job A finished in queue main");
        let b = dr.assign(0, "job B finished in queue main");
        assert_eq!(a, b);
        let other = dr.assign(0, "something completely else here now");
        assert_ne!(other, a);
        assert_eq!(dr.template_pattern(a), "job <*> finished in queue main");
    }

    #[test]
    fn multiline_stack_trace_message() {
        let mut dr = d();
        let a = dr.assign(
            0,
            "failed\njava.lang.IllegalStateException: boom\n\tat a.B.c(B.java:12)",
        );
        let b = dr.assign(
            0,
            "failed\njava.lang.IllegalStateException: boom\n\tat a.B.c(B.java:99)",
        );
        assert_eq!(a, b);
    }

    #[test]
    fn empty_message() {
        let mut dr = d();
        let a = dr.assign(0, "");
        let b = dr.assign(0, "   ");
        assert_eq!(a, b);
        assert_eq!(dr.template_pattern(a), "");
    }

    /// `cargo test --release -p logveer-core --lib drain -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn perf_drain_throughput() {
        let tags = ["Wifi", "RIL", "Audio", "Net", "Power"];
        let msgs: Vec<String> = (0..1_500_000u64)
            .map(|i| match i % 6 {
                0 => format!(
                    "event seq={i} rssi=-{} state=CONNECTED latency={}ms",
                    40 + i % 50,
                    i % 900
                ),
                1 => format!(
                    "{} handler dispatched msg {} to target 0x{:x}",
                    tags[(i % 5) as usize],
                    i % 97,
                    i * 31
                ),
                2 => format!(
                    "user u{} opened session from 10.0.{}.{}",
                    i % 1000,
                    i % 255,
                    i % 7
                ),
                3 => format!("gc freed {}K in {}ms heap {}%", i % 5000, i % 40, i % 100),
                4 => format!(
                    "request /api/v1/items/{} completed status=200 bytes={}",
                    i,
                    i % 4096
                ),
                _ => format!("retry attempt {} for job {} failed", i % 5, i % 333),
            })
            .collect();
        let mut dr = d();
        let t = std::time::Instant::now();
        for (i, m) in msgs.iter().enumerate() {
            dr.assign(i % 3, m);
        }
        let el = t.elapsed();
        println!(
            "drain: {} msgs in {:.2?} = {:.0} msgs/s, templates={}",
            msgs.len(),
            el,
            msgs.len() as f64 / el.as_secs_f64(),
            dr.template_count()
        );
        for id in 0..dr.template_count().min(10) as u32 {
            println!("  {id}: {}", dr.template_pattern(id));
        }
    }

    #[test]
    fn jsonl_key_reordering_and_sql_in_list_cluster_stably() {
        let mut dr = d();
        let j1 = dr.assign(
            0,
            r#"{"ts":"2026-12-07T10:00:00Z","service":"api","status":200,"latency_ms":12,"msg":"handled request"}"#,
        );
        let j2 = dr.assign(
            1,
            r#"{"msg":"handled request","latency_ms":850,"status":200,"service":"api","ts":"2026-12-07T10:00:01Z"}"#,
        );
        let j3 = dr.assign(
            1,
            r#"{"msg":"handled request","latency_ms":850,"status":503,"service":"api","ts":"2026-12-07T10:00:02Z"}"#,
        );
        assert_eq!(j1, j2, "reordered JSON keys should share template");
        assert_ne!(j1, j3, "status=503 must not merge with status=200");

        let s1 = dr.assign(
            0,
            "SELECT id, name FROM users WHERE id IN (1, 2) AND org = 'acme'",
        );
        let s2 = dr.assign(
            0,
            "SELECT id, name FROM users WHERE id IN (10, 20, 30, 40, 50) AND org = 'beta'",
        );
        assert_eq!(
            s1, s2,
            "SQL IN list and quoted strings should share template"
        );

        let e1 = dr.assign(0, "Channel=Sysmon EventID=1 Image=cmd.exe");
        let e10 = dr.assign(0, "Channel=Sysmon EventID=10 Image=cmd.exe");
        assert_ne!(e1, e10, "EventID=1 and EventID=10 must stay distinct");
        assert!(dr.template_pattern(e1).contains("EventID=1"));
        assert!(dr.template_pattern(e10).contains("EventID=10"));

        let q1 = dr.assign(0, "query failed SQLSTATE=40001");
        let q2 = dr.assign(0, "query failed SQLSTATE=23505");
        assert_ne!(q1, q2, "SQLSTATE codes must stay distinct");

        let b_neg = dr.assign(0, "Served block blk_-1012693624914027144 to 10.0.0.1");
        let b_pos = dr.assign(0, "Served block blk_1012693624914027144 to 10.0.0.2");
        assert_eq!(
            b_neg, b_pos,
            "negative and positive block IDs should share template"
        );
        let h1 = dr.assign(0, "host node-246 ready");
        let h2 = dr.assign(0, "host node-153 ready");
        assert_eq!(h1, h2);
        assert_eq!(dr.template_pattern(h1), "host node-<*> ready");

        let es1 = dr.assign(
            0,
            "cluster.uuid=sh0FdC0tRUGgzD6U7OsO3g node.id=rsRsMdvhREeQqLkk3twtqA event.action=ok",
        );
        let es2 = dr.assign(
            1,
            "cluster.uuid=aB1cD2eF3gH4iJ5kL6mN7o node.id=zY9xW8vU7tS6rQ5pO4nM3l event.action=ok",
        );
        assert_eq!(es1, es2);
        assert_eq!(
            dr.template_pattern(es1),
            "cluster.uuid=<*> node.id=<*> event.action=ok"
        );
    }
}
