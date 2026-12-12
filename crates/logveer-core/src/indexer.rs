//! Streaming offset index over plain text, `.gz` and `.zip` inputs, with ANSI
//! stripping, non-UTF-8 tolerance and multi-line entry merging.
//! Owner: wave 1 module A.
//!
//! Plain files are read in fixed-size chunks and never held in memory as a
//! whole; the index keeps byte offsets into the file (`LogSource::File`).
//! Compressed inputs are decompressed into memory (`LogSource::Memory`) and
//! offsets point into the decompressed bytes.
//!
//! Per raw line: strip the trailing `\r`, strip ANSI escape sequences, decode
//! UTF-8 lossily, parse the prefix (`timestamp::parse_line_prefix`) and decide
//! whether the line continues the current entry. An entry's message is the
//! message part of its first line followed by `\n` + the message part of each
//! continuation line (a line without prefix contributes all of it); this is
//! the string given to the assigner and returned by `read_entry_message`.
//!
//! File-level rule: when the first ~1 MiB shows that most record-starting
//! lines carry a prefix, a line without prefix is merged into the preceding
//! prefixed entry.

use crate::bundle::PreparedInput;
use crate::drain::PreparedBatch;
use crate::error::CoreError;
use crate::models::{BundleMember, FileIndexMeta, IndexedLogFile, LogSource, Tags, Timestamps};
use crate::timestamp::{
    ParsedPrefix, is_continuation_line, looks_like_exception_summary, parse_line_prefix,
};
use crate::{Result, TemplateAssigner};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone)]
pub struct IndexOptions {
    /// Index of this file within the analysis (passed to the assigner).
    pub file_idx: usize,
    /// Max number of continuation lines merged into one entry.
    pub max_lines_per_entry: usize,
    /// Incremented by the number of input bytes split so far (decompressed
    /// bytes for compressed inputs); for progress display.
    pub progress: Option<Arc<AtomicU64>>,
    /// Low-memory mode: cap inverted `template_index` per template and limit
    /// parallel worker memory overhead for huge files (>300 MB).
    pub low_memory: bool,
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            file_idx: 0,
            max_lines_per_entry: 200,
            progress: None,
            low_memory: false,
        }
    }
}

/// Read buffer / chunk size for plain files.
const CHUNK: usize = 512 << 10;
/// Inputs at or below this byte length run inline on the calling thread.
const PARALLEL_THRESHOLD: usize = 512 << 10;
/// Bytes inspected to decide whether the file is "prefixed".
const SAMPLE_BYTES: usize = 1 << 20;
/// Max lines inspected for that decision.
const SAMPLE_LINES: usize = 4000;

#[derive(Debug, PartialEq)]
enum Kind {
    Plain,
    Gzip,
    Zip,
}

fn detect_kind(head: &[u8]) -> Kind {
    if head.starts_with(&[0x1f, 0x8b]) {
        Kind::Gzip
    } else if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        Kind::Zip
    } else {
        Kind::Plain
    }
}

/// Index a file or directory on disk. Detects `.gz`, `.zip`, `.tar`,
/// `.tar.gz`/`.tgz`, or directory bundles automatically.
pub fn index_path(
    path: &Path,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    let prep = crate::bundle::prepare_path(path)?;
    index_prepared(prep, opts, assigner)
}

/// Index a [`PreparedInput`] produced by [`crate::bundle::prepare_path`].
pub fn index_prepared(
    p: PreparedInput,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    let name = p.display_name;
    let kind = p.container_kind;
    let members = p.members;
    let boundaries = p.member_byte_starts;
    let skipped = p.skipped;
    let mut indexed = match &p.source {
        LogSource::File(_) | LogSource::Spool(_) => {
            let disk = p.source.disk_path().expect("disk path");
            let mut f = File::open(disk)?;
            let mut buf = vec![0u8; CHUNK.max(SAMPLE_BYTES)];
            let filled = read_full(&mut f, &mut buf)?;
            let eof = filled < buf.len();
            if eof && filled <= PARALLEL_THRESHOLD && boundaries.is_empty() {
                let mut rec = Recorder::new(opts, assigner);
                let (size, lines) = index_slice_sequential(opts, &mut rec, &buf[..filled])?;
                rec.finish(name, size, lines, p.source)
            } else {
                let prefixed_mode = detect_prefixed(&buf[..filled.min(SAMPLE_BYTES)]);
                let mut rec = Recorder::new(opts, assigner);
                let (size, lines) = index_file_parallel(
                    opts,
                    &mut rec,
                    f,
                    buf,
                    filled,
                    eof,
                    prefixed_mode,
                    &boundaries,
                )?;
                rec.finish(name, size, lines, p.source)
            }
        }
        LogSource::Memory(bytes) => {
            let mut rec = Recorder::new(opts, assigner);
            let (size, lines) = if bytes.len() <= PARALLEL_THRESHOLD && boundaries.is_empty() {
                index_slice_sequential(opts, &mut rec, bytes)?
            } else {
                let prefixed_mode = detect_prefixed(&bytes[..bytes.len().min(SAMPLE_BYTES)]);
                index_memory_parallel(opts, &mut rec, bytes, prefixed_mode, CHUNK, &boundaries)?
            };
            rec.finish(name, size, lines, p.source)
        }
    };
    indexed.meta.container_kind = kind;
    indexed.meta.members = members;
    indexed.meta.skipped_members = skipped;
    Ok(indexed)
}

/// A file's bytes when it has to be decompressed (`.gz` / `.zip`), so the
/// line index and the full index can share one copy; `None` for plain
/// files, which are streamed from disk instead.
pub fn load(path: &Path) -> Result<Option<Arc<Vec<u8>>>> {
    let mut f = File::open(path)?;
    let mut head = [0u8; 4];
    let n = read_full(&mut f, &mut head)?;
    f.seek(SeekFrom::Start(0))?;
    Ok(match detect_kind(&head[..n]) {
        Kind::Plain => None,
        Kind::Gzip => Some(Arc::new(gunzip(std::io::BufReader::new(f))?)),
        Kind::Zip => Some(Arc::new(unzip_largest_text(std::io::BufReader::new(f))?)),
    })
}

/// Decompress in-memory bytes if they are `.gz` / `.zip`.
pub fn decompress(bytes: Vec<u8>) -> Result<Vec<u8>> {
    match detect_kind(&bytes[..bytes.len().min(4)]) {
        Kind::Plain => Ok(bytes),
        Kind::Gzip => gunzip(bytes.as_slice()),
        Kind::Zip => unzip_largest_text(std::io::Cursor::new(bytes)),
    }
}

/// Index plain (already decompressed) bytes shared with others, e.g. a
/// [`crate::line_index::LineIndex`]. `name` goes to `meta.path`.
pub fn index_shared(
    name: &str,
    bytes: Arc<Vec<u8>>,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    index_memory(name.to_owned(), bytes, opts, assigner)
}

/// Index in-memory bytes (clipboard paste, tests). `name` goes to `meta.path`.
/// Gzip / zip bytes are decompressed first.
pub fn index_bytes(
    name: &str,
    bytes: Vec<u8>,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    index_memory(
        name.to_owned(),
        Arc::new(decompress(bytes)?),
        opts,
        assigner,
    )
}

fn index_memory(
    name: String,
    bytes: Arc<Vec<u8>>,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    let mut rec = Recorder::new(opts, assigner);
    let (size, lines) = if bytes.len() <= PARALLEL_THRESHOLD {
        index_slice_sequential(opts, &mut rec, &bytes)?
    } else {
        let prefixed_mode = detect_prefixed(&bytes[..bytes.len().min(SAMPLE_BYTES)]);
        index_memory_parallel(opts, &mut rec, &bytes, prefixed_mode, CHUNK, &[])?
    };
    Ok(rec.finish(name, size, lines, LogSource::Memory(bytes)))
}

fn index_slice_sequential(
    opts: &IndexOptions,
    rec: &mut Recorder<'_>,
    bytes: &[u8],
) -> Result<(u64, usize)> {
    let mut sp = Splitter::new(opts);
    sp.prefixed_mode = detect_prefixed(&bytes[..bytes.len().min(SAMPLE_BYTES)]);
    let mut start = 0usize;
    let mut reported = 0usize;
    for nl in memchr::memchr_iter(b'\n', bytes) {
        sp.push_line(start as u64, &bytes[start..nl])?;
        start = nl + 1;
        if let Some(b) = sp.take_full() {
            rec.consume(&b, None, 0);
            report(&opts.progress, start - reported);
            reported = start;
        }
    }
    if start < bytes.len() {
        sp.push_line(start as u64, &bytes[start..])?;
    }
    let last = sp.finish();
    if !last.items.is_empty() {
        rec.consume(&last, None, 0);
    }
    report(&opts.progress, bytes.len() - reported);
    Ok((bytes.len() as u64, sp.total_raw_lines))
}

fn report(progress: &Option<Arc<AtomicU64>>, bytes: usize) {
    if let Some(p) = progress {
        p.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(filled)
}

fn gunzip(r: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(r)
        .read_to_end(&mut out)
        .map_err(|e| CoreError::Archive(format!("gzip: {e}")))?;
    Ok(out)
}

/// Heuristic: a member is text when its first 8 KiB has no NUL byte or has a UTF-16 BOM.
fn looks_text(head: &[u8]) -> bool {
    crate::bundle::looks_text(head)
}

fn unzip_largest_text<R: Read + Seek>(r: R) -> Result<Vec<u8>> {
    let arch_err = |e: zip::result::ZipError| CoreError::Archive(format!("zip: {e}"));
    let mut zip = zip::ZipArchive::new(r).map_err(arch_err)?;
    let mut members: Vec<(u64, usize)> = Vec::new();
    for i in 0..zip.len() {
        let m = zip.by_index_raw(i).map_err(arch_err)?;
        if m.is_file() {
            members.push((m.size(), i));
        }
    }
    members.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for (size, i) in members {
        let mut m = zip.by_index(i).map_err(arch_err)?;
        let mut out = Vec::with_capacity(size.min(1 << 30) as usize);
        let mut head = vec![0u8; 8192];
        let n = read_full(&mut m, &mut head)?;
        if !looks_text(&head[..n]) {
            continue;
        }
        out.extend_from_slice(&head[..n]);
        m.read_to_end(&mut out)
            .map_err(|e| CoreError::Archive(format!("zip member: {e}")))?;
        return Ok(out);
    }
    Err(CoreError::Unsupported(
        "zip archive has no text member".into(),
    ))
}

/// Decide whether most record-starting lines of the sample carry a prefix.
fn detect_prefixed(sample: &[u8]) -> bool {
    let mut scratch = Vec::new();
    let (mut heads, mut prefixed) = (0usize, 0usize);
    for line in sample.split(|&c| c == b'\n').take(SAMPLE_LINES) {
        let text = clean_line(line, &mut scratch);
        let p = parse_line_prefix(&text);
        if p.has_prefix() {
            prefixed += 1;
            heads += 1;
        } else if !is_continuation_line(&text, &p) {
            heads += 1;
        }
    }
    prefixed > 0 && prefixed * 10 >= heads * 3
}

/// Remove a leading UTF-8 BOM, trailing `\r`, strip ANSI sequences and decode lossily.
pub(crate) fn clean_line<'a>(raw: &'a [u8], scratch: &'a mut Vec<u8>) -> Cow<'a, str> {
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    let bytes: &[u8] = if memchr::memchr(0x1b, raw).is_some() {
        strip_ansi(raw, scratch);
        scratch
    } else {
        raw
    };
    // Valid UTF-8 (nearly every line) is checked much faster than the
    // lossy decoder walks it.
    match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => String::from_utf8_lossy(bytes),
    }
}

/// Strip ANSI / VT100 escape sequences (CSI, OSC, two-byte ESC sequences).
fn strip_ansi(raw: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if c != 0x1b {
            out.push(c);
            i += 1;
            continue;
        }
        match raw.get(i + 1) {
            Some(b'[') => {
                // CSI: parameters / intermediates, then a final byte 0x40..=0x7e.
                i += 2;
                while i < raw.len() && !(0x40..=0x7e).contains(&raw[i]) {
                    i += 1;
                }
                i += 1;
            }
            Some(b']') => {
                // OSC: until BEL or ESC '\'.
                i += 2;
                while i < raw.len() {
                    if raw[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if raw[i] == 0x1b && raw.get(i + 1) == Some(&b'\\') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            Some(&c) if (0x20..=0x2f).contains(&c) => {
                // nF sequence (e.g. `ESC ( B`): intermediates, then a final byte.
                i += 1;
                while i < raw.len() && (0x20..=0x2f).contains(&raw[i]) {
                    i += 1;
                }
                i += 1;
            }
            Some(_) => i += 2,
            None => i += 1,
        }
    }
}

/// Message part of one cleaned line.
fn message_part<'a>(text: &'a str, p: &ParsedPrefix) -> &'a str {
    &text[p.message_start..]
}

/// In-progress multi-line entry state inside [`Splitter`].
struct ActiveEntry {
    start: u64,
    end: u64,
    line_no: usize,
    lines: usize,
    ts: Option<i64>,
    module: Option<String>,
    pid: Option<u32>,
    tid: Option<u32>,
    has_prefix: bool,
    in_traceback: bool,
    xml_root_tag: Option<String>,
    msg: String,
}

/// Lines in, entries out: merges continuation lines into entries and hands
/// them on in batches.
struct Splitter<'a> {
    opts: &'a IndexOptions,
    prefixed_mode: bool,
    total_raw_lines: usize,
    batch: Batch,
    active: Option<ActiveEntry>,
    scratch: Vec<u8>,
}

/// Finished entries: messages and tags are packed into one string.
#[derive(Default)]
struct Batch {
    text: String,
    items: Vec<Item>,
}

struct Item {
    offset: (u64, u32),
    line_no: usize,
    ts: Option<i64>,
    module: Option<(usize, usize)>,
    msg: (usize, usize),
}

/// Entries per batch when running single-threaded inline.
const BATCH_ENTRIES: usize = 4096;

/// True iff `Splitter::merges` is unconditionally `false` regardless of the
/// preceding entry's state.
fn guaranteed_fresh_entry(text: &str, p: &ParsedPrefix, prefixed_mode: bool) -> bool {
    if p.has_prefix() {
        !is_continuation_line(text, p)
    } else {
        !prefixed_mode
            && !is_continuation_line(text, p)
            && !looks_like_exception_summary(text)
            && !text.trim_start().starts_with('<')
    }
}

fn traceback_start(t: &str) -> bool {
    t.trim_start()
        .starts_with("Traceback (most recent call last)")
}

/// Detect an unclosed opening XML/SOAP element tag on a single line so
/// subsequent XML lines merge into one logical entry until `</tag>`.
fn detect_unclosed_xml_tag(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if !trimmed.starts_with('<') {
        return None;
    }
    if trimmed.starts_with("<?xml")
        && let Some(end_pi) = trimmed.find("?>")
    {
        let rest = trimmed[end_pi + 2..].trim_start();
        if rest.is_empty() {
            return Some("?xml".to_owned());
        }
        return detect_unclosed_xml_tag(rest);
    }

    let b = trimmed.as_bytes();
    let &next = b.get(1)?;
    if !next.is_ascii_alphabetic() {
        return None;
    }
    let name_start = 1usize;
    let mut name_end = name_start + 1;
    while name_end < b.len()
        && (b[name_end].is_ascii_alphanumeric() || matches!(b[name_end], b':' | b'_' | b'-'))
    {
        name_end += 1;
    }
    let tag = &trimmed[name_start..name_end];
    if let Some(gt) = trimmed[name_end..].find('>') {
        let close_pos = name_end + gt;
        let self_closed = close_pos > name_end && b[close_pos - 1] == b'/';
        if self_closed || !trimmed[close_pos + 1..].trim().is_empty() {
            return None;
        }
        return Some(tag.to_owned());
    }
    Some(tag.to_owned())
}

impl<'a> Splitter<'a> {
    fn new(opts: &'a IndexOptions) -> Self {
        Self {
            opts,
            prefixed_mode: false,
            total_raw_lines: 0,
            batch: Batch::default(),
            active: None,
            scratch: Vec::new(),
        }
    }

    /// `raw` excludes the `\n`; `offset` is its position in the source.
    fn push_line(&mut self, offset: u64, raw: &[u8]) -> Result<()> {
        self.total_raw_lines += 1;
        let line_no = self.total_raw_lines;
        let content_len = raw.strip_suffix(b"\r").unwrap_or(raw).len() as u64;
        let mut scratch = std::mem::take(&mut self.scratch);
        let text = clean_line(raw, &mut scratch);
        let p = parse_line_prefix(&text);
        let res = self.push_parsed_line(offset, content_len, line_no, &text, p);
        drop(text);
        self.scratch = scratch;
        res
    }

    fn push_parsed_line(
        &mut self,
        offset: u64,
        content_len: u64,
        line_no: usize,
        text: &str,
        p: ParsedPrefix,
    ) -> Result<()> {
        if let Some(cur) = self.active.as_mut()
            && cur.lines <= self.opts.max_lines_per_entry
            && Self::merges(self.prefixed_mode, cur, text, &p)
        {
            let body = message_part(text, &p);
            if cur.in_traceback && !p.has_prefix() && !body.starts_with([' ', '\t']) {
                // The exception summary ends the traceback.
                cur.in_traceback = !looks_like_exception_summary(body);
            }
            if traceback_start(body) {
                cur.in_traceback = true;
            }
            if let Some(ref tag) = cur.xml_root_tag {
                if tag == "?xml" {
                    cur.xml_root_tag = detect_unclosed_xml_tag(body);
                } else if body.contains(&format!("</{tag}>")) {
                    cur.xml_root_tag = None;
                }
            }
            cur.msg.push('\n');
            cur.msg.push_str(body);
            cur.end = offset + content_len;
            cur.lines += 1;
        } else {
            self.flush()?;
            let has_prefix = p.has_prefix();
            let body = message_part(text, &p);
            self.active = Some(ActiveEntry {
                start: offset,
                end: offset + content_len,
                line_no,
                lines: 1,
                ts: p.ts_ms,
                module: p.module,
                pid: p.pid,
                tid: p.tid,
                has_prefix,
                in_traceback: traceback_start(body),
                xml_root_tag: detect_unclosed_xml_tag(body),
                msg: body.to_owned(),
            });
        }
        Ok(())
    }

    fn merges(prefixed_mode: bool, cur: &ActiveEntry, text: &str, p: &ParsedPrefix) -> bool {
        if p.has_prefix() {
            // e.g. logcat frames: each carries a header; same process/thread only.
            let same = |a: Option<u32>, b: Option<u32>| a.is_none() || b.is_none() || a == b;
            return is_continuation_line(text, p) && same(p.pid, cur.pid) && same(p.tid, cur.tid);
        }
        if cur.xml_root_tag.is_some() {
            return true;
        }
        is_continuation_line(text, p)
            || (prefixed_mode && cur.has_prefix)
            || (cur.in_traceback && looks_like_exception_summary(text))
    }

    fn flush(&mut self) -> Result<()> {
        let Some(cur) = self.active.take() else {
            return Ok(());
        };
        let len = u32::try_from(cur.end - cur.start).map_err(|_| {
            CoreError::Unsupported(format!("entry at byte {} is longer than 4 GiB", cur.start))
        })?;
        self.emit(cur, len);
        Ok(())
    }

    fn emit(&mut self, mut cur: ActiveEntry, len: u32) {
        let b = &mut self.batch;
        let module = cur.module.take().map(|m| {
            let s = b.text.len();
            b.text.push_str(&m);
            (s, b.text.len())
        });
        let s = b.text.len();
        b.text.push_str(&cur.msg);
        b.items.push(Item {
            offset: (cur.start, len),
            line_no: cur.line_no,
            ts: cur.ts,
            module,
            msg: (s, b.text.len()),
        });
    }

    fn take_active(&mut self) -> Option<ActiveEntry> {
        self.active.take()
    }

    fn restore_active(&mut self, entry: ActiveEntry) {
        debug_assert!(self.active.is_none());
        self.active = Some(entry);
    }

    /// A full batch, if one is ready.
    fn take_full(&mut self) -> Option<Batch> {
        (self.batch.items.len() >= BATCH_ENTRIES).then(|| std::mem::take(&mut self.batch))
    }

    /// Flush the last entry and return the remaining batch.
    fn finish(&mut self) -> Batch {
        // flush() only fails on oversized entries, which push_line already
        // surfaced for every earlier entry; the last one is checked here too.
        if let Some(cur) = self.active.take() {
            let len = u32::try_from(cur.end - cur.start).unwrap_or(u32::MAX);
            self.emit(cur, len);
        }
        std::mem::take(&mut self.batch)
    }
}

/// Max positions stored per template in `template_index` when `low_memory` is enabled.
pub const LOW_MEM_TEMPLATE_CAP: usize = 32;

/// Assigns templates to entries in file order and builds the index arrays.
struct Recorder<'a> {
    file_idx: usize,
    low_memory: bool,
    assigner: &'a mut dyn TemplateAssigner,
    entry_offsets: Vec<(u64, u32)>,
    entry_raw_line_no: Vec<u32>,
    entry_timestamps: Timestamps,
    entry_templates: Vec<u32>,
    entry_modules: Tags,
    /// template id -> entries while building: dense by id (template ids
    /// are small and contiguous), with a map for any outlier id.
    dense_index: Vec<Vec<u32>>,
    template_index: HashMap<u32, Vec<u32>>,
}

impl<'a> Recorder<'a> {
    fn new(opts: &IndexOptions, assigner: &'a mut dyn TemplateAssigner) -> Self {
        Self {
            file_idx: opts.file_idx,
            low_memory: opts.low_memory,
            assigner,
            entry_offsets: Vec::new(),
            entry_raw_line_no: Vec::new(),
            entry_timestamps: Timestamps::default(),
            entry_templates: Vec::new(),
            entry_modules: Tags::default(),
            dense_index: Vec::new(),
            template_index: HashMap::new(),
        }
    }

    fn consume(&mut self, b: &Batch, prep: Option<&PreparedBatch>, line_no_offset: usize) {
        for (i, it) in b.items.iter().enumerate() {
            let t = match (prep, self.assigner.as_drain()) {
                (Some(p), Some(d)) => d.commit(self.file_idx, p, i),
                _ => self
                    .assigner
                    .assign(self.file_idx, &b.text[it.msg.0..it.msg.1]),
            };
            let idx = entry_u32(self.entry_offsets.len());
            self.entry_offsets.push(it.offset);
            self.entry_raw_line_no
                .push(entry_u32(it.line_no + line_no_offset));
            self.entry_timestamps.push(it.ts);
            self.entry_templates.push(t);
            self.entry_modules
                .push(it.module.map(|(s, e)| &b.text[s..e]));
            match self.dense_index.get_mut(t as usize) {
                Some(v) => {
                    if !self.low_memory || v.len() < LOW_MEM_TEMPLATE_CAP {
                        v.push(idx);
                    }
                }
                None if t < DENSE_TEMPLATE_IDS => {
                    self.dense_index.resize_with(t as usize + 1, Vec::new);
                    self.dense_index[t as usize].push(idx);
                }
                None => {
                    let v = self.template_index.entry(t).or_default();
                    if !self.low_memory || v.len() < LOW_MEM_TEMPLATE_CAP {
                        v.push(idx);
                    }
                }
            }
        }
    }

    fn finish(
        mut self,
        path: String,
        size_bytes: u64,
        total_raw_lines: usize,
        source: LogSource,
    ) -> IndexedLogFile {
        let first = self.entry_timestamps.iter().flatten().next();
        let last = self.entry_timestamps.iter().rev().flatten().next();
        // Vec growth leaves up to half of each array unused.
        self.entry_offsets.shrink_to_fit();
        self.entry_raw_line_no.shrink_to_fit();
        self.entry_timestamps.shrink_to_fit();
        self.entry_templates.shrink_to_fit();
        self.entry_modules.shrink_to_fit();
        for (t, v) in (0u32..).zip(std::mem::take(&mut self.dense_index)) {
            if !v.is_empty() {
                self.template_index.insert(t, v);
            }
        }
        for v in self.template_index.values_mut() {
            v.shrink_to_fit();
        }
        IndexedLogFile {
            meta: FileIndexMeta {
                path,
                size_bytes,
                total_entries: self.entry_offsets.len(),
                total_raw_lines,
                start_timestamp_ms: first,
                end_timestamp_ms: last,
                container_kind: "memory".to_owned(),
                members: Vec::<BundleMember>::new(),
                low_memory: self.low_memory,
                skipped_members: Vec::new(),
                bugreport: None,
            },
            source,
            entry_offsets: self.entry_offsets,
            entry_raw_line_no: self.entry_raw_line_no,
            entry_timestamps: self.entry_timestamps,
            entry_templates: self.entry_templates,
            entry_modules: self.entry_modules,
            template_index: self.template_index,
        }
    }
}

enum RawChunkBytes {
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>, usize, usize),
}

impl RawChunkBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            RawChunkBytes::Owned(v) => v,
            RawChunkBytes::Shared(arc, s, e) => &arc[*s..*e],
        }
    }
}

struct RawChunk {
    seq: usize,
    base_offset: u64,
    bytes: RawChunkBytes,
}

struct PreParsedLine {
    offset: u64,
    content_len: u64,
    rel_line: usize,
    text: String,
    prefix: ParsedPrefix,
}

struct ParsedChunk {
    seq: usize,
    raw_bytes: usize,
    raw_lines: usize,
    head_lines: Vec<PreParsedLine>,
    batch: Batch,
    prepared: Option<PreparedBatch>,
    tail: Option<ActiveEntry>,
}

/// Parse one line-aligned raw chunk on a worker thread.
///
/// Any leading lines before the first guaranteed-fresh entry (on `seq > 0`) are
/// cleaned & prefix-parsed into `head_lines` so the calling-thread stitcher can
/// merge them sequentially with the previous chunk's `tail`. All complete
/// middle entries are merged and Drain-prepared in parallel.
fn parse_chunk(
    chunk: RawChunk,
    opts: &IndexOptions,
    prefixed_mode: bool,
    drain_depth: Option<usize>,
    boundaries: &[u64],
) -> Result<ParsedChunk> {
    let slice = chunk.bytes.as_slice();
    let mut sp = Splitter::new(opts);
    sp.prefixed_mode = prefixed_mode;
    let mut scratch = Vec::new();
    let mut head_lines = Vec::new();
    let mut started_local = chunk.seq == 0;
    let mut rel_line = 0usize;
    let mut start = 0usize;

    let mut handle_line = |line_start: usize, raw: &[u8]| -> Result<()> {
        let content_len = raw.strip_suffix(b"\r").unwrap_or(raw).len() as u64;
        let offset = chunk.base_offset + line_start as u64;
        let is_boundary = !boundaries.is_empty() && boundaries.binary_search(&offset).is_ok();
        let text = clean_line(raw, &mut scratch);
        let p = parse_line_prefix(&text);
        if is_boundary {
            if started_local {
                sp.flush()?;
            }
            started_local = true;
            sp.push_parsed_line(offset, content_len, rel_line, &text, p)?;
        } else if !started_local && !guaranteed_fresh_entry(&text, &p, prefixed_mode) {
            head_lines.push(PreParsedLine {
                offset,
                content_len,
                rel_line,
                text: text.into_owned(),
                prefix: p,
            });
        } else {
            started_local = true;
            sp.push_parsed_line(offset, content_len, rel_line, &text, p)?;
        }
        rel_line += 1;
        Ok(())
    };

    for nl in memchr::memchr_iter(b'\n', slice) {
        handle_line(start, &slice[start..nl])?;
        start = nl + 1;
    }
    if start < slice.len() {
        handle_line(start, &slice[start..])?;
    }

    let tail = sp.take_active();
    let batch = std::mem::take(&mut sp.batch);
    let prepared = drain_depth.map(|depth| {
        let mut p = PreparedBatch::default();
        for it in &batch.items {
            p.push(depth, &batch.text[it.msg.0..it.msg.1]);
        }
        p
    });

    Ok(ParsedChunk {
        seq: chunk.seq,
        raw_bytes: slice.len(),
        raw_lines: rel_line,
        head_lines,
        batch,
        prepared,
        tail,
    })
}

fn run_parallel_chunks<F>(
    opts: &IndexOptions,
    rec: &mut Recorder<'_>,
    prefixed_mode: bool,
    boundaries: &[u64],
    produce: F,
) -> Result<(u64, usize)>
where
    F: FnOnce(&mut dyn FnMut(RawChunk) -> bool) -> Result<u64> + Send,
{
    let depth = rec.assigner.as_drain().map(|d| d.config.depth);
    let mut workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .saturating_sub(2)
        .clamp(1, 6);
    if opts.low_memory {
        workers = workers.min(2);
    }

    std::thread::scope(|sc| {
        let (done_tx, done_rx) =
            std::sync::mpsc::sync_channel::<Result<ParsedChunk>>(if opts.low_memory {
                2
            } else {
                workers + 2
            });
        let (work_tx, work_rx) = std::sync::mpsc::sync_channel::<RawChunk>(workers);
        let work_rx = Arc::new(std::sync::Mutex::new(work_rx));

        for _ in 0..workers {
            let (done_tx, work_rx) = (done_tx.clone(), work_rx.clone());
            sc.spawn(move || {
                loop {
                    let job = work_rx.lock().map_or(None, |r| r.recv().ok());
                    let Some(chunk) = job else { break };
                    let res = parse_chunk(chunk, opts, prefixed_mode, depth, boundaries);
                    if done_tx.send(res).is_err() {
                        break;
                    }
                }
            });
        }
        drop(done_tx);

        let reader = sc.spawn(move || {
            let mut send = |c: RawChunk| work_tx.send(c).is_ok();
            produce(&mut send)
        });

        let mut stitch = Splitter::new(opts);
        stitch.prefixed_mode = prefixed_mode;
        let mut base_line_no = 0usize;
        let mut pending: std::collections::BTreeMap<usize, ParsedChunk> =
            std::collections::BTreeMap::new();
        let mut next = 0usize;
        let mut first_err: Option<CoreError> = None;

        for item in done_rx {
            match item {
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Ok(chunk) => {
                    pending.insert(chunk.seq, chunk);
                    while let Some(c) = pending.remove(&next) {
                        next += 1;
                        if first_err.is_some() {
                            continue;
                        }
                        for hl in c.head_lines {
                            if let Err(e) = stitch.push_parsed_line(
                                hl.offset,
                                hl.content_len,
                                base_line_no + hl.rel_line + 1,
                                &hl.text,
                                hl.prefix,
                            ) {
                                first_err = Some(e);
                                break;
                            }
                        }
                        if first_err.is_some() {
                            continue;
                        }
                        if let Some(mut tail) = c.tail {
                            if let Err(e) = stitch.flush() {
                                first_err = Some(e);
                                continue;
                            }
                            if !stitch.batch.items.is_empty() {
                                rec.consume(&stitch.batch, None, 0);
                                stitch.batch = Batch::default();
                            }
                            if !c.batch.items.is_empty() {
                                rec.consume(&c.batch, c.prepared.as_ref(), base_line_no + 1);
                            }
                            tail.line_no += base_line_no + 1;
                            stitch.restore_active(tail);
                        } else if !stitch.batch.items.is_empty() {
                            rec.consume(&stitch.batch, None, 0);
                            stitch.batch = Batch::default();
                        }
                        base_line_no += c.raw_lines;
                        report(&opts.progress, c.raw_bytes);
                    }
                }
            }
        }

        let total_bytes = reader
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))?;
        if let Some(e) = first_err {
            return Err(e);
        }
        let last = stitch.finish();
        if !last.items.is_empty() {
            rec.consume(&last, None, 0);
        }
        Ok((total_bytes, base_line_no))
    })
}

#[allow(clippy::too_many_arguments)]
fn index_file_parallel(
    opts: &IndexOptions,
    rec: &mut Recorder<'_>,
    mut f: File,
    mut buf: Vec<u8>,
    mut filled: usize,
    mut eof: bool,
    prefixed_mode: bool,
    boundaries: &[u64],
) -> Result<(u64, usize)> {
    run_parallel_chunks(opts, rec, prefixed_mode, boundaries, |emit| {
        let mut seq = 0usize;
        let mut base: u64 = 0;
        loop {
            if eof {
                if filled > 0 {
                    let tail = buf[..filled].to_vec();
                    let _ = emit(RawChunk {
                        seq,
                        base_offset: base,
                        bytes: RawChunkBytes::Owned(tail),
                    });
                    base += filled as u64;
                }
                break;
            }
            if let Some(last_nl) = memchr::memrchr(b'\n', &buf[..filled]) {
                let split = last_nl + 1;
                let chunk = buf[..split].to_vec();
                if !emit(RawChunk {
                    seq,
                    base_offset: base,
                    bytes: RawChunkBytes::Owned(chunk),
                }) {
                    break;
                }
                seq += 1;
                buf.copy_within(split..filled, 0);
                base += split as u64;
                filled -= split;
            } else {
                buf.resize(buf.len() * 2, 0);
            }
            let n = read_full(&mut f, &mut buf[filled..])?;
            eof = filled + n < buf.len();
            filled += n;
        }
        Ok(base)
    })
}

fn index_memory_parallel(
    opts: &IndexOptions,
    rec: &mut Recorder<'_>,
    bytes: &Arc<Vec<u8>>,
    prefixed_mode: bool,
    chunk_size: usize,
    boundaries: &[u64],
) -> Result<(u64, usize)> {
    let total = bytes.len();
    run_parallel_chunks(opts, rec, prefixed_mode, boundaries, |emit| {
        let mut seq = 0usize;
        let mut start = 0usize;
        while start < total {
            let target = (start + chunk_size).min(total);
            let end = if target == total {
                total
            } else if let Some(nl) = memchr::memchr(b'\n', &bytes[target..]) {
                target + nl + 1
            } else {
                total
            };
            if !emit(RawChunk {
                seq,
                base_offset: start as u64,
                bytes: RawChunkBytes::Shared(Arc::clone(bytes), start, end),
            }) {
                break;
            }
            seq += 1;
            start = end;
        }
        Ok(total as u64)
    })
}

#[cfg(test)]
fn index_bytes_with_chunk_size(
    name: &str,
    bytes: Arc<Vec<u8>>,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
    chunk_size: usize,
) -> Result<IndexedLogFile> {
    let mut rec = Recorder::new(opts, assigner);
    let prefixed_mode = detect_prefixed(&bytes[..bytes.len().min(SAMPLE_BYTES)]);
    let (size, lines) =
        index_memory_parallel(opts, &mut rec, &bytes, prefixed_mode, chunk_size, &[])?;
    Ok(rec.finish(name.to_owned(), size, lines, LogSource::Memory(bytes)))
}

/// Template ids below this are indexed densely while building.
const DENSE_TEMPLATE_IDS: u32 = 1 << 20;

/// Entry indices and line numbers are stored as `u32` to halve the index.
fn entry_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Raw bytes of entries `first..last` (one contiguous read).
fn read_span(file: &IndexedLogFile, first: usize, last: usize) -> Result<(u64, Vec<u8>)> {
    if first >= last || last > file.entry_offsets.len() {
        return Err(CoreError::InvalidArgument(format!(
            "entry range {first}..{last} out of 0..{}",
            file.entry_offsets.len()
        )));
    }
    let start = file.entry_offsets[first].0;
    let (lo, ll) = file.entry_offsets[last - 1];
    let end = lo + ll as u64;
    match &file.source {
        LogSource::Memory(bytes) => {
            let s = usize::try_from(start)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            let e = usize::try_from(end).unwrap_or(usize::MAX).min(bytes.len());
            Ok((start, bytes[s..e].to_vec()))
        }
        LogSource::File(_) | LogSource::Spool(_) => {
            let path = file.source.disk_path().expect("disk path");
            let mut f = File::open(path)?;
            f.seek(SeekFrom::Start(start))?;
            let mut buf = vec![0u8; (end - start) as usize];
            let n = read_full(&mut f, &mut buf)?;
            buf.truncate(n);
            Ok((start, buf))
        }
    }
}

fn entry_slice(span: &[u8], span_start: u64, off: (u64, u32)) -> &[u8] {
    let s = ((off.0 - span_start) as usize).min(span.len());
    let e = (s + off.1 as usize).min(span.len());
    &span[s..e]
}

fn render_text(raw: &[u8]) -> String {
    let mut scratch = Vec::new();
    let mut out = String::with_capacity(raw.len());
    for (i, line) in raw.split(|&c| c == b'\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&clean_line(line, &mut scratch));
    }
    out
}

fn render_message(raw: &[u8]) -> String {
    let mut scratch = Vec::new();
    let mut out = String::with_capacity(raw.len());
    for (i, line) in raw.split(|&c| c == b'\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let text = clean_line(line, &mut scratch);
        let p = parse_line_prefix(&text);
        out.push_str(message_part(&text, &p));
    }
    out
}

/// Text of one entry (all its lines, ANSI stripped, lossy UTF-8).
pub fn read_entry_text(file: &IndexedLogFile, entry: usize) -> Result<String> {
    let (s, span) = read_span(file, entry, entry + 1)?;
    Ok(render_text(entry_slice(
        &span,
        s,
        file.entry_offsets[entry],
    )))
}

/// Message part of one entry (prefix removed), as passed to the assigner.
pub fn read_entry_message(file: &IndexedLogFile, entry: usize) -> Result<String> {
    let (s, span) = read_span(file, entry, entry + 1)?;
    Ok(render_message(entry_slice(
        &span,
        s,
        file.entry_offsets[entry],
    )))
}

/// Bytes read ahead per disk read by [`EntryReader`]: large enough that a
/// scan over scattered entries reads the file nearly sequentially (a USB
/// hard disk seeks in ~10 ms).
const READER_WINDOW: usize = 4 << 20;

/// Reads the text of many entries of one file, in any order but fastest in
/// ascending order: one open file handle, and each disk read takes a 4 MiB
/// window that serves the following entries too. Same text as
/// [`read_entry_text`]; for loops over thousands of scattered entries, where
/// one open + read per entry dominates (and on a slow disk takes minutes).
pub struct EntryReader<'a> {
    file: &'a IndexedLogFile,
    handle: Option<File>,
    buf: Vec<u8>,
    win_start: u64,
}

impl<'a> EntryReader<'a> {
    pub fn new(file: &'a IndexedLogFile) -> Self {
        Self {
            file,
            handle: None,
            buf: Vec::new(),
            win_start: 0,
        }
    }

    /// Text of one entry (all its lines, ANSI stripped, lossy UTF-8).
    pub fn text(&mut self, entry: usize) -> Result<String> {
        let file = self.file;
        let Some(&(start, len)) = file.entry_offsets.get(entry) else {
            return Err(CoreError::InvalidArgument(format!(
                "entry range {entry}..{} out of 0..{}",
                entry + 1,
                file.entry_offsets.len()
            )));
        };
        let end = start + len as u64;
        if let LogSource::Memory(bytes) = &file.source {
            return Ok(render_text(entry_slice(bytes, 0, (start, len))));
        }
        let win_end = self.win_start + self.buf.len() as u64;
        if self.buf.is_empty() || start < self.win_start || end > win_end {
            if self.handle.is_none() {
                let path = file.source.disk_path().expect("disk path");
                self.handle = Some(File::open(path)?);
            }
            let f = self.handle.as_mut().expect("opened above");
            f.seek(SeekFrom::Start(start))?;
            self.buf.resize((len as usize).max(READER_WINDOW), 0);
            let n = read_full(f, &mut self.buf)?;
            self.buf.truncate(n);
            self.win_start = start;
        }
        Ok(render_text(entry_slice(
            &self.buf,
            self.win_start,
            (start, len),
        )))
    }
}

/// Texts of entries `start..end` with a single read; for paging callers.
pub fn read_entry_texts(file: &IndexedLogFile, start: usize, end: usize) -> Result<Vec<String>> {
    let (s, span) = read_span(file, start, end)?;
    Ok(file.entry_offsets[start..end]
        .iter()
        .map(|&off| render_text(entry_slice(&span, s, off)))
        .collect())
}

/// Convenience for callers that need the raw source.
pub fn source_of(file: &IndexedLogFile) -> &LogSource {
    &file.source
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::ExactAssigner;

    fn idx(text: &str) -> IndexedLogFile {
        let mut a = ExactAssigner::default();
        index_bytes(
            "t",
            text.as_bytes().to_vec(),
            &IndexOptions::default(),
            &mut a,
        )
        .unwrap()
    }

    fn messages(f: &IndexedLogFile) -> Vec<String> {
        (0..f.meta.total_entries)
            .map(|i| read_entry_message(f, i).unwrap())
            .collect()
    }

    #[test]
    fn strip_ansi_sequences() {
        let mut out = Vec::new();
        strip_ansi(b"\x1b[31;1mred\x1b[0m \x1b]0;title\x07ok\x1b(B!", &mut out);
        assert_eq!(out, b"red ok!");
    }

    #[test]
    fn detect_kinds() {
        assert_eq!(detect_kind(&[0x1f, 0x8b, 8, 0]), Kind::Gzip);
        assert_eq!(detect_kind(b"PK\x03\x04"), Kind::Zip);
        assert_eq!(detect_kind(b"2024"), Kind::Plain);
        assert_eq!(detect_kind(b""), Kind::Plain);
    }

    #[test]
    fn java_stack_merged_in_prefixed_file() {
        let f = idx("2024-12-05 10:00:00.000 INFO start\n\
             2024-12-05 10:00:01.000 ERROR [main] crash\n\
             java.lang.IllegalStateException: boom\n\
             \tat a.B.c(B.java:1)\n\
             Caused by: java.io.IOException: x\n\
             \t... 3 more\n\
             2024-12-05 10:00:02.000 INFO done\n");
        assert_eq!(f.meta.total_entries, 3);
        assert_eq!(f.meta.total_raw_lines, 7);
        assert_eq!(f.entry_raw_line_no, vec![1, 2, 7]);
        assert_eq!(f.entry_modules.get(1), Some("main"));
        let m = messages(&f);
        assert!(m[1].starts_with("crash\njava.lang.IllegalStateException: boom\n\tat a.B.c"));
        assert!(m[1].ends_with("\t... 3 more"));
        assert!(read_entry_text(&f, 1).unwrap().ends_with("\t... 3 more"));
    }

    #[test]
    fn python_traceback_in_plain_file() {
        let f = idx("starting\n\
             Traceback (most recent call last):\n  File \"a.py\", line 1, in <module>\n    x()\n\
             ValueError: bad\n\
             next line\n");
        let m = messages(&f);
        assert_eq!(m.len(), 2, "{m:?}");
        assert!(m[0].ends_with("ValueError: bad"));
        assert_eq!(m[1], "next line");
    }

    #[test]
    fn logcat_frames_merge_only_within_same_thread() {
        let f = idx(
            "12-05 10:00:00.000  10  10 E AndroidRuntime: java.lang.NullPointerException\n\
             12-05 10:00:00.000  10  10 E AndroidRuntime: \tat a.B.c(B.java:1)\n\
             12-05 10:00:00.000  20  20 E Other: \tat x.Y.z(Y.java:2)\n\
             12-05 10:00:00.001  10  10 I Foo: bar\n",
        );
        assert_eq!(f.meta.total_entries, 3);
        let m = messages(&f);
        assert_eq!(m[0], "java.lang.NullPointerException\n\tat a.B.c(B.java:1)");
        assert_eq!(f.entry_modules.get(0), Some("AndroidRuntime"));
    }

    #[test]
    fn unprefixed_file_keeps_lines_separate() {
        let f = idx("alpha\nbeta\n  indented\ngamma");
        assert_eq!(messages(&f), vec!["alpha", "beta\n  indented", "gamma"]);
        assert!(f.entry_timestamps.iter().all(|t| t.is_none()));
    }

    #[test]
    fn max_lines_per_entry_caps_merging() {
        let mut text = String::from("2024-12-05 10:00:00 head\n");
        for _ in 0..5 {
            text.push_str("  more\n");
        }
        let mut a = ExactAssigner::default();
        let opts = IndexOptions {
            file_idx: 3,
            max_lines_per_entry: 2,
            ..Default::default()
        };
        let f = index_bytes("t", text.into_bytes(), &opts, &mut a).unwrap();
        // 6 lines; head + at most 2 continuation lines per entry.
        assert_eq!(f.entry_raw_line_no, vec![1, 4]);
    }

    #[test]
    fn assigner_sees_the_same_message() {
        struct Rec(Vec<(usize, String)>);
        impl TemplateAssigner for Rec {
            fn assign(&mut self, file_idx: usize, message: &str) -> u32 {
                self.0.push((file_idx, message.to_owned()));
                self.0.len() as u32 - 1
            }
        }
        let mut r = Rec(Vec::new());
        let opts = IndexOptions {
            file_idx: 7,
            ..Default::default()
        };
        let text = "\x1b[32m2024-12-05 10:00:00.000 INFO\x1b[0m hi\r\n  cont\r\nW/T( 1): x\n";
        let f = index_bytes("t", text.as_bytes().to_vec(), &opts, &mut r).unwrap();
        assert_eq!(r.0[0], (7, "hi\n  cont".to_owned()));
        assert_eq!(r.0.len(), f.meta.total_entries);
        for (i, (_, msg)) in r.0.iter().enumerate() {
            assert_eq!(&read_entry_message(&f, i).unwrap(), msg);
        }
        assert_eq!(
            read_entry_text(&f, 0).unwrap(),
            "2024-12-05 10:00:00.000 INFO hi\n  cont"
        );
    }

    #[test]
    fn out_of_range_entry_is_an_error() {
        let f = idx("a\n");
        assert!(read_entry_text(&f, 1).is_err());
        assert!(read_entry_texts(&f, 0, 2).is_err());
        assert_eq!(read_entry_texts(&f, 0, 1).unwrap(), vec!["a"]);
    }

    #[test]
    fn detect_prefixed_threshold() {
        assert!(detect_prefixed(
            b"2024-12-05 10:00:00 a\nfree\n2024-12-05 10:00:01 b\n"
        ));
        assert!(!detect_prefixed(b"a\nb\nc\nd\n2024-12-05 10:00:00 x\n"));
        assert!(!detect_prefixed(b""));
    }

    fn assert_indexes_identical(a: &IndexedLogFile, b: &IndexedLogFile) {
        assert_eq!(a.meta.size_bytes, b.meta.size_bytes);
        assert_eq!(a.meta.total_entries, b.meta.total_entries);
        assert_eq!(a.meta.total_raw_lines, b.meta.total_raw_lines);
        assert_eq!(a.meta.start_timestamp_ms, b.meta.start_timestamp_ms);
        assert_eq!(a.meta.end_timestamp_ms, b.meta.end_timestamp_ms);
        assert_eq!(a.entry_offsets, b.entry_offsets);
        assert_eq!(a.entry_raw_line_no, b.entry_raw_line_no);
        let ta: Vec<_> = a.entry_timestamps.iter().collect();
        let tb: Vec<_> = b.entry_timestamps.iter().collect();
        assert_eq!(ta, tb);
        assert_eq!(a.entry_templates, b.entry_templates);
        let ma: Vec<_> = a.entry_modules.iter().collect();
        let mb: Vec<_> = b.entry_modules.iter().collect();
        assert_eq!(ma, mb);
        assert_eq!(a.template_index, b.template_index);
    }

    fn index_seq_test(
        bytes: &[u8],
        opts: &IndexOptions,
        assigner: &mut dyn TemplateAssigner,
    ) -> IndexedLogFile {
        let mut rec = Recorder::new(opts, assigner);
        let (size, lines) = index_slice_sequential(opts, &mut rec, bytes).unwrap();
        rec.finish(
            "t".into(),
            size,
            lines,
            LogSource::Memory(Arc::new(bytes.to_vec())),
        )
    }

    #[test]
    fn parallel_chunking_matches_sequential_exact_and_drain() {
        // Adversarial mix: logcat same/different PIDs, Java & Python tracebacks,
        // unprefixed continuation blocks in prefixed mode, CRLF, ANSI, invalid
        // UTF-8, long single line, and no trailing newline.
        let mut mixed = Vec::new();
        for round in 0..8 {
            mixed.extend_from_slice(
                format!(
                    "\x1b[32m12-05 10:00:0{round}.100  10  10 E Runtime: java.lang.IllegalStateException: round {round}\r\n\
                     12-05 10:00:0{round}.100  10  10 E Runtime: \tat a.B.c(B.java:1)\r\n\
                     12-05 10:00:0{round}.100  20  20 E Other: \tat x.Y.z(Y.java:2)\r\n\
                     12-05 10:00:0{round}.200  10  10 I Foo: ok cafe\n\
                     unprefixed continuation line A\n\
                     unprefixed continuation line B\n"
                )
                .as_bytes(),
            );
            mixed.extend_from_slice(b"12-05 10:00:00.300  10  10 I Raw: caf\xe9 \xff\xfe\n");
        }
        mixed.extend_from_slice(b"12-05 10:00:09.000  10  10 I Long: ");
        mixed.extend_from_slice(&vec![b'z'; 600]);
        mixed.extend_from_slice(b"\n12-05 10:00:09.500  10  10 I Tail: no_newline_at_eof");

        let unprefixed_py = b"header line 1\n\
            Traceback (most recent call last):\n\
              File \"a.py\", line 10, in <module>\n\
                run()\n\
              File \"b.py\", line 20, in run\n\
                fail()\n\
            ValueError: something broke\n\
            normal line after\n\
              indented continuation\n\
            final line\n"
            .repeat(6);

        for data in [mixed, unprefixed_py] {
            let shared = Arc::new(data);
            for max_lines in [200, 2] {
                let opts = IndexOptions {
                    file_idx: 1,
                    max_lines_per_entry: max_lines,
                    progress: None,
                    low_memory: false,
                };
                for chunk_size in [37usize, 128, 512, 4096] {
                    let mut seq_exact = ExactAssigner::default();
                    let mut par_exact = ExactAssigner::default();
                    let a = index_seq_test(&shared, &opts, &mut seq_exact);
                    let b = index_bytes_with_chunk_size(
                        "t",
                        Arc::clone(&shared),
                        &opts,
                        &mut par_exact,
                        chunk_size,
                    )
                    .unwrap();
                    assert_indexes_identical(&a, &b);

                    let mut seq_drain =
                        crate::drain::Drain::new(crate::drain::DrainConfig::default());
                    let mut par_drain =
                        crate::drain::Drain::new(crate::drain::DrainConfig::default());
                    let da = index_seq_test(&shared, &opts, &mut seq_drain);
                    let db = index_bytes_with_chunk_size(
                        "t",
                        Arc::clone(&shared),
                        &opts,
                        &mut par_drain,
                        chunk_size,
                    )
                    .unwrap();
                    assert_indexes_identical(&da, &db);
                }
            }
        }
    }

    #[test]
    fn xml_multiline_blocks_merge_into_single_entry() {
        let text = "\
2026-12-07T10:00:00Z INFO [soap] <Envelope>
  <Body>
    <OrderId>42</OrderId>
  </Body>
</Envelope>
2026-12-07T10:00:01Z INFO [soap] done
";
        let mut dr = crate::drain::Drain::new(crate::drain::DrainConfig::default());
        let f = index_bytes(
            "soap.log",
            text.as_bytes().to_vec(),
            &IndexOptions::default(),
            &mut dr,
        )
        .unwrap();
        assert_eq!(f.meta.total_entries, 2);
        let first = read_entry_text(&f, 0).unwrap();
        assert!(first.contains("<OrderId>42</OrderId>"));
        assert!(first.contains("</Envelope>"));
    }

    #[test]
    fn low_memory_caps_template_index() {
        let mut text = String::new();
        for i in 0..100 {
            text.push_str(&format!("2026-12-07T10:00:00Z INFO tick n={i}\n"));
        }
        let mut dr = crate::drain::Drain::new(crate::drain::DrainConfig::default());
        let opts = IndexOptions {
            low_memory: true,
            ..IndexOptions::default()
        };
        let f = index_bytes("big.log", text.into_bytes(), &opts, &mut dr).unwrap();
        assert!(f.meta.low_memory);
        assert_eq!(f.meta.total_entries, 100);
        let tid = f.entry_templates[0];
        assert_eq!(f.template_index[&tid].len(), LOW_MEM_TEMPLATE_CAP);
    }

    #[test]
    fn utf8_bom_on_line1_still_parses_timestamp() {
        let raw =
            b"\xef\xbb\xbf2026-12-07T10:00:00Z INFO started\n2026-12-07T10:00:05Z INFO done\n";
        let mut dr = crate::drain::Drain::new(crate::drain::DrainConfig::default());
        let f = index_bytes("bom.log", raw.to_vec(), &IndexOptions::default(), &mut dr).unwrap();
        assert_eq!(f.meta.total_entries, 2);
        assert!(f.entry_timestamps.get(0).is_some());
        assert_eq!(
            f.entry_timestamps.get(1).unwrap() - f.entry_timestamps.get(0).unwrap(),
            5_000
        );
    }
}
