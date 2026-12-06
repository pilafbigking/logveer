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

use crate::drain::PreparedBatch;
use crate::error::CoreError;
use crate::models::{FileIndexMeta, IndexedLogFile, LogSource, Tags, Timestamps};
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
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            file_idx: 0,
            max_lines_per_entry: 200,
            progress: None,
        }
    }
}

/// Read buffer for plain files.
const CHUNK: usize = 4 << 20;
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

/// Index a file on disk. Detects `.gz` / `.zip` by magic bytes, not extension.
/// For a `.zip` with several members, index the largest text member.
///
/// `meta.size_bytes` is the size of the indexed bytes (decompressed size for
/// compressed inputs).
pub fn index_path(
    path: &Path,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    let mut f = File::open(path)?;
    let mut head = [0u8; 4];
    let n = read_full(&mut f, &mut head)?;
    let name = path.display().to_string();
    match detect_kind(&head[..n]) {
        Kind::Plain => {
            f.seek(SeekFrom::Start(0))?;
            let mut rec = Recorder::new(opts, assigner);
            let (size, lines) =
                pipeline(opts, &mut rec, |sp, emit| stream_reader(&mut f, sp, emit))?;
            Ok(rec.finish(name, size, lines, LogSource::File(path.to_path_buf())))
        }
        Kind::Gzip => {
            f.seek(SeekFrom::Start(0))?;
            let bytes = gunzip(std::io::BufReader::new(f))?;
            index_memory(name, Arc::new(bytes), opts, assigner)
        }
        Kind::Zip => {
            f.seek(SeekFrom::Start(0))?;
            let bytes = unzip_largest_text(std::io::BufReader::new(f))?;
            index_memory(name, Arc::new(bytes), opts, assigner)
        }
    }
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
    let (size, lines) = pipeline(opts, &mut rec, |sp, emit| {
        sp.prefixed_mode = detect_prefixed(&bytes[..bytes.len().min(SAMPLE_BYTES)]);
        let mut start = 0usize;
        let mut reported = 0usize;
        for nl in memchr::memchr_iter(b'\n', &bytes) {
            sp.push_line(start as u64, &bytes[start..nl])?;
            start = nl + 1;
            if let Some(b) = sp.take_full() {
                emit(b);
                report(&opts.progress, start - reported);
                reported = start;
            }
        }
        if start < bytes.len() {
            sp.push_line(start as u64, &bytes[start..])?;
        }
        report(&opts.progress, bytes.len() - reported);
        Ok(bytes.len() as u64)
    })?;
    Ok(rec.finish(name, size, lines, LogSource::Memory(bytes)))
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

/// Feed every line of `r` to the splitter using a reusable chunk buffer,
/// handing on full batches. Returns the total number of bytes read.
fn stream_reader(
    r: &mut impl Read,
    builder: &mut Splitter<'_>,
    emit: &mut dyn FnMut(Batch),
) -> Result<u64> {
    let mut buf = vec![0u8; CHUNK];
    let mut filled = read_full(r, &mut buf)?;
    let progress = builder.opts.progress.clone();
    builder.prefixed_mode = detect_prefixed(&buf[..filled.min(SAMPLE_BYTES)]);
    let mut base: u64 = 0; // file offset of buf[0]
    let mut start = 0usize; // first unconsumed byte in buf
    let mut eof = filled < buf.len();
    loop {
        // `nl` is relative to the slice start, which must stay fixed while
        // `start` advances line by line.
        let slice_start = start;
        for nl in memchr::memchr_iter(b'\n', &buf[slice_start..filled]) {
            let end = slice_start + nl;
            builder.push_line(base + start as u64, &buf[start..end])?;
            start = end + 1;
            if let Some(b) = builder.take_full() {
                emit(b);
            }
        }
        if eof {
            break;
        }
        report(&progress, start);
        // Move the partial last line to the front; grow for very long lines.
        if start == 0 {
            buf.resize(buf.len() * 2, 0);
        } else {
            buf.copy_within(start..filled, 0);
            base += start as u64;
            filled -= start;
            start = 0;
        }
        let n = read_full(r, &mut buf[filled..])?;
        eof = filled + n < buf.len();
        filled += n;
    }
    if start < filled {
        builder.push_line(base + start as u64, &buf[start..filled])?;
    }
    report(&progress, filled);
    Ok(base + filled as u64)
}

fn gunzip(r: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(r)
        .read_to_end(&mut out)
        .map_err(|e| CoreError::Archive(format!("gzip: {e}")))?;
    Ok(out)
}

/// Heuristic: a member is text when its first 8 KiB has no NUL byte.
fn looks_text(head: &[u8]) -> bool {
    memchr::memchr(0, head).is_none()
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

/// Remove the trailing `\r`, strip ANSI sequences and decode lossily.
pub(crate) fn clean_line<'a>(raw: &'a [u8], scratch: &'a mut Vec<u8>) -> Cow<'a, str> {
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

/// Lines in, entries out: merges continuation lines into entries and hands
/// them on in batches. Runs on its own thread for plain files so reading
/// and parsing overlap with template assignment (`Recorder`).
struct Splitter<'a> {
    opts: &'a IndexOptions,
    prefixed_mode: bool,
    total_raw_lines: usize,
    batch: Batch,

    // Entry being built.
    active: bool,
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
    msg: String,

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

/// Entries per batch handed from the splitter thread to the recorder.
const BATCH_ENTRIES: usize = 4096;

impl<'a> Splitter<'a> {
    fn new(opts: &'a IndexOptions) -> Self {
        Self {
            opts,
            prefixed_mode: false,
            total_raw_lines: 0,
            batch: Batch::default(),
            active: false,
            start: 0,
            end: 0,
            line_no: 0,
            lines: 0,
            ts: None,
            module: None,
            pid: None,
            tid: None,
            has_prefix: false,
            in_traceback: false,
            msg: String::new(),
            scratch: Vec::new(),
        }
    }

    /// `raw` excludes the `\n`; `offset` is its position in the source.
    fn push_line(&mut self, offset: u64, raw: &[u8]) -> Result<()> {
        self.total_raw_lines += 1;
        let content_len = raw.strip_suffix(b"\r").unwrap_or(raw).len() as u64;
        let mut scratch = std::mem::take(&mut self.scratch);
        let text = clean_line(raw, &mut scratch);
        let p = parse_line_prefix(&text);
        let traceback_start = |t: &str| {
            t.trim_start()
                .starts_with("Traceback (most recent call last)")
        };

        if self.active && self.lines <= self.opts.max_lines_per_entry && self.merges(&text, &p) {
            let body = message_part(&text, &p);
            if self.in_traceback && !p.has_prefix() && !body.starts_with([' ', '\t']) {
                // The exception summary ends the traceback.
                self.in_traceback = !looks_like_exception_summary(body);
            }
            if traceback_start(body) {
                self.in_traceback = true;
            }
            self.msg.push('\n');
            self.msg.push_str(body);
            self.end = offset + content_len;
            self.lines += 1;
        } else {
            self.flush()?;
            let body = message_part(&text, &p);
            self.active = true;
            self.start = offset;
            self.end = offset + content_len;
            self.line_no = self.total_raw_lines;
            self.lines = 1;
            self.ts = p.ts_ms;
            self.has_prefix = p.has_prefix();
            self.pid = p.pid;
            self.tid = p.tid;
            self.module = p.module;
            self.in_traceback = traceback_start(body);
            self.msg.clear();
            self.msg.push_str(body);
        }
        drop(text);
        self.scratch = scratch;
        Ok(())
    }

    fn merges(&self, text: &str, p: &ParsedPrefix) -> bool {
        if p.has_prefix() {
            // e.g. logcat frames: each carries a header; same process/thread only.
            let same = |a: Option<u32>, b: Option<u32>| a.is_none() || b.is_none() || a == b;
            return is_continuation_line(text, p) && same(p.pid, self.pid) && same(p.tid, self.tid);
        }
        is_continuation_line(text, p)
            || (self.prefixed_mode && self.has_prefix)
            || (self.in_traceback && looks_like_exception_summary(text))
    }

    fn flush(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        let len = u32::try_from(self.end - self.start).map_err(|_| {
            CoreError::Unsupported(format!("entry at byte {} is longer than 4 GiB", self.start))
        })?;
        self.emit((self.start, len));
        Ok(())
    }

    fn emit(&mut self, offset: (u64, u32)) {
        let b = &mut self.batch;
        let module = self.module.take().map(|m| {
            let s = b.text.len();
            b.text.push_str(&m);
            (s, b.text.len())
        });
        let s = b.text.len();
        b.text.push_str(&self.msg);
        b.items.push(Item {
            offset,
            line_no: self.line_no,
            ts: self.ts,
            module,
            msg: (s, b.text.len()),
        });
    }

    /// A full batch, if one is ready.
    fn take_full(&mut self) -> Option<Batch> {
        (self.batch.items.len() >= BATCH_ENTRIES).then(|| std::mem::take(&mut self.batch))
    }

    /// Flush the last entry and return the remaining batch.
    fn finish(&mut self) -> Batch {
        // flush() only fails on oversized entries, which push_line already
        // surfaced for every earlier entry; the last one is checked here too.
        if self.active && self.flush().is_err() {
            // Keep the index consistent: record the entry clipped to u32::MAX.
            self.emit((self.start, u32::MAX));
        }
        std::mem::take(&mut self.batch)
    }
}

/// Assigns templates to entries in file order and builds the index arrays.
struct Recorder<'a> {
    file_idx: usize,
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

    fn consume(&mut self, b: &Batch, prep: Option<&PreparedBatch>) {
        for (i, it) in b.items.iter().enumerate() {
            let t = match (prep, self.assigner.as_drain()) {
                (Some(p), Some(d)) => d.commit(self.file_idx, p, i),
                _ => self
                    .assigner
                    .assign(self.file_idx, &b.text[it.msg.0..it.msg.1]),
            };
            let idx = entry_u32(self.entry_offsets.len());
            self.entry_offsets.push(it.offset);
            self.entry_raw_line_no.push(entry_u32(it.line_no));
            self.entry_timestamps.push(it.ts);
            self.entry_templates.push(t);
            self.entry_modules
                .push(it.module.map(|(s, e)| &b.text[s..e]));
            match self.dense_index.get_mut(t as usize) {
                Some(v) => v.push(idx),
                None if t < DENSE_TEMPLATE_IDS => {
                    self.dense_index.resize_with(t as usize + 1, Vec::new);
                    self.dense_index[t as usize].push(idx);
                }
                None => self.template_index.entry(t).or_default().push(idx),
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

/// Run `feed` (which pushes every line into a splitter) on its own thread
/// while the calling thread assigns templates in file order. With a Drain,
/// worker threads prepare each batch's messages in between. The result is
/// the same as doing everything on one thread. Returns `feed`'s value
/// (bytes read) and the raw line count.
fn pipeline<F>(opts: &IndexOptions, rec: &mut Recorder<'_>, feed: F) -> Result<(u64, usize)>
where
    F: FnOnce(&mut Splitter<'_>, &mut dyn FnMut(Batch)) -> Result<u64> + Send,
{
    type Done = (usize, Batch, Option<PreparedBatch>);
    let depth = rec.assigner.as_drain().map(|d| d.config.depth);
    let workers = match depth {
        Some(_) => std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .saturating_sub(2)
            .clamp(1, 6),
        None => 0,
    };
    std::thread::scope(|sc| {
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<Done>(workers * 2 + 4);
        let (work_tx, work_rx) = std::sync::mpsc::sync_channel::<(usize, Batch)>(workers * 2 + 2);
        let work_rx = Arc::new(std::sync::Mutex::new(work_rx));
        for _ in 0..workers {
            let (done_tx, work_rx, depth) = (done_tx.clone(), work_rx.clone(), depth.unwrap_or(0));
            sc.spawn(move || {
                loop {
                    // Hold the lock only while taking a job.
                    let job = work_rx.lock().map_or(None, |r| r.recv().ok());
                    let Some((seq, batch)) = job else { break };
                    let mut p = PreparedBatch::default();
                    for it in &batch.items {
                        p.push(depth, &batch.text[it.msg.0..it.msg.1]);
                    }
                    if done_tx.send((seq, batch, Some(p))).is_err() {
                        break;
                    }
                }
            });
        }
        let to_workers = workers > 0;
        let direct_tx = done_tx;
        let h = sc.spawn(move || {
            let mut sp = Splitter::new(opts);
            let mut seq = 0usize;
            // A send only fails if the recorder side went away (panicked).
            let mut send = |b: Batch| {
                if to_workers {
                    let _ = work_tx.send((seq, b));
                } else {
                    let _ = direct_tx.send((seq, b, None));
                }
                seq += 1;
            };
            let size = feed(&mut sp, &mut send)?;
            send(sp.finish());
            Ok::<_, CoreError>((size, sp.total_raw_lines))
        });
        // Batches can come back out of order from the workers.
        let mut pending = std::collections::BTreeMap::new();
        let mut next = 0usize;
        for (seq, b, p) in done_rx {
            pending.insert(seq, (b, p));
            while let Some((b, p)) = pending.remove(&next) {
                rec.consume(&b, p.as_ref());
                next += 1;
            }
        }
        h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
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
        LogSource::File(path) => {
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
}
