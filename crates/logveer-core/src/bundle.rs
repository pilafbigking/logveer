//! Multi-container bundle & spool preparation: plain files, `.gz`, `.zip`,
//! `.tar`, `.tar.gz`/`.tgz`, and directories.
//!
//! Large decompressed or merged streams (> [`SPOOL_THRESHOLD`]) automatically
//! spill to an auto-cleaning temporary disk file ([`TempSpool`]) so peak RAM
//! stays bounded regardless of archive size.
//!
//! Multi-file bundles (folders, `.zip`, `.tar`, `.tar.gz`) normalize member
//! names across platform directory trees and pair matching members by
//! normalized name + template overlap.

use crate::Result;
use crate::decoder::{self, DecoderRule};
use crate::error::CoreError;
use crate::models::{
    BundleMember, BundleMemberPair, FxBuild, IndexedLogFile, LogSource, TempSpool,
};
use flate2::read::MultiGzDecoder;
use std::cmp::Reverse;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Streams larger than 16 MiB spill from RAM to an auto-deleted temp file.
pub const SPOOL_THRESHOLD: usize = 16 << 20;
const MAX_BUNDLE_FILES: usize = 2000;

#[derive(Debug, Clone)]
pub struct PreparedInput {
    pub display_name: String,
    pub container_kind: String,
    pub source: LogSource,
    pub members: Vec<BundleMember>,
    /// Byte offsets in the merged stream where members `1..` begin.
    pub member_byte_starts: Vec<u64>,
}

struct SpoolWriter {
    threshold: usize,
    mem: Vec<u8>,
    spool: Option<(Arc<TempSpool>, BufWriter<File>)>,
    total_bytes: u64,
    total_lines: usize,
    ended_with_nl: bool,
}

impl SpoolWriter {
    fn new(threshold: usize) -> Self {
        Self {
            threshold,
            mem: Vec::new(),
            spool: None,
            total_bytes: 0,
            total_lines: 0,
            ended_with_nl: true,
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.total_lines += memchr::memchr_iter(b'\n', buf).count();
        self.ended_with_nl = *buf.last().unwrap_or(&b'\n') == b'\n';
        if self.spool.is_none() && self.mem.len() + buf.len() > self.threshold {
            let (spool, file) = TempSpool::create()?;
            let mut w = BufWriter::with_capacity(256 << 10, file);
            w.write_all(&self.mem)?;
            self.mem = Vec::new();
            self.spool = Some((Arc::new(spool), w));
        }
        if let Some((_, w)) = &mut self.spool {
            w.write_all(buf)?;
        } else {
            self.mem.extend_from_slice(buf);
        }
        self.total_bytes += buf.len() as u64;
        Ok(())
    }

    /// Ensure a non-empty member ends with `\n` so the next member starts at
    /// a clean line boundary.
    fn ensure_trailing_newline(&mut self, member_bytes: u64) -> Result<()> {
        if member_bytes > 0 && !self.ended_with_nl {
            self.write_bytes(b"\n")?;
        }
        Ok(())
    }

    fn finish(self) -> Result<(LogSource, u64, usize)> {
        if let Some((spool, mut w)) = self.spool {
            w.flush()?;
            drop(w);
            Ok((LogSource::Spool(spool), self.total_bytes, self.total_lines))
        } else {
            Ok((
                LogSource::Memory(Arc::new(self.mem)),
                self.total_bytes,
                self.total_lines,
            ))
        }
    }
}

impl Write for SpoolWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_bytes(buf).map_err(std::io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some((_, w)) = &mut self.spool {
            w.flush()?;
        }
        Ok(())
    }
}

/// Heuristic: a member is text when its first 8 KiB has no NUL byte.
pub fn looks_text(head: &[u8]) -> bool {
    memchr::memchr(0, head).is_none()
}

fn read_some(r: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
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

fn has_binary_ext(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    if matches!(base, ".ds_store" | "thumbs.db" | "desktop.ini") {
        return true;
    }
    let Some(ext) = base.rsplit('.').next() else {
        return false;
    };
    if ext.len() == base.len() {
        return false;
    }
    matches!(
        ext,
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "pdf"
            | "dmp"
            | "core"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "bin"
            | "db"
            | "sqlite"
            | "sqlite3"
            | "class"
            | "jar"
            | "pyc"
            | "o"
            | "a"
            | "rlib"
            | "mp4"
            | "mp3"
            | "wav"
            | "ogg"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
    )
}

fn should_skip_rel_path(rel: &str, decoders: &[DecoderRule]) -> bool {
    if rel.split(['/', '\\']).any(|seg| {
        matches!(
            seg,
            "__MACOSX" | ".git" | "node_modules" | ".DS_Store" | "Thumbs.db"
        )
    }) {
        return true;
    }
    let p = Path::new(rel);
    if decoder::find_matching_rule(p, decoders).is_some()
        || decoder::is_evtx_path(p)
        || decoder::is_journal_path(p)
    {
        return false;
    }
    has_binary_ext(rel)
}

fn is_tar_header(buf: &[u8], path: &Path) -> bool {
    if buf.len() >= 263 && &buf[257..262] == b"ustar" {
        return true;
    }
    if buf.len() < 512 {
        return false;
    }
    let ext_tar = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        let l = n.to_ascii_lowercase();
        l.ends_with(".tar") || l.ends_with(".tar.gz") || l.ends_with(".tgz")
    });
    if !ext_tar {
        return false;
    }
    let Ok(stored_str) = std::str::from_utf8(&buf[148..156]) else {
        return false;
    };
    let stored_trimmed = stored_str.trim_matches(|c: char| c == '\0' || c == ' ');
    let Ok(stored) = u32::from_str_radix(stored_trimmed, 8) else {
        return false;
    };
    let mut sum = 0u32;
    for (i, &b) in buf[..512].iter().enumerate() {
        sum += if (148..156).contains(&i) {
            b' ' as u32
        } else {
            b as u32
        };
    }
    sum == stored
}

/// Copy a possibly-gzipped member stream into `SpoolWriter`, returning
/// `Ok(Some(bytes_written))` if text, or `Ok(None)` if binary.
fn copy_member_stream(
    mut reader: impl Read,
    rel_path: &str,
    sw: &mut SpoolWriter,
) -> Result<Option<u64>> {
    let mut head = [0u8; 8192];
    let n = read_some(&mut reader, &mut head)?;
    if n == 0 {
        return Ok(Some(0));
    }
    let is_gz = (n >= 2 && head[0] == 0x1f && head[1] == 0x8b)
        || rel_path.to_ascii_lowercase().ends_with(".gz");
    if is_gz && n >= 2 && head[0] == 0x1f && head[1] == 0x8b {
        let chained = Cursor::new(head[..n].to_vec()).chain(reader);
        let mut gz = MultiGzDecoder::new(chained);
        let mut inner_head = [0u8; 8192];
        let m = read_some(&mut gz, &mut inner_head)?;
        if m == 0 {
            return Ok(Some(0));
        }
        if !looks_text(&inner_head[..m]) {
            return Ok(None);
        }
        let mut written = m as u64;
        sw.write_bytes(&inner_head[..m])?;
        let mut buf = [0u8; 64 << 10];
        loop {
            let k = gz
                .read(&mut buf)
                .map_err(|e| CoreError::Archive(format!("gzip member {rel_path}: {e}")))?;
            if k == 0 {
                break;
            }
            sw.write_bytes(&buf[..k])?;
            written += k as u64;
        }
        sw.ensure_trailing_newline(written)?;
        return Ok(Some(written));
    }

    if !looks_text(&head[..n]) {
        return Ok(None);
    }
    let mut written = n as u64;
    sw.write_bytes(&head[..n])?;
    let mut buf = [0u8; 64 << 10];
    loop {
        let k = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        sw.write_bytes(&buf[..k])?;
        written += k as u64;
    }
    sw.ensure_trailing_newline(written)?;
    Ok(Some(written))
}

/// Normalize a member path across platforms / directory layouts / rotations.
///
/// Examples:
/// - `android/logs/net/http_20261206.log.1.gz` -> `http`
/// - `BugReport/Network/http.log` -> `http`
pub fn normalize_member_name(rel_path: &str) -> String {
    let file = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    let mut s = file.to_ascii_lowercase();

    loop {
        let before = s.len();
        for ext in [".gz", ".log", ".txt", ".out", ".jsonl", ".ndjson"] {
            if let Some(stripped) = s.strip_suffix(ext) {
                s = stripped.to_owned();
            }
        }
        // Strip trailing numeric rotation suffix like `.1`, `.12`, `-001`, `_2`.
        if let Some(pos) = s.rfind(['.', '-', '_']) {
            let tail = &s[pos + 1..];
            if !tail.is_empty() && tail.len() <= 4 && tail.bytes().all(|c| c.is_ascii_digit()) {
                s.truncate(pos);
            }
        }
        if s.len() == before {
            break;
        }
    }

    // Strip embedded date/time digit runs (>= 6 digits, e.g. 20261207 or 2026-12-07).
    let mut cleaned = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i - start < 6 {
                cleaned.push_str(&s[start..i]);
            }
        } else {
            cleaned.push(b[i] as char);
            i += 1;
        }
    }

    let mut out = String::with_capacity(cleaned.len());
    let mut prev_sep = true;
    for ch in cleaned.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        file.to_ascii_lowercase()
    } else {
        out
    }
}

fn rotation_number(rel_path: &str) -> u32 {
    let mut s = rel_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    if let Some(x) = s.strip_suffix(".gz") {
        s = x.to_owned();
    }
    if let Some(pos) = s.rfind(['.', '-', '_']) {
        let tail = &s[pos + 1..];
        if !tail.is_empty()
            && tail.len() <= 4
            && tail.bytes().all(|c| c.is_ascii_digit())
            && let Ok(n) = tail.parse::<u32>()
        {
            return n;
        }
    }
    0
}

fn member_sort_key(rel_path: &str) -> (String, Reverse<u32>, String) {
    (
        normalize_member_name(rel_path),
        Reverse(rotation_number(rel_path)),
        rel_path.to_owned(),
    )
}

/// Prepare any input path (plain file, `.gz`, `.zip`, `.tar`, `.tar.gz`/`.tgz`,
/// `.evtx`, `.logarchive`, `.journal`, external decoder hooks, or directory)
/// for indexing and raw-line viewing.
pub fn prepare_path(path: &Path) -> Result<PreparedInput> {
    prepare_path_with_options(path, SPOOL_THRESHOLD, &[])
}

pub fn prepare_path_with_threshold(path: &Path, threshold: usize) -> Result<PreparedInput> {
    prepare_path_with_options(path, threshold, &[])
}

pub fn prepare_path_with_decoders(path: &Path, decoders: &[DecoderRule]) -> Result<PreparedInput> {
    prepare_path_with_options(path, SPOOL_THRESHOLD, decoders)
}

pub fn prepare_path_with_options(
    path: &Path,
    threshold: usize,
    decoders: &[DecoderRule],
) -> Result<PreparedInput> {
    let display_name = path.display().to_string();
    if let Some(rule) = decoder::find_matching_rule(path, decoders) {
        let mut sw = SpoolWriter::new(threshold);
        let written = decoder::run_external_decoder(rule, path, &mut sw)?;
        sw.ensure_trailing_newline(written)?;
        let (source, _, _) = sw.finish()?;
        return Ok(PreparedInput {
            display_name,
            container_kind: format!("decoder:{}", rule.name),
            source,
            members: Vec::new(),
            member_byte_starts: Vec::new(),
        });
    }
    if decoder::is_logarchive_dir(path) {
        let mut sw = SpoolWriter::new(threshold);
        let written = decoder::decode_logarchive(path, &mut sw)?;
        sw.ensure_trailing_newline(written)?;
        let (source, _, _) = sw.finish()?;
        return Ok(PreparedInput {
            display_name,
            container_kind: "logarchive".to_owned(),
            source,
            members: Vec::new(),
            member_byte_starts: Vec::new(),
        });
    }
    if path.is_dir() {
        return prepare_directory(path, &display_name, threshold, decoders);
    }

    let mut f = File::open(path)?;
    let mut head = [0u8; 512];
    let n = read_some(&mut f, &mut head)?;
    f.seek(SeekFrom::Start(0))?;

    if n >= 2 && head[0] == 0x1f && head[1] == 0x8b {
        let mut gz = MultiGzDecoder::new(BufReader::new(f));
        let mut inner = [0u8; 512];
        let m =
            read_some(&mut gz, &mut inner).map_err(|e| CoreError::Archive(format!("gzip: {e}")))?;
        drop(gz);
        let f2 = File::open(path)?;
        if is_tar_header(&inner[..m], path) {
            return prepare_tar(
                MultiGzDecoder::new(BufReader::new(f2)),
                "tar.gz",
                &display_name,
                threshold,
            );
        }
        return prepare_single_gzip(BufReader::new(f2), &display_name, threshold);
    }

    if (n >= 4 && &head[..4] == b"PK\x03\x04") || (n >= 4 && &head[..4] == b"PK\x05\x06") {
        return prepare_zip(BufReader::new(f), &display_name, threshold);
    }

    if is_tar_header(&head[..n], path) {
        return prepare_tar(BufReader::new(f), "tar", &display_name, threshold);
    }

    if decoder::is_evtx_magic(&head[..n]) || decoder::is_evtx_path(path) {
        let mut sw = SpoolWriter::new(threshold);
        let written = decoder::decode_evtx_reader(BufReader::new(f), &mut sw)?;
        sw.ensure_trailing_newline(written)?;
        let (source, _, _) = sw.finish()?;
        return Ok(PreparedInput {
            display_name,
            container_kind: "evtx".to_owned(),
            source,
            members: Vec::new(),
            member_byte_starts: Vec::new(),
        });
    }

    if decoder::is_journal_magic(&head[..n]) || decoder::is_journal_path(path) {
        let mut sw = SpoolWriter::new(threshold);
        let written = decoder::decode_journal(path, &mut sw)?;
        sw.ensure_trailing_newline(written)?;
        let (source, _, _) = sw.finish()?;
        return Ok(PreparedInput {
            display_name,
            container_kind: "journal".to_owned(),
            source,
            members: Vec::new(),
            member_byte_starts: Vec::new(),
        });
    }

    Ok(PreparedInput {
        display_name,
        container_kind: "file".to_owned(),
        source: LogSource::File(path.to_path_buf()),
        members: Vec::new(),
        member_byte_starts: Vec::new(),
    })
}

fn prepare_single_gzip(
    r: impl Read,
    display_name: &str,
    threshold: usize,
) -> Result<PreparedInput> {
    let mut sw = SpoolWriter::new(threshold);
    let mut gz = MultiGzDecoder::new(r);
    let mut buf = [0u8; 64 << 10];
    loop {
        let k = gz
            .read(&mut buf)
            .map_err(|e| CoreError::Archive(format!("gzip: {e}")))?;
        if k == 0 {
            break;
        }
        sw.write_bytes(&buf[..k])?;
    }
    let (source, _, _) = sw.finish()?;
    Ok(PreparedInput {
        display_name: display_name.to_owned(),
        container_kind: "gzip".to_owned(),
        source,
        members: Vec::new(),
        member_byte_starts: Vec::new(),
    })
}

fn collect_dir_files(
    root: &Path,
    dir: &Path,
    decoders: &[DecoderRule],
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        if out.len() >= MAX_BUNDLE_FILES {
            break;
        }
        let ft = ent.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let p = ent.path();
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if should_skip_rel_path(&rel, decoders) {
            continue;
        }
        if ft.is_dir() {
            collect_dir_files(root, &p, decoders, out)?;
        } else if ft.is_file() {
            out.push((rel, p));
        }
    }
    Ok(())
}

fn prepare_directory(
    root: &Path,
    display_name: &str,
    threshold: usize,
    decoders: &[DecoderRule],
) -> Result<PreparedInput> {
    let mut files = Vec::new();
    collect_dir_files(root, root, decoders, &mut files)?;
    files.sort_by_key(|a| member_sort_key(&a.0));

    let mut sw = SpoolWriter::new(threshold);
    let mut members = Vec::new();
    let mut member_byte_starts = Vec::new();

    for (rel, p) in files {
        let start_byte = sw.total_bytes;
        let start_line = sw.total_lines + 1;
        let written = if let Some(rule) = decoder::find_matching_rule(&p, decoders) {
            let w = decoder::run_external_decoder(rule, &p, &mut sw)?;
            sw.ensure_trailing_newline(w)?;
            w
        } else if decoder::is_evtx_path(&p) {
            let w = decoder::decode_evtx_path(&p, &mut sw)?;
            sw.ensure_trailing_newline(w)?;
            w
        } else if decoder::is_journal_path(&p) {
            let w = decoder::decode_journal(&p, &mut sw)?;
            sw.ensure_trailing_newline(w)?;
            w
        } else {
            let f = File::open(&p)?;
            let Some(w) = copy_member_stream(BufReader::new(f), &rel, &mut sw)? else {
                continue;
            };
            w
        };
        let line_count = if written == 0 {
            0
        } else {
            sw.total_lines + 1 - start_line
        };
        if !members.is_empty() && written > 0 {
            member_byte_starts.push(start_byte);
        }
        members.push(BundleMember {
            normalized_name: normalize_member_name(&rel),
            rel_path: rel,
            start_line,
            line_count,
            size_bytes: written,
        });
    }

    if members.is_empty() {
        return Err(CoreError::Unsupported(format!(
            "directory {display_name} has no text log files"
        )));
    }
    let (source, _, _) = sw.finish()?;
    Ok(PreparedInput {
        display_name: display_name.to_owned(),
        container_kind: "dir".to_owned(),
        source,
        members,
        member_byte_starts,
    })
}

fn prepare_zip<R: Read + Seek>(
    r: R,
    display_name: &str,
    threshold: usize,
) -> Result<PreparedInput> {
    let arch_err = |e: zip::result::ZipError| CoreError::Archive(format!("zip: {e}"));
    let mut zip = zip::ZipArchive::new(r).map_err(arch_err)?;
    let mut items: Vec<(String, usize)> = Vec::new();
    for i in 0..zip.len() {
        let m = zip.by_index_raw(i).map_err(arch_err)?;
        if m.is_file() {
            let rel = m.name().replace('\\', "/");
            if !should_skip_rel_path(&rel, &[]) {
                items.push((rel, i));
            }
        }
    }
    items.sort_by(|a, b| {
        member_sort_key(&a.0)
            .cmp(&member_sort_key(&b.0))
            .then(a.1.cmp(&b.1))
    });

    let mut sw = SpoolWriter::new(threshold);
    let mut members = Vec::new();
    let mut member_byte_starts = Vec::new();

    for (rel, idx) in items {
        if members.len() >= MAX_BUNDLE_FILES {
            break;
        }
        let m = zip.by_index(idx).map_err(arch_err)?;
        let start_byte = sw.total_bytes;
        let start_line = sw.total_lines + 1;
        let Some(written) = copy_member_stream(m, &rel, &mut sw)? else {
            continue;
        };
        let line_count = if written == 0 {
            0
        } else {
            sw.total_lines + 1 - start_line
        };
        if !members.is_empty() && written > 0 {
            member_byte_starts.push(start_byte);
        }
        members.push(BundleMember {
            normalized_name: normalize_member_name(&rel),
            rel_path: rel,
            start_line,
            line_count,
            size_bytes: written,
        });
    }

    if members.is_empty() {
        return Err(CoreError::Unsupported(
            "zip archive has no text member".into(),
        ));
    }
    let (source, _, _) = sw.finish()?;
    Ok(PreparedInput {
        display_name: display_name.to_owned(),
        container_kind: "zip".to_owned(),
        source,
        members,
        member_byte_starts,
    })
}

fn prepare_tar<R: Read>(
    r: R,
    kind: &str,
    display_name: &str,
    threshold: usize,
) -> Result<PreparedInput> {
    let mut ar = tar::Archive::new(r);
    let entries = ar
        .entries()
        .map_err(|e| CoreError::Archive(format!("{kind}: {e}")))?;

    // Stream tar entries into a temporary SpoolWriter per pass or directly in
    // archive order? To sort deterministically without buffering all files in
    // RAM for huge tarballs, we buffer small/medium entries or stream directly
    // in archive order when > threshold; here we stream each entry into
    // SpoolWriter in archive order if total exceeds threshold, or sort when
    // feasible. Streaming directly in archive order is O(1) RAM!
    let mut sw = SpoolWriter::new(threshold);
    let mut members = Vec::new();
    let mut member_byte_starts = Vec::new();

    for entry in entries {
        if members.len() >= MAX_BUNDLE_FILES {
            break;
        }
        let entry = entry.map_err(|e| CoreError::Archive(format!("{kind}: {e}")))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .map_err(|e| CoreError::Archive(format!("{kind}: {e}")))?
            .to_string_lossy()
            .replace('\\', "/");
        if should_skip_rel_path(&rel, &[]) {
            continue;
        }
        let start_byte = sw.total_bytes;
        let start_line = sw.total_lines + 1;
        let Some(written) = copy_member_stream(entry, &rel, &mut sw)? else {
            continue;
        };
        let line_count = if written == 0 {
            0
        } else {
            sw.total_lines + 1 - start_line
        };
        if !members.is_empty() && written > 0 {
            member_byte_starts.push(start_byte);
        }
        members.push(BundleMember {
            normalized_name: normalize_member_name(&rel),
            rel_path: rel,
            start_line,
            line_count,
            size_bytes: written,
        });
    }

    if members.is_empty() {
        return Err(CoreError::Unsupported(format!(
            "{kind} archive has no text member"
        )));
    }
    let (source, _, _) = sw.finish()?;
    Ok(PreparedInput {
        display_name: display_name.to_owned(),
        container_kind: kind.to_owned(),
        source,
        members,
        member_byte_starts,
    })
}

fn member_templates(file: &IndexedLogFile) -> Vec<HashSet<u32, FxBuild>> {
    let m_len = file.meta.members.len();
    let mut sets = vec![HashSet::with_hasher(FxBuild); m_len];
    if m_len == 0 {
        return sets;
    }
    let mut cur = 0usize;
    for (i, &t) in file.entry_templates.iter().enumerate() {
        let line = file.line_no(i);
        while cur + 1 < m_len && file.meta.members[cur + 1].start_line <= line {
            cur += 1;
        }
        sets[cur].insert(t);
    }
    sets
}

fn name_similarity(a: &str, b: &str) -> f32 {
    if a == b {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    if a.contains(b) || b.contains(a) {
        return 0.7;
    }
    let ta: HashSet<&str> = a.split('_').filter(|s| !s.is_empty()).collect();
    let tb: HashSet<&str> = b.split('_').filter(|s| !s.is_empty()).collect();
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count();
    let union = ta.union(&tb).count();
    inter as f32 / union.max(1) as f32
}

/// Automatically pair members of `bad` with members of `goods` across
/// different folder/archive layouts.
pub fn pair_members(goods: &[IndexedLogFile], bad: &IndexedLogFile) -> Vec<BundleMemberPair> {
    let multi = bad.meta.members.len() > 1 || goods.iter().any(|g| g.meta.members.len() > 1);
    let cross_subpath = bad.meta.members.len() == 1
        && goods.iter().any(|g| {
            g.meta.members.len() == 1 && g.meta.members[0].rel_path != bad.meta.members[0].rel_path
        });
    if !multi && !cross_subpath {
        return Vec::new();
    }

    let bad_sets = member_templates(bad);
    let good_sets: Vec<Vec<HashSet<u32, FxBuild>>> = goods.iter().map(member_templates).collect();

    let mut out = Vec::new();
    for (bi, bm) in bad.meta.members.iter().enumerate() {
        let b_set = &bad_sets[bi];
        let mut best: Option<BundleMemberPair> = None;

        for (gf_idx, g) in goods.iter().enumerate() {
            for (gi, gm) in g.meta.members.iter().enumerate() {
                let g_set = &good_sets[gf_idx][gi];
                let name_sim = name_similarity(&bm.normalized_name, &gm.normalized_name);
                let inter = b_set.iter().filter(|t| g_set.contains(t)).count();
                let union = b_set.len() + g_set.len() - inter;
                let tpl_sim = if union > 0 {
                    inter as f32 / union as f32
                } else {
                    0.0
                };
                let score = (0.55 * name_sim + 0.45 * tpl_sim).max(tpl_sim * 0.85);
                if score < 0.25 {
                    continue;
                }
                let reason = match (name_sim >= 0.7, tpl_sim >= 0.25) {
                    (true, true) => "name+templates",
                    (true, false) => "name",
                    (false, true) => "templates",
                    (false, false) => "partial",
                };
                if best.as_ref().is_none_or(|cur| score > cur.score) {
                    best = Some(BundleMemberPair {
                        good_file_idx: gf_idx,
                        good_member: gm.rel_path.clone(),
                        bad_member: bm.rel_path.clone(),
                        good_start_line: gm.start_line,
                        bad_start_line: bm.start_line,
                        score: (score * 100.0).round() / 100.0,
                        reason: reason.to_owned(),
                    });
                }
            }
        }
        if let Some(pair) = best {
            out.push(pair);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_cross_platform_member_names() {
        assert_eq!(
            normalize_member_name("android/logs/net/http_20261206.log.1.gz"),
            "http"
        );
        assert_eq!(normalize_member_name("BugReport/Network/http.log"), "http");
        assert_eq!(
            normalize_member_name("var/log/app-service_2026-12-07.txt"),
            "app_service"
        );
    }

    #[test]
    fn spool_writer_spills_to_disk_and_cleans_up() {
        let mut sw = SpoolWriter::new(16);
        sw.write_bytes(b"line1\n").unwrap();
        assert!(sw.spool.is_none());
        sw.write_bytes(b"line2 is longer than sixteen bytes\n")
            .unwrap();
        assert!(sw.spool.is_some());
        let (src, total, lines) = sw.finish().unwrap();
        assert_eq!(lines, 2);
        assert_eq!(total, 41);
        let path = match &src {
            LogSource::Spool(s) => s.path().to_path_buf(),
            other => panic!("expected spool, got {other:?}"),
        };
        assert!(path.exists());
        drop(src);
        assert!(!path.exists());
    }
}
