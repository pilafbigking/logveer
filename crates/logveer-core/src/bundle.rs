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
    BundleMember, BundleMemberPair, FxBuild, IndexedLogFile, LogSource, SkippedMember, TempSpool,
};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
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
    /// Members left out (binary content / extension, file cap).
    pub skipped: Vec<SkippedMember>,
    /// Android bugreport facts seen while preparing parts that are not
    /// indexed (split main text header and properties; member times).
    pub bugreport: Box<crate::bugreport::Collected>,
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

/// Heuristic: a member is text when its first 8 KiB is valid/recoverable text.
pub fn looks_text(head: &[u8]) -> bool {
    detect_text_norm(head).is_some()
}

fn is_utf16_bom(head: &[u8]) -> Option<(&'static encoding_rs::Encoding, usize)> {
    if head.starts_with(&[0xff, 0xfe]) && !head.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
        Some((encoding_rs::UTF_16LE, 2))
    } else if head.starts_with(&[0xfe, 0xff]) {
        Some((encoding_rs::UTF_16BE, 2))
    } else {
        None
    }
}

fn has_bare_cr(buf: &[u8]) -> bool {
    let limit = if buf.len() == 8192 {
        buf.len() - 1
    } else {
        buf.len()
    };
    let mut i = 0;
    while i < limit
        && let Some(rel) = memchr::memchr(b'\r', &buf[i..limit])
    {
        let pos = i + rel;
        if buf.get(pos + 1) != Some(&b'\n') {
            return true;
        }
        i = pos + 2;
    }
    false
}

#[derive(Clone, Copy)]
enum TextNorm {
    None,
    BareCr,
    StripNul,
    Transcode(&'static encoding_rs::Encoding, usize),
}

fn detect_bomless_utf16(head: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    if head.len() < 16 {
        return None;
    }
    let pairs = head.len() / 2;
    let mut even_nul = 0usize;
    let mut odd_nul = 0usize;
    let mut even_ascii = 0usize;
    let mut odd_ascii = 0usize;
    for chunk in head.as_chunks::<2>().0 {
        let (e, o) = (chunk[0], chunk[1]);
        if e == 0 {
            even_nul += 1;
        }
        if o == 0 {
            odd_nul += 1;
        }
        if matches!(e, b'\t' | b'\n' | b'\r' | 0x20..=0x7e) {
            even_ascii += 1;
        }
        if matches!(o, b'\t' | b'\n' | b'\r' | 0x20..=0x7e) {
            odd_ascii += 1;
        }
    }
    if odd_nul * 10 >= pairs * 8 && even_ascii * 10 >= pairs * 7 {
        return Some(encoding_rs::UTF_16LE);
    }
    if even_nul * 10 >= pairs * 8 && odd_ascii * 10 >= pairs * 7 {
        return Some(encoding_rs::UTF_16BE);
    }
    None
}

fn detect_text_norm(head: &[u8]) -> Option<TextNorm> {
    if head.is_empty() {
        return Some(TextNorm::None);
    }
    if let Some((enc, skip)) = is_utf16_bom(head) {
        return Some(TextNorm::Transcode(enc, skip));
    }
    if memchr::memchr(0, head).is_some() {
        if let Some(enc) = detect_bomless_utf16(head) {
            return Some(TextNorm::Transcode(enc, 0));
        }
        let nul_cnt = head.iter().filter(|&&b| b == 0).count();
        let printable_cnt = head
            .iter()
            .filter(|&&b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
            .count();
        if nul_cnt * 20 <= head.len() && printable_cnt * 100 >= head.len() * 85 {
            return Some(TextNorm::StripNul);
        }
        return None;
    }
    let valid_utf8 = match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && head.len() == 8192,
    };
    if valid_utf8 {
        return Some(if has_bare_cr(head) {
            TextNorm::BareCr
        } else {
            TextNorm::None
        });
    }
    let ctrl = head
        .iter()
        .filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x1b))
        .count();
    if ctrl * 20 >= head.len() {
        return Some(TextNorm::None);
    }
    let mut det = chardetng::EncodingDetector::new();
    det.feed(head, head.len() < 8192);
    let enc = det.guess(None, true);
    let is_cjk = std::ptr::eq(enc, encoding_rs::GB18030)
        || std::ptr::eq(enc, encoding_rs::GBK)
        || std::ptr::eq(enc, encoding_rs::SHIFT_JIS)
        || std::ptr::eq(enc, encoding_rs::EUC_JP)
        || std::ptr::eq(enc, encoding_rs::EUC_KR)
        || std::ptr::eq(enc, encoding_rs::BIG5);
    if !is_cjk {
        return Some(TextNorm::None);
    }
    let mut dec = enc.new_decoder_without_bom_handling();
    let mut tmp = String::with_capacity(head.len() * 2);
    let (_, _, had_errors) = dec.decode_to_string(head, &mut tmp, head.len() < 8192);
    if had_errors {
        Some(TextNorm::None)
    } else {
        Some(TextNorm::Transcode(enc, 0))
    }
}

fn write_cr_normalized(buf: &[u8], prev_cr: &mut bool, sw: &mut SpoolWriter) -> Result<()> {
    let mut pos = 0;
    if *prev_cr {
        *prev_cr = false;
        if buf.first() == Some(&b'\n') {
            pos = 1;
        }
    }
    while let Some(rel) = memchr::memchr(b'\r', &buf[pos..]) {
        let cr = pos + rel;
        sw.write_bytes(&buf[pos..cr])?;
        sw.write_bytes(b"\n")?;
        if buf.get(cr + 1) == Some(&b'\n') {
            pos = cr + 2;
        } else if cr + 1 == buf.len() {
            *prev_cr = true;
            pos = buf.len();
        } else {
            pos = cr + 1;
        }
    }
    if pos < buf.len() {
        sw.write_bytes(&buf[pos..])?;
    }
    Ok(())
}

fn stream_normalize_text(
    head: &[u8],
    reader: &mut (impl Read + ?Sized),
    norm: TextNorm,
    sw: &mut SpoolWriter,
) -> Result<u64> {
    let before = sw.total_bytes;
    let mut buf = [0u8; 64 << 10];
    match norm {
        TextNorm::None => {
            sw.write_bytes(head)?;
            loop {
                let k = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                sw.write_bytes(&buf[..k])?;
            }
        }
        TextNorm::BareCr => {
            let mut prev_cr = false;
            write_cr_normalized(head, &mut prev_cr, sw)?;
            loop {
                let k = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                write_cr_normalized(&buf[..k], &mut prev_cr, sw)?;
            }
        }
        TextNorm::StripNul => {
            let mut prev_cr = false;
            let mut clean = Vec::with_capacity(64 << 10);
            let mut push_clean = |slice: &[u8], sw: &mut SpoolWriter| -> Result<()> {
                clean.clear();
                clean.extend(slice.iter().copied().filter(|&b| b != 0));
                if !clean.is_empty() {
                    write_cr_normalized(&clean, &mut prev_cr, sw)?;
                }
                Ok(())
            };
            push_clean(head, sw)?;
            loop {
                let k = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                push_clean(&buf[..k], sw)?;
            }
        }
        TextNorm::Transcode(enc, skip) => {
            let mut dec = enc.new_decoder_without_bom_handling();
            let mut out = String::with_capacity(128 << 10);
            let mut prev_cr = false;
            let mut decode_chunk =
                |mut slice: &[u8], last: bool, sw: &mut SpoolWriter| -> Result<()> {
                    loop {
                        let (res, read, _) = dec.decode_to_string(slice, &mut out, last);
                        if !out.is_empty() {
                            write_cr_normalized(out.as_bytes(), &mut prev_cr, sw)?;
                            out.clear();
                        }
                        slice = &slice[read..];
                        match res {
                            encoding_rs::CoderResult::InputEmpty => break,
                            encoding_rs::CoderResult::OutputFull => {}
                        }
                    }
                    Ok(())
                };
            let first = head.get(skip..).unwrap_or(&[]);
            decode_chunk(first, false, sw)?;
            loop {
                let k = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                decode_chunk(&buf[..k], false, sw)?;
            }
            decode_chunk(&[], true, sw)?;
        }
    }
    Ok(sw.total_bytes - before)
}

fn spool_head_and_reader(head: &[u8], reader: &mut (impl Read + ?Sized)) -> Result<TempSpool> {
    let (spool, file) = TempSpool::create()?;
    let mut w = BufWriter::with_capacity(256 << 10, file);
    w.write_all(head)?;
    let mut buf = [0u8; 64 << 10];
    loop {
        let k = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        w.write_all(&buf[..k])?;
    }
    w.flush()?;
    Ok(spool)
}

fn read_some(r: &mut (impl Read + ?Sized), buf: &mut [u8]) -> Result<usize> {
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
            | "pack"
            | "idx"
            | "rev"
            | "bitmap"
    )
}

fn is_gzip_magic(head: &[u8]) -> bool {
    head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b
}

fn is_xz_magic(head: &[u8]) -> bool {
    head.len() >= 6 && head[..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]
}

fn is_bz2_magic(head: &[u8]) -> bool {
    head.len() >= 4 && &head[..3] == b"BZh" && matches!(head[3], b'1'..=b'9')
}

fn is_zst_magic(head: &[u8]) -> bool {
    head.len() >= 4 && head[..4] == [0x28, 0xb5, 0x2f, 0xfd]
}

fn spool_xz_decompressed(reader: impl Read) -> Result<TempSpool> {
    let (spool, file) = TempSpool::create()?;
    let mut br = BufReader::with_capacity(64 << 10, reader);
    let mut bw = BufWriter::with_capacity(256 << 10, file);
    lzma_rs::xz_decompress(&mut br, &mut bw).map_err(|e| CoreError::Archive(format!("xz: {e}")))?;
    bw.flush()?;
    Ok(spool)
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
        || decoder::is_pcap_path(p)
        || decoder::is_journal_path(p)
    {
        return false;
    }
    has_binary_ext(rel)
}

/// Record for a member skipped because of a binary extension.
fn binary_ext_skip(rel: &str) -> SkippedMember {
    skipped_entry(rel, "binary_extension")
}

/// VCS / OS metadata paths are skipped silently (not worth reporting).
fn is_metadata_path(rel: &str) -> bool {
    rel.split(['/', '\\']).any(|seg| {
        matches!(
            seg,
            "__MACOSX" | ".git" | "node_modules" | ".DS_Store" | "Thumbs.db"
        )
    })
}

fn skipped_entry(rel: &str, reason: &str) -> SkippedMember {
    SkippedMember {
        rel_path: rel.to_owned(),
        reason: reason.to_owned(),
    }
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
        l.ends_with(".tar")
            || l.ends_with(".tar.gz")
            || l.ends_with(".tgz")
            || l.ends_with(".tar.xz")
            || l.ends_with(".txz")
            || l.ends_with(".tar.bz2")
            || l.ends_with(".tbz2")
            || l.ends_with(".tar.zst")
            || l.ends_with(".tzst")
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

/// Copy/decode a member stream into `SpoolWriter`, returning
/// `Ok(Some(bytes_written))` if handled (text or supported binary), or `Ok(None)` if binary.
fn copy_member_stream(
    mut reader: impl Read,
    rel_path: &str,
    decoders: &[DecoderRule],
    sw: &mut SpoolWriter,
) -> Result<Option<u64>> {
    copy_member_stream_inner(&mut reader, rel_path, decoders, sw, true)
}

fn copy_member_stream_inner(
    reader: &mut dyn Read,
    rel_path: &str,
    decoders: &[DecoderRule],
    sw: &mut SpoolWriter,
    allow_nested: bool,
) -> Result<Option<u64>> {
    let mut head = [0u8; 8192];
    let n = read_some(reader, &mut head)?;
    if n == 0 {
        return Ok(Some(0));
    }
    let rel_p = Path::new(rel_path);
    if let Some(rule) = decoder::find_matching_rule(rel_p, decoders) {
        let spool = spool_head_and_reader(&head[..n], reader)?;
        let w = decoder::run_external_decoder(rule, spool.path(), &mut *sw)?;
        sw.ensure_trailing_newline(w)?;
        return Ok(Some(w));
    }
    if decoder::is_evtx_magic(&head[..n]) || decoder::is_evtx_path(rel_p) {
        let spool = spool_head_and_reader(&head[..n], reader)?;
        let f = File::open(spool.path())?;
        let w = decoder::decode_evtx_reader(BufReader::new(f), &mut *sw)?;
        sw.ensure_trailing_newline(w)?;
        return Ok(Some(w));
    }
    if decoder::is_pcap_magic(&head[..n]) {
        let chained = Cursor::new(head[..n].to_vec()).chain(reader);
        let w = decoder::decode_pcap_reader(chained, &mut *sw)?;
        sw.ensure_trailing_newline(w)?;
        return Ok(Some(w));
    }
    if decoder::is_journal_magic(&head[..n]) || decoder::is_journal_path(rel_p) {
        let spool = spool_head_and_reader(&head[..n], reader)?;
        let w = decoder::decode_journal(spool.path(), &mut *sw)?;
        sw.ensure_trailing_newline(w)?;
        return Ok(Some(w));
    }

    if is_gzip_magic(&head[..n]) {
        let mut chained = Cursor::new(head[..n].to_vec()).chain(reader);
        return copy_decompressed_member(
            &mut MultiGzDecoder::new(&mut chained),
            "gzip",
            rel_path,
            decoders,
            sw,
            allow_nested,
        );
    }
    if is_xz_magic(&head[..n]) {
        let mut chained = Cursor::new(head[..n].to_vec()).chain(reader);
        let spool = spool_xz_decompressed(&mut chained)?;
        let f = File::open(spool.path())?;
        return copy_decompressed_member(
            &mut BufReader::new(f),
            "xz",
            rel_path,
            decoders,
            sw,
            allow_nested,
        );
    }
    if is_bz2_magic(&head[..n]) {
        let mut chained = Cursor::new(head[..n].to_vec()).chain(reader);
        return copy_decompressed_member(
            &mut bzip2_rs::DecoderReader::new(&mut chained),
            "bz2",
            rel_path,
            decoders,
            sw,
            allow_nested,
        );
    }
    if is_zst_magic(&head[..n]) {
        let mut chained = Cursor::new(head[..n].to_vec()).chain(reader);
        let mut zst = ruzstd::StreamingDecoder::new(&mut chained)
            .map_err(|e| CoreError::Archive(format!("zst: {e}")))?;
        return copy_decompressed_member(&mut zst, "zst", rel_path, decoders, sw, allow_nested);
    }

    if allow_nested
        && ((n >= 4 && &head[..4] == b"PK\x03\x04") || (n >= 4 && &head[..4] == b"PK\x05\x06"))
    {
        let spool = spool_head_and_reader(&head[..n], reader)?;
        return copy_nested_zip(spool.path(), decoders, sw);
    }
    if allow_nested && is_tar_header(&head[..n.min(512)], rel_p) {
        let mut chained = Cursor::new(head[..n].to_vec()).chain(reader);
        return copy_nested_tar(&mut chained, decoders, sw);
    }

    let Some(norm) = detect_text_norm(&head[..n]) else {
        return Ok(None);
    };
    let written = stream_normalize_text(&head[..n], reader, norm, sw)?;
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
        for ext in [
            ".gz", ".xz", ".bz2", ".zst", ".log", ".txt", ".out", ".jsonl", ".ndjson",
        ] {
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
    for suf in [".gz", ".xz", ".bz2", ".zst"] {
        if let Some(x) = s.strip_suffix(suf) {
            s = x.to_owned();
            break;
        }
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

/// Stream key of a normalized member name: purely numeric tokens (shard
/// and rotation numbers, date / time parts such as MediaTek's
/// `main_log_2__2026_1210_120000`) are dropped, so shards of one stream
/// share a key. Names that are only numbers keep their normalized form.
pub fn stream_key(normalized: &str) -> String {
    let kept: Vec<&str> = normalized
        .split('_')
        .filter(|t| !t.is_empty() && !t.bytes().all(|c| c.is_ascii_digit()))
        .collect();
    if kept.is_empty() {
        normalized.to_owned()
    } else {
        kept.join("_")
    }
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
    prepare_path_inner(path, threshold, decoders).map_err(|e| explain_error(path, e))
}

/// Name the file in an error, and say plainly when a compressed file is
/// truncated or corrupt (the decoders' own messages, such as "incomplete
/// deflate stream" or "Could not find EOCD", do not).
fn explain_error(path: &Path, e: CoreError) -> CoreError {
    use std::io::ErrorKind;
    let shown = path.display();
    let container = (|| {
        let mut head = [0u8; 8];
        let n = read_some(&mut File::open(path).ok()?, &mut head).ok()?;
        let h = &head[..n];
        Some(if is_gzip_magic(h) {
            ("gzip", "gzip -t")
        } else if is_xz_magic(h) {
            ("xz", "xz -t")
        } else if is_bz2_magic(h) {
            ("bzip2", "bzip2 -t")
        } else if is_zst_magic(h) {
            ("zstd", "zstd -t")
        } else if h.starts_with(b"PK\x03\x04") || h.starts_with(b"PK\x05\x06") {
            ("zip", "unzip -t")
        } else {
            return None;
        })
    })();
    match e {
        CoreError::Io(io)
            if matches!(io.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) =>
        {
            CoreError::Io(std::io::Error::new(io.kind(), format!("{shown}: {io}")))
        }
        CoreError::Io(_) | CoreError::Archive(_) if container.is_some() => {
            let (kind, test) = container.expect("checked");
            let msg = match &e {
                CoreError::Io(io) => io.to_string(),
                CoreError::Archive(m) => m.clone(),
                other => other.to_string(),
            };
            CoreError::Archive(format!(
                "{shown}: the {kind} file is truncated or corrupt ({msg}); \
                 check it with `{test}`, or copy it again"
            ))
        }
        CoreError::Io(io) => {
            CoreError::Io(std::io::Error::new(io.kind(), format!("{shown}: {io}")))
        }
        CoreError::Archive(m) => CoreError::Archive(format!("{shown}: {m}")),
        CoreError::Unsupported(m) => CoreError::Unsupported(format!("{shown}: {m}")),
        other => other,
    }
}

fn prepare_path_inner(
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
            skipped: Vec::new(),
            bugreport: Default::default(),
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
            skipped: Vec::new(),
            bugreport: Default::default(),
        });
    }
    if path.is_dir() {
        return prepare_directory(path, &display_name, threshold, decoders);
    }

    let mut f = File::open(path)?;
    let mut head = [0u8; 8192];
    let n = read_some(&mut f, &mut head)?;
    f.seek(SeekFrom::Start(0))?;

    if n >= 2 && is_gzip_magic(&head[..n]) {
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
                decoders,
            );
        }
        return prepare_single_compressed(
            MultiGzDecoder::new(BufReader::new(f2)),
            "gzip",
            &display_name,
            threshold,
        );
    }

    if is_xz_magic(&head[..n]) {
        let spool = spool_xz_decompressed(BufReader::new(f))?;
        let mut f2 = File::open(spool.path())?;
        let mut inner = [0u8; 512];
        let m = read_some(&mut f2, &mut inner)?;
        f2.seek(SeekFrom::Start(0))?;
        if is_tar_header(&inner[..m], path) {
            return prepare_tar(
                BufReader::new(f2),
                "tar.xz",
                &display_name,
                threshold,
                decoders,
            );
        }
        return prepare_single_compressed(BufReader::new(f2), "xz", &display_name, threshold);
    }

    if is_bz2_magic(&head[..n]) {
        let mut bz = bzip2_rs::DecoderReader::new(BufReader::new(f));
        let mut inner = [0u8; 512];
        let m =
            read_some(&mut bz, &mut inner).map_err(|e| CoreError::Archive(format!("bz2: {e}")))?;
        drop(bz);
        let f2 = File::open(path)?;
        if is_tar_header(&inner[..m], path) {
            return prepare_tar(
                bzip2_rs::DecoderReader::new(BufReader::new(f2)),
                "tar.bz2",
                &display_name,
                threshold,
                decoders,
            );
        }
        return prepare_single_compressed(
            bzip2_rs::DecoderReader::new(BufReader::new(f2)),
            "bz2",
            &display_name,
            threshold,
        );
    }

    if is_zst_magic(&head[..n]) {
        let mut zst = ruzstd::StreamingDecoder::new(BufReader::new(f))
            .map_err(|e| CoreError::Archive(format!("zst: {e}")))?;
        let mut inner = [0u8; 512];
        let m =
            read_some(&mut zst, &mut inner).map_err(|e| CoreError::Archive(format!("zst: {e}")))?;
        drop(zst);
        let f2 = File::open(path)?;
        let zst2 = ruzstd::StreamingDecoder::new(BufReader::new(f2))
            .map_err(|e| CoreError::Archive(format!("zst: {e}")))?;
        if is_tar_header(&inner[..m], path) {
            return prepare_tar(zst2, "tar.zst", &display_name, threshold, decoders);
        }
        return prepare_single_compressed(zst2, "zst", &display_name, threshold);
    }

    if (n >= 4 && &head[..4] == b"PK\x03\x04") || (n >= 4 && &head[..4] == b"PK\x05\x06") {
        return prepare_zip(BufReader::new(f), &display_name, threshold, decoders);
    }

    if is_tar_header(&head[..n.min(512)], path) {
        return prepare_tar(BufReader::new(f), "tar", &display_name, threshold, decoders);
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
            skipped: Vec::new(),
            bugreport: Default::default(),
        });
    }

    if decoder::is_pcap_magic(&head[..n]) {
        let mut sw = SpoolWriter::new(threshold);
        let written = decoder::decode_pcap_reader(BufReader::new(f), &mut sw)?;
        sw.ensure_trailing_newline(written)?;
        let (source, _, _) = sw.finish()?;
        return Ok(PreparedInput {
            display_name,
            container_kind: "pcap".to_owned(),
            source,
            members: Vec::new(),
            member_byte_starts: Vec::new(),
            skipped: Vec::new(),
            bugreport: Default::default(),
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
            skipped: Vec::new(),
            bugreport: Default::default(),
        });
    }

    if n >= 8 && &head[..4] == b"PACK" && head[4..7] == [0, 0, 0] {
        return Err(CoreError::Unsupported("binary git packfile".into()));
    }

    if let Some(norm) = detect_text_norm(&head[..n])
        && !matches!(norm, TextNorm::None)
    {
        f.seek(SeekFrom::Start(n as u64))?;
        let mut sw = SpoolWriter::new(threshold);
        let mut r = BufReader::new(f);
        let written = stream_normalize_text(&head[..n], &mut r, norm, &mut sw)?;
        sw.ensure_trailing_newline(written)?;
        let (source, _, _) = sw.finish()?;
        return Ok(PreparedInput {
            display_name,
            container_kind: "file".to_owned(),
            source,
            members: Vec::new(),
            member_byte_starts: Vec::new(),
            skipped: Vec::new(),
            bugreport: Default::default(),
        });
    }

    if looks_like_structured_doc(&head[..n])
        && f.metadata()
            .is_ok_and(|m| m.len() <= MAX_STRUCTURED_DOC_BYTES)
    {
        f.seek(SeekFrom::Start(0))?;
        let mut full = Vec::new();
        f.read_to_end(&mut full)?;
        if let Some(split) = split_structured_doc(&full) {
            let mut sw = SpoolWriter::new(threshold);
            sw.write_bytes(&split)?;
            sw.ensure_trailing_newline(split.len() as u64)?;
            let (source, _, _) = sw.finish()?;
            return Ok(PreparedInput {
                display_name,
                container_kind: "structured".to_owned(),
                source,
                members: Vec::new(),
                member_byte_starts: Vec::new(),
                skipped: Vec::new(),
                bugreport: Default::default(),
            });
        }
    }

    Ok(PreparedInput {
        display_name,
        container_kind: "file".to_owned(),
        source: LogSource::File(path.to_path_buf()),
        members: Vec::new(),
        member_byte_starts: Vec::new(),
        skipped: Vec::new(),
        bugreport: Default::default(),
    })
}

const MAX_STRUCTURED_DOC_BYTES: u64 = 32 << 20;

fn looks_like_structured_doc(head: &[u8]) -> bool {
    let mut b = head;
    if b.starts_with(&[0xef, 0xbb, 0xbf]) {
        b = &b[3..];
    }
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let rest = &b[start..];
    if rest.is_empty() {
        return false;
    }
    if rest[0] == b'[' {
        return true;
    }
    if rest.starts_with(b"<Events")
        || rest.starts_with(b"<Event")
        || rest.starts_with(b"<dm_log_packet")
    {
        return true;
    }
    if rest[0] == b'{' {
        let first_nl = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
        let first_line = rest[..first_nl].trim_ascii_end();
        if !first_line.ends_with(b"}") {
            return true;
        }
        // Single-line JSON document (e.g. `{"Records":[...]}`) with no second JSON line.
        let after = &rest[first_nl..];
        if after.iter().all(|c| c.is_ascii_whitespace()) {
            return true;
        }
    }
    false
}

fn split_structured_doc(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut b = bytes;
    if b.starts_with(&[0xef, 0xbb, 0xbf]) {
        b = &b[3..];
    }
    let start = b.iter().position(|c| !c.is_ascii_whitespace())?;
    let rest = &b[start..];
    if rest.starts_with(b"[") || rest.starts_with(b"{") {
        return split_json_events(rest);
    }
    if rest.starts_with(b"<Events") || rest.starts_with(b"<Event") {
        let text = std::str::from_utf8(rest).ok()?;
        return split_xml_events(text);
    }
    if rest.starts_with(b"<dm_log_packet") {
        let text = std::str::from_utf8(rest).ok()?;
        return split_dm_log_packets(text);
    }
    None
}

/// Split MobileInsight / QCAT `<dm_log_packet>...</dm_log_packet>` XML dumps
/// into 1 timestamped, Drain-friendly signaling line per modem packet.
fn split_dm_log_packets(text: &str) -> Option<Vec<u8>> {
    fn pair_val<'a>(block: &'a str, key: &str) -> Option<&'a str> {
        let pat = format!("<pair key=\"{key}\">");
        let i = block.find(&pat)?;
        let rest = &block[i + pat.len()..];
        let end = rest.find("</pair>")?;
        let v = rest[..end].trim();
        (!v.is_empty()).then_some(v)
    }

    fn pdml_msg_name(block: &str) -> Option<&str> {
        for marker in [
            "showname=\"c1: ",
            "showname=\"NAS EPS Mobility Management Message Type: ",
            "showname=\"NAS EPS Session Management Message Type: ",
            "showname=\"Message type: ",
        ] {
            if let Some(i) = block.find(marker) {
                let rest = &block[i + marker.len()..];
                let end = rest.find(['(', '"', '<']).unwrap_or(rest.len());
                let name = rest[..end].trim();
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
        None
    }

    let mut out = String::with_capacity(text.len() / 8);
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rel) = text[pos..].find("<dm_log_packet") {
        let s = pos + rel;
        let Some(end_rel) = text[s..].find("</dm_log_packet>") else {
            break;
        };
        let e = s + end_rel + "</dm_log_packet>".len();
        let block = &text[s..e];

        let mut line = String::with_capacity(128);
        if let Some(ts) = pair_val(block, "timestamp") {
            line.push_str(ts);
            line.push(' ');
        }
        let type_id = pair_val(block, "type_id").unwrap_or("DM_PACKET");
        line.push('[');
        line.push_str(type_id);
        line.push(']');

        if let Some(m) = pdml_msg_name(block) {
            line.push_str(" msg=");
            line.push_str(&m.replace(' ', "_"));
        }
        for (xml_k, short_k) in [
            ("Physical Cell ID", "pci"),
            ("Freq", "freq"),
            ("Radio Bearer ID", "rb"),
            ("RSRP", "rsrp"),
            ("RSRQ", "rsrq"),
            ("SINR", "sinr"),
        ] {
            if let Some(v) = pair_val(block, xml_k) {
                line.push(' ');
                line.push_str(short_k);
                line.push('=');
                line.push_str(v);
            }
        }
        out.push_str(&line);
        out.push('\n');
        count += 1;
        pos = e;
    }
    (count > 0).then(|| out.into_bytes())
}

fn split_json_events(bytes: &[u8]) -> Option<Vec<u8>> {
    const WRAPPER_KEYS: &[&str] = &[
        "Records",
        "records",
        "Findings",
        "findings",
        "value",
        "items",
        "entries",
        "configurationItems",
        "events",
        "Events",
    ];
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let arr: &[serde_json::Value] = match &val {
        serde_json::Value::Array(a) => a.as_slice(),
        serde_json::Value::Object(map) => {
            let mut found = None;
            for &k in WRAPPER_KEYS {
                if let Some(serde_json::Value::Array(a)) = map.get(k)
                    && !a.is_empty()
                    && a.iter().all(|v| v.is_object())
                {
                    found = Some(a.as_slice());
                    break;
                }
            }
            found?
        }
        _ => return None,
    };
    if arr.is_empty() || !arr.iter().all(|v| v.is_object()) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    for item in arr {
        if try_expand_nsg_record(item, &mut out) {
            continue;
        }
        if serde_json::to_writer(&mut out, item).is_err() {
            return None;
        }
        out.push(b'\n');
    }
    Some(out)
}

/// Expand nested Azure NSG Flow Log records (`properties.flows[].flows[].flowTuples[]`)
/// into one flat JSON event line per tuple so Drain diffs rule/decision changes.
fn try_expand_nsg_record(item: &serde_json::Value, out: &mut Vec<u8>) -> bool {
    let Some(outer_flows) = item
        .get("properties")
        .and_then(|p| p.get("flows"))
        .and_then(|f| f.as_array())
    else {
        return false;
    };
    let rec_time = item.get("time").and_then(|v| v.as_str()).unwrap_or("");
    let category = item
        .get("category")
        .and_then(|v| v.as_str())
        .unwrap_or("NSGFlow");
    let mut emitted = 0usize;
    for rule_grp in outer_flows {
        let rule = rule_grp.get("rule").and_then(|v| v.as_str()).unwrap_or("");
        let Some(inner_flows) = rule_grp.get("flows").and_then(|f| f.as_array()) else {
            continue;
        };
        for flow in inner_flows {
            let mac = flow.get("mac").and_then(|v| v.as_str()).unwrap_or("");
            let Some(tuples) = flow.get("flowTuples").and_then(|t| t.as_array()) else {
                continue;
            };
            for tup in tuples {
                let Some(raw) = tup.as_str() else {
                    continue;
                };
                let parts: Vec<&str> = raw.split(',').collect();
                let proto = match parts.get(5).copied() {
                    Some("T") => "TCP",
                    Some("U") => "UDP",
                    Some(x) => x,
                    None => "",
                };
                let dir = match parts.get(6).copied() {
                    Some("I") => "inbound",
                    Some("O") => "outbound",
                    Some(x) => x,
                    None => "",
                };
                let decision = match parts.get(7).copied() {
                    Some("A") => "allow",
                    Some("D") => "denied",
                    Some(x) => x,
                    None => "",
                };
                let ev = if parts.len() >= 8 {
                    serde_json::json!({
                        "time": parts[0].parse::<i64>().ok().map(serde_json::Value::from).unwrap_or_else(|| serde_json::Value::String(rec_time.to_owned())),
                        "category": category,
                        "rule": rule,
                        "mac": mac,
                        "src_ip": parts[1],
                        "dst_ip": parts[2],
                        "src_port": parts[3],
                        "dst_port": parts[4],
                        "proto": proto,
                        "dir": dir,
                        "decision": decision,
                    })
                } else {
                    serde_json::json!({
                        "time": rec_time,
                        "category": category,
                        "rule": rule,
                        "mac": mac,
                        "tuple": raw,
                    })
                };
                if serde_json::to_writer(&mut *out, &ev).is_ok() {
                    out.push(b'\n');
                    emitted += 1;
                }
            }
        }
    }
    emitted > 0
}

fn split_xml_events(text: &str) -> Option<Vec<u8>> {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rel) = text[pos..].find("<Event") {
        let s = pos + rel;
        let next_ch = text.as_bytes().get(s + 6).copied();
        if !matches!(next_ch, Some(b' ' | b'>' | b'\t' | b'\r' | b'\n')) {
            pos = s + 6;
            continue;
        }
        let Some(end_rel) = text[s..].find("</Event>") else {
            break;
        };
        let e = s + end_rel + "</Event>".len();
        let block = &text[s..e];
        let mut line = String::with_capacity(block.len());
        let mut prev_ws = false;
        for ch in block.chars() {
            if ch.is_whitespace() {
                if !prev_ws {
                    line.push(' ');
                    prev_ws = true;
                }
            } else {
                line.push(ch);
                prev_ws = false;
            }
        }
        // Surface `<EventID>4625</EventID>` as `EventID=4625` so Drain keeps it literal.
        if let Some(id_s) = line.find("<EventID")
            && let Some(gt) = line[id_s..].find('>')
            && let Some(id_e) = line[id_s + gt + 1..].find("</EventID>")
        {
            let val = line[id_s + gt + 1..id_s + gt + 1 + id_e].trim();
            if !val.is_empty() && val.bytes().all(|c| c.is_ascii_digit()) {
                let mut normalized = String::with_capacity(line.len() + 16);
                normalized.push_str(&line[..id_s]);
                normalized.push_str("EventID=");
                normalized.push_str(val);
                normalized.push(' ');
                normalized.push_str(&line[id_s + gt + 1 + id_e + "</EventID>".len()..]);
                line = normalized;
            }
        }
        out.push_str(line.trim());
        out.push('\n');
        count += 1;
        pos = e;
    }
    (count > 0).then(|| out.into_bytes())
}

fn copy_nested_zip(
    zip_path: &Path,
    decoders: &[DecoderRule],
    sw: &mut SpoolWriter,
) -> Result<Option<u64>> {
    let f = File::open(zip_path)?;
    let Ok(mut zip) = zip::ZipArchive::new(BufReader::new(f)) else {
        return Ok(None);
    };
    let mut items: Vec<(String, usize)> = Vec::new();
    for i in 0..zip.len() {
        let Ok(m) = zip.by_index_raw(i) else {
            continue;
        };
        if m.is_file() {
            let rel = m.name().replace('\\', "/");
            if !should_skip_rel_path(&rel, decoders) {
                items.push((rel, i));
            }
        }
    }
    items.sort_by(|a, b| {
        member_sort_key(&a.0)
            .cmp(&member_sort_key(&b.0))
            .then(a.1.cmp(&b.1))
    });
    let mut total = 0u64;
    let mut extracted = 0usize;
    for (rel, idx) in items {
        if extracted >= MAX_BUNDLE_FILES {
            break;
        }
        let Ok(mut m) = zip.by_index(idx) else {
            continue;
        };
        if let Some(w) = copy_member_stream_inner(&mut m, &rel, decoders, sw, false)? {
            total += w;
            extracted += 1;
        }
    }
    Ok((extracted > 0).then_some(total))
}

fn copy_nested_tar(
    reader: &mut dyn Read,
    decoders: &[DecoderRule],
    sw: &mut SpoolWriter,
) -> Result<Option<u64>> {
    let mut ar = tar::Archive::new(reader);
    let Ok(entries) = ar.entries() else {
        return Ok(None);
    };
    let mut total = 0u64;
    let mut extracted = 0usize;
    for entry_res in entries {
        if extracted >= MAX_BUNDLE_FILES {
            break;
        }
        let Ok(mut entry) = entry_res else {
            break;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let Ok(p) = entry.path() else {
            continue;
        };
        let rel = p.to_string_lossy().replace('\\', "/");
        if should_skip_rel_path(&rel, decoders) {
            continue;
        }
        if let Some(w) = copy_member_stream_inner(&mut entry, &rel, decoders, sw, false)? {
            total += w;
            extracted += 1;
        }
    }
    Ok((extracted > 0).then_some(total))
}

fn copy_decompressed_member(
    reader: &mut dyn Read,
    kind: &str,
    rel_path: &str,
    decoders: &[DecoderRule],
    sw: &mut SpoolWriter,
    allow_nested: bool,
) -> Result<Option<u64>> {
    let mut inner_head = [0u8; 8192];
    let m = read_some(reader, &mut inner_head)
        .map_err(|e| CoreError::Archive(format!("{kind}: {e}")))?;
    if m == 0 {
        return Ok(Some(0));
    }
    if decoder::is_evtx_magic(&inner_head[..m]) {
        let spool = spool_head_and_reader(&inner_head[..m], reader)?;
        let f = File::open(spool.path())?;
        let w = decoder::decode_evtx_reader(BufReader::new(f), &mut *sw)?;
        sw.ensure_trailing_newline(w)?;
        return Ok(Some(w));
    }
    if decoder::is_pcap_magic(&inner_head[..m]) {
        let chained = Cursor::new(inner_head[..m].to_vec()).chain(reader);
        let w = decoder::decode_pcap_reader(chained, &mut *sw)?;
        sw.ensure_trailing_newline(w)?;
        return Ok(Some(w));
    }
    if allow_nested && is_tar_header(&inner_head[..m.min(512)], Path::new(rel_path)) {
        let mut chained = Cursor::new(inner_head[..m].to_vec()).chain(reader);
        return copy_nested_tar(&mut chained, decoders, sw);
    }
    if allow_nested
        && ((m >= 4 && &inner_head[..4] == b"PK\x03\x04")
            || (m >= 4 && &inner_head[..4] == b"PK\x05\x06"))
    {
        let spool = spool_head_and_reader(&inner_head[..m], reader)?;
        return copy_nested_zip(spool.path(), decoders, sw);
    }
    let Some(norm) = detect_text_norm(&inner_head[..m]) else {
        return Ok(None);
    };
    let written = stream_normalize_text(&inner_head[..m], reader, norm, sw)?;
    sw.ensure_trailing_newline(written)?;
    Ok(Some(written))
}

fn prepare_single_compressed(
    mut reader: impl Read,
    container_kind: &str,
    display_name: &str,
    threshold: usize,
) -> Result<PreparedInput> {
    let mut sw = SpoolWriter::new(threshold);
    let mut head = [0u8; 8192];
    let n = read_some(&mut reader, &mut head)
        .map_err(|e| CoreError::Archive(format!("{container_kind}: {e}")))?;
    if n > 0 {
        if decoder::is_evtx_magic(&head[..n]) {
            let spool = spool_head_and_reader(&head[..n], &mut reader)?;
            let f = File::open(spool.path())?;
            let w = decoder::decode_evtx_reader(BufReader::new(f), &mut sw)?;
            sw.ensure_trailing_newline(w)?;
        } else if decoder::is_pcap_magic(&head[..n]) {
            let chained = Cursor::new(head[..n].to_vec()).chain(reader);
            let w = decoder::decode_pcap_reader(chained, &mut sw)?;
            sw.ensure_trailing_newline(w)?;
        } else {
            let norm = detect_text_norm(&head[..n]).unwrap_or(TextNorm::None);
            let w = stream_normalize_text(&head[..n], &mut reader, norm, &mut sw)?;
            sw.ensure_trailing_newline(w)?;
        }
    }
    let (source, _, _) = sw.finish()?;
    Ok(PreparedInput {
        display_name: display_name.to_owned(),
        container_kind: container_kind.to_owned(),
        source,
        members: Vec::new(),
        member_byte_starts: Vec::new(),
        skipped: Vec::new(),
        bugreport: Default::default(),
    })
}

fn collect_dir_files(
    root: &Path,
    dir: &Path,
    decoders: &[DecoderRule],
    out: &mut Vec<(String, PathBuf)>,
    skipped: &mut Vec<SkippedMember>,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        if out.len() >= MAX_BUNDLE_FILES {
            if !skipped.iter().any(|s| s.reason == "too_many_files") {
                skipped.push(skipped_entry(
                    &dir.strip_prefix(root).unwrap_or(dir).to_string_lossy(),
                    "too_many_files",
                ));
            }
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
            if ft.is_file() && !is_metadata_path(&rel) {
                skipped.push(binary_ext_skip(&rel));
            }
            continue;
        }
        if ft.is_dir() {
            collect_dir_files(root, &p, decoders, out, skipped)?;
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
    let mut skipped = Vec::new();
    collect_dir_files(root, root, decoders, &mut files, &mut skipped)?;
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
            let Some(w) = copy_member_stream(BufReader::new(f), &rel, decoders, &mut sw)? else {
                skipped.push(skipped_entry(&rel, "binary_content"));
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
        skipped,
        bugreport: Default::default(),
    })
}

fn is_android_bugreport_main_txt(rel: &str) -> bool {
    let base = rel
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(rel)
        .to_ascii_lowercase();
    base.ends_with(".txt") && base.starts_with("bugreport")
}

/// Stream-scan an Android `bugreport-*.txt` inside a zip archive and keep only
/// the live runtime log sections (`SYSTEM LOG`, `RADIO LOG`, `EVENTS LOG`,
/// `KERNEL LOG`) as separate virtual members, skipping giant static DUMPSYS dumps.
#[allow(clippy::type_complexity)]
fn try_split_android_bugreport<R: Read>(
    reader: R,
    sw: &mut SpoolWriter,
    col: &mut crate::bugreport::Collected,
) -> Result<Option<Vec<(String, u64, usize, u64, usize)>>> {
    use std::io::BufRead;
    let mut br = BufReader::with_capacity(256 << 10, reader);
    let mut sections: Vec<(String, Vec<u8>)> = Vec::new();
    let mut cur_idx: Option<usize> = None;
    let mut line: Vec<u8> = Vec::with_capacity(512);
    let mut saw_bugreport_header = false;
    const MAX_SECTION_BYTES: usize = 24 << 20;
    // Section title for the device-facts collector (header, properties,
    // uptime): those parts are not indexed.
    let mut col_section: Option<String> = None;

    loop {
        line.clear();
        let n = br.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_ascii_end();
        if cur_idx.is_none() {
            let text = String::from_utf8_lossy(trimmed);
            if let Some(t) = crate::bugreport::section_title(&text) {
                col_section = Some(t.to_owned());
            } else if col_section.is_none() || {
                let u = col_section.as_deref().unwrap_or("").to_ascii_uppercase();
                u.starts_with("SYSTEM PROPERTIES") || u.starts_with("UPTIME")
            } {
                col.feed(col_section.as_deref(), &text);
            }
        }
        if trimmed.starts_with(b"------ ") && trimmed.ends_with(b" ------") {
            saw_bugreport_header = true;
            if let Some(t) = crate::bugreport::section_title(&String::from_utf8_lossy(trimmed)) {
                col_section = Some(t.to_owned());
            }
            let name = if trimmed.starts_with(b"------ SYSTEM LOG") {
                Some("bugreport/system_log.log")
            } else if trimmed.starts_with(b"------ RADIO LOG") {
                Some("bugreport/radio_log.log")
            } else if trimmed.starts_with(b"------ EVENTS LOG") {
                Some("bugreport/events_log.log")
            } else if trimmed.starts_with(b"------ KERNEL LOG") {
                Some("bugreport/kernel_log.log")
            } else {
                None
            };
            if let Some(sec_name) = name {
                if let Some(pos) = sections.iter().position(|(s, _)| s == sec_name) {
                    cur_idx = Some(pos);
                } else {
                    sections.push((sec_name.to_owned(), Vec::new()));
                    cur_idx = Some(sections.len() - 1);
                }
            } else {
                cur_idx = None;
            }
            continue;
        }
        if let Some(ci) = cur_idx {
            let buf = &mut sections[ci].1;
            if buf.len() + line.len() <= MAX_SECTION_BYTES {
                buf.extend_from_slice(&line);
            }
        }
    }

    if !saw_bugreport_header || sections.iter().all(|(_, b)| b.is_empty()) {
        return Ok(None);
    }

    let mut out = Vec::new();
    for (sec_rel, data) in sections {
        if data.is_empty() {
            continue;
        }
        let start_byte = sw.total_bytes;
        let start_line = sw.total_lines + 1;
        sw.write_bytes(&data)?;
        sw.ensure_trailing_newline(data.len() as u64)?;
        let written = sw.total_bytes - start_byte;
        let line_count = sw.total_lines + 1 - start_line;
        out.push((sec_rel, start_byte, start_line, written, line_count));
    }
    Ok(Some(out))
}

fn prepare_zip<R: Read + Seek>(
    r: R,
    display_name: &str,
    threshold: usize,
    decoders: &[DecoderRule],
) -> Result<PreparedInput> {
    let arch_err = |e: zip::result::ZipError| CoreError::Archive(format!("zip: {e}"));
    let mut zip = zip::ZipArchive::new(r).map_err(arch_err)?;
    let mut items: Vec<(String, usize)> = Vec::new();
    let mut skipped = Vec::new();
    for i in 0..zip.len() {
        let m = zip.by_index_raw(i).map_err(arch_err)?;
        if m.is_file() {
            let rel = m.name().replace('\\', "/");
            if !should_skip_rel_path(&rel, decoders) {
                items.push((rel, i));
            } else if !is_metadata_path(&rel) {
                skipped.push(binary_ext_skip(&rel));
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
    let mut bugreport = crate::bugreport::Collected::default();

    for (rel, idx) in items {
        if members.len() >= MAX_BUNDLE_FILES {
            skipped.push(skipped_entry(&rel, "too_many_files"));
            break;
        }
        let m = zip.by_index(idx).map_err(arch_err)?;
        if let Some(t) = m.last_modified()
            && let Some(ms) = crate::bugreport::find_date_ms(&format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                t.year(),
                t.month(),
                t.day(),
                t.hour(),
                t.minute(),
                t.second()
            ))
        {
            bugreport.member_mtime_ms.insert(rel.clone(), ms);
        }
        // Android bugreport-*.zip: split the huge main `bugreport-*.txt` into focused
        // log sections (SYSTEM / RADIO / EVENTS / KERNEL) so giant DUMPSYS dumps don't
        // drown out real runtime logs and cross-device bugreports pair cleanly.
        if is_android_bugreport_main_txt(&rel) && m.size() > 256_000 && m.size() <= 200_000_000 {
            if let Some(secs) = try_split_android_bugreport(m, &mut sw, &mut bugreport)? {
                for (sec_rel, start_byte, start_line, written, line_count) in secs {
                    if !members.is_empty() && written > 0 {
                        member_byte_starts.push(start_byte);
                    }
                    members.push(BundleMember {
                        normalized_name: normalize_member_name(&sec_rel),
                        rel_path: sec_rel,
                        start_line,
                        line_count,
                        size_bytes: written,
                    });
                }
                continue;
            }
            // Fallback: re-open the member if it didn't look like a sectioned bugreport.
            let m2 = zip.by_index(idx).map_err(arch_err)?;
            let start_byte = sw.total_bytes;
            let start_line = sw.total_lines + 1;
            let Some(written) = copy_member_stream(m2, &rel, decoders, &mut sw)? else {
                skipped.push(skipped_entry(&rel, "binary_content"));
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
            continue;
        }
        let start_byte = sw.total_bytes;
        let start_line = sw.total_lines + 1;
        let Some(written) = copy_member_stream(m, &rel, decoders, &mut sw)? else {
            skipped.push(skipped_entry(&rel, "binary_content"));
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
        skipped,
        bugreport: Box::new(bugreport),
    })
}

fn prepare_tar<R: Read>(
    r: R,
    kind: &str,
    display_name: &str,
    threshold: usize,
    decoders: &[DecoderRule],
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
    let mut skipped = Vec::new();
    let mut bugreport = crate::bugreport::Collected::default();

    for entry in entries {
        if members.len() >= MAX_BUNDLE_FILES {
            skipped.push(skipped_entry(".", "too_many_files"));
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
        if should_skip_rel_path(&rel, decoders) {
            if !is_metadata_path(&rel) {
                skipped.push(binary_ext_skip(&rel));
            }
            continue;
        }
        // Member time (UTC seconds; close enough to the device's local
        // clock for the week-scale age of old ANR / tombstone files).
        if let Ok(t) = entry.header().mtime()
            && t > 0
        {
            bugreport
                .member_mtime_ms
                .insert(rel.clone(), (t as i64).saturating_mul(1000));
        }
        let start_byte = sw.total_bytes;
        let start_line = sw.total_lines + 1;
        let Some(written) = copy_member_stream(entry, &rel, decoders, &mut sw)? else {
            skipped.push(skipped_entry(&rel, "binary_content"));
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
        skipped,
        bugreport: Box::new(bugreport),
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

// ---------------------------------------------------------------------------
// Input classification: is a member a log at all, and which kind of log.

/// What a file or bundle member is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputClass {
    /// A text log: compared.
    Log,
    /// Script or source code: not compared.
    Script,
    /// Document, data or configuration (markdown, HTML, JSON / YAML / INI
    /// without timestamps): not compared.
    Document,
    /// Binary content or an image: not compared.
    Binary,
    /// Nothing to look at.
    Empty,
}

/// Which kind of log a text log is (best guess from its first lines).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    /// Android `logcat` (threadtime / brief / time).
    Logcat,
    /// Android `bugreport` / dumpstate main text.
    Bugreport,
    /// Linux kernel ring buffer (`dmesg`, `[   12.345678] ...`).
    Kernel,
    /// RFC 5424 / RFC 3164 syslog, systemd journal export.
    Syslog,
    /// Application log with ISO-8601 / `YYYY-MM-DD HH:MM:SS` timestamps.
    IsoApp,
    /// CI / build output (GitHub Actions, Jenkins, make / cargo / npm).
    Ci,
    /// JUnit / xUnit XML test report.
    JunitXml,
    /// 3GPP / modem signaling (RRC, NAS, QXDM / ELT text exports).
    Modem3gpp,
    /// Windows event log (decoded `.evtx`).
    WindowsEvent,
    /// Network capture (decoded `.pcap`).
    Pcap,
    /// Some other timestamped log.
    Generic,
    /// Text without recognizable log prefixes (plain console output).
    PlainText,
}

impl LogKind {
    /// Kinds that can be compared with each other. `Generic` / `PlainText`
    /// are wildcards (unknown layouts), see [`kinds_compatible`].
    pub fn family(self) -> &'static str {
        match self {
            LogKind::Logcat | LogKind::Bugreport => "android",
            LogKind::Kernel => "kernel",
            LogKind::Syslog => "syslog",
            LogKind::IsoApp => "app",
            LogKind::Ci => "ci",
            LogKind::JunitXml => "junit",
            LogKind::Modem3gpp => "modem",
            LogKind::WindowsEvent => "windows",
            LogKind::Pcap => "pcap",
            LogKind::Generic | LogKind::PlainText => "any",
        }
    }
}

/// Whether two log kinds describe comparable streams.
pub fn kinds_compatible(a: LogKind, b: LogKind) -> bool {
    let (fa, fb) = (a.family(), b.family());
    if fa == fb || fa == "any" || fb == "any" {
        // A JUnit report is structured XML: only another report compares.
        return !((fa == "junit") ^ (fb == "junit"));
    }
    // Application logs and CI output both often carry ISO timestamps; a CI
    // job log is an app log with markers.
    matches!((fa, fb), ("app", "ci") | ("ci", "app"))
        // syslog lines frequently embed kernel messages (`kernel: ...`).
        || matches!((fa, fb), ("syslog", "kernel") | ("kernel", "syslog"))
}

/// Result of [`classify_sample`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Classification {
    pub class: InputClass,
    /// Set when `class` is `Log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<LogKind>,
    /// Short English explanation, e.g. `"python source (shebang)"`.
    pub reason: String,
}

impl Classification {
    fn new(class: InputClass, kind: Option<LogKind>, reason: impl Into<String>) -> Self {
        Self {
            class,
            kind,
            reason: reason.into(),
        }
    }
    pub fn is_log(&self) -> bool {
        self.class == InputClass::Log
    }
}

const SCRIPT_EXTS: &[&str] = &[
    "py", "sh", "bash", "zsh", "ps1", "psm1", "bat", "cmd", "js", "mjs", "cjs", "ts", "tsx", "jsx",
    "rs", "c", "cc", "cpp", "cxx", "h", "hpp", "java", "kt", "kts", "go", "rb", "pl", "php",
    "swift", "m", "mm", "cs", "scala", "lua", "r", "gradle", "cmake", "mk", "groovy", "dart",
    "vue", "sql", "bzl", "bazel", "nix", "tf", "hcl",
];
/// Build files and the like without an extension.
const SCRIPT_NAMES: &[&str] = &[
    "makefile",
    "dockerfile",
    "build",
    "workspace",
    "cmakelists.txt",
    "jenkinsfile",
    "rakefile",
    "gemfile",
    "podfile",
    "vagrantfile",
];
const DOC_NAMES: &[&str] = &[
    "license",
    "copying",
    "notice",
    "authors",
    "changelog",
    ".bazelversion",
];
const DOC_EXTS: &[&str] = &[
    "md",
    "markdown",
    "rst",
    "html",
    "htm",
    "css",
    "yml",
    "yaml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "properties",
    "csv",
    "tsv",
    "svg",
    "plist",
    "lock",
    "diff",
    "patch",
];

fn file_ext(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut b = base.to_ascii_lowercase();
    for suf in [".gz", ".xz", ".bz2", ".zst"] {
        if let Some(x) = b.strip_suffix(suf) {
            b = x.to_owned();
        }
    }
    match b.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_owned(),
        _ => String::new(),
    }
}

fn kind_regexes() -> &'static [(LogKind, regex::Regex)] {
    static RES: std::sync::OnceLock<Vec<(LogKind, regex::Regex)>> = std::sync::OnceLock::new();
    RES.get_or_init(|| {
        let r = |s: &str| regex::Regex::new(s).expect("static regex");
        vec![
            // threadtime / time / brief logcat
            (
                LogKind::Logcat,
                r(r"^(\d{4}-)?\d\d-\d\d \d\d:\d\d:\d\d\.\d{3,6}\s+(\d+\s+\d+\s+[VDIWEFA] |[VDIWEFA]/)"),
            ),
            (LogKind::Logcat, r(r"^[VDIWEFA]/[^(:]{1,80}\(\s*\d+\):")),
            (LogKind::Kernel, r(r"^(<\d>)?\[\s*\d+\.\d{3,9}\]")),
            (LogKind::Syslog, r(r"^<\d{1,3}>1 \d{4}-\d\d-\d\dT")),
            (
                LogKind::Syslog,
                r(r"^(<\d{1,3}>)?[A-Z][a-z]{2} [ 0-3]\d \d\d:\d\d:\d\d \S+ [^\s:\[]+(\[\d+\])?:"),
            ),
            (LogKind::IsoApp, r(r"^\[?\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d")),
        ]
    })
}

fn is_ci_marker(line: &str) -> bool {
    let t = line.trim_start();
    // GitHub Actions prefixes each line with an ISO timestamp.
    let t = match t.find(' ') {
        Some(p) if p >= 20 && t.as_bytes()[..4].iter().all(u8::is_ascii_digit) => &t[p + 1..],
        _ => t,
    };
    t.starts_with("##[")
        || t.starts_with("::group::")
        || t.starts_with("::error")
        || t.starts_with("[Pipeline]")
        || t.starts_with("Started by ")
        || t.starts_with("npm ERR!")
        || t.starts_with("make[")
        || t.starts_with("   Compiling ")
        || t.starts_with("    Finished ")
        || t.starts_with("[INFO] ---")
        || t.starts_with("> Task :")
        || t.starts_with("Step ") && t.contains('/') && t.contains(" : ")
        || t.starts_with("Run ") && line.contains("##[")
}

fn is_code_line(t: &str) -> bool {
    let t = t.trim();
    if t.is_empty() {
        return false;
    }
    const STARTS: &[&str] = &[
        "def ",
        "class ",
        "import ",
        "from ",
        "#include",
        "#define",
        "#!/",
        "function ",
        "const ",
        "let ",
        "var ",
        "export ",
        "public ",
        "private ",
        "protected ",
        "static ",
        "return ",
        "return;",
        "fn ",
        "pub ",
        "use ",
        "package ",
        "func ",
        "if (",
        "if ",
        "elif ",
        "else",
        "for (",
        "for ",
        "while ",
        "try:",
        "except",
        "end",
        "fi",
        "done",
        "echo ",
        "set -",
        "local ",
        "#pragma",
        "namespace ",
        "struct ",
        "impl ",
        "@",
        "//",
        "/*",
        "* ",
        "*/",
        "}",
        "{",
        ");",
        "})",
    ];
    STARTS.iter().any(|p| t.starts_with(p))
        || t.ends_with(';')
        || t.ends_with('{')
        || (t.ends_with(':') && (t.starts_with("if ") || t.starts_with("def ")))
}

fn is_doc_line(t: &str) -> bool {
    let t = t.trim();
    t.starts_with('#') && !t.starts_with("#0") && !t.starts_with("#1")
        || t.starts_with("- ")
        || t.starts_with("* ")
        || t.starts_with("```")
        || t.starts_with('<') && t.ends_with('>')
        || t.starts_with('[') && t.ends_with(']') && !t.contains(' ')
        || t.starts_with('"') && (t.ends_with(',') || t.ends_with(':') || t.ends_with('{'))
        || matches!(t, "{" | "}" | "[" | "]" | "}," | "],")
        || {
            // `key: value` / `key = value` configuration
            let k = t.split([':', '=']).next().unwrap_or("");
            k.len() < t.len()
                && !k.is_empty()
                && k.len() <= 40
                && k.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b' '))
        }
}

/// A line that looks like a log record or a failure report (level marker,
/// error words): keeps content-based document / code guesses away from
/// annotated logs, crash dumps and register dumps.
fn is_log_signal(line: &str) -> bool {
    let t = line.trim_start();
    let b = t.as_bytes();
    let level = |c: u8| matches!(c, b'E' | b'W' | b'F' | b'I' | b'D' | b'V');
    if b.len() >= 3
        && ((level(b[0]) && matches!(b[1], b' ' | b'/' | b'(') && b[2] != b' ')
            || (b[0] == b'[' && level(b[1]) && b[2] == b']'))
    {
        return true;
    }
    let low = t.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "error",
        "fail",
        "fatal",
        "panic",
        "exception",
        "assert",
        "warn",
        "traceback",
        "abort",
        "segfault",
        "crash",
        "timeout",
        "timed out",
        "denied",
        "refused",
        "killed",
    ];
    WORDS.iter().any(|w| low.contains(w))
}

/// Classify a file / member from its name and first lines (`sample`, up to
/// a few hundred lines). `container_kind` is the bundle container for single
/// inputs (`evtx`, `pcap`, `journal`, ...) or empty.
pub fn classify_sample(name: &str, container_kind: &str, sample: &[&str]) -> Classification {
    classify_member(name, container_kind, sample, sample.len())
}

/// Content-based document / code guesses only for members up to this many
/// entries: real configs and scripts are small; a large file with a
/// `key: value` header (device info, settings dump) is a log.
const MAX_GUESSED_DOC_ENTRIES: usize = 5000;

/// [`classify_sample`] for a member of `entries` entries (the sample is a
/// part of it).
pub fn classify_member(
    name: &str,
    container_kind: &str,
    sample: &[&str],
    entries: usize,
) -> Classification {
    use InputClass as C;
    match container_kind {
        "evtx" => return Classification::new(C::Log, Some(LogKind::WindowsEvent), "decoded evtx"),
        "pcap" => return Classification::new(C::Log, Some(LogKind::Pcap), "decoded pcap"),
        "journal" | "logarchive" => {
            return Classification::new(C::Log, Some(LogKind::Syslog), "decoded system journal");
        }
        _ => {}
    }
    let ext = file_ext(name);
    let lower = name.to_ascii_lowercase();
    if has_binary_ext(name) {
        return Classification::new(C::Binary, None, format!("binary file type .{ext}"));
    }
    let lines: Vec<&str> = sample
        .iter()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .take(400)
        .collect();
    if lines.is_empty() {
        return Classification::new(C::Empty, None, "empty");
    }
    // Binary content that slipped through (indexed raw): control characters.
    let (mut ctrl, mut total) = (0usize, 0usize);
    for l in &lines {
        for c in l.chars().take(400) {
            total += 1;
            if c == '\u{fffd}' || (c.is_control() && c != '\t') {
                ctrl += 1;
            }
        }
    }
    if total > 0 && ctrl * 10 > total {
        return Classification::new(C::Binary, None, "binary content");
    }

    let n = lines.len();
    let mut with_prefix = 0usize;
    let mut kind_hits: HashMap<LogKind, usize> = HashMap::new();
    let (mut ci, mut code, mut doc, mut signals) = (0usize, 0usize, 0usize, 0usize);
    let mut bugreport = false;
    let mut junit = false;
    for l in &lines {
        let p = crate::timestamp::parse_line_prefix(l);
        if p.ts_ms.is_some() {
            with_prefix += 1;
        }
        if let Some((k, _)) = kind_regexes().iter().find(|(_, re)| re.is_match(l)) {
            *kind_hits.entry(*k).or_default() += 1;
        }
        if is_ci_marker(l) {
            ci += 1;
        }
        if is_code_line(l) {
            code += 1;
        }
        if is_doc_line(l) {
            doc += 1;
        }
        if is_log_signal(l) {
            signals += 1;
        }
        if l.starts_with("== dumpstate:")
            || l.starts_with("Bugreport format version")
            || l.starts_with("------ ") && l.ends_with(" ------")
        {
            bugreport = true;
        }
        if l.contains("<testsuite") {
            junit = true;
        }
    }
    let ts_ratio = with_prefix as f32 / n as f32;
    let best_kind = kind_hits
        .iter()
        .max_by_key(|(k, c)| (**c, std::cmp::Reverse(**k as u8)))
        .map(|(k, c)| (*k, *c));

    if junit {
        return Classification::new(C::Log, Some(LogKind::JunitXml), "JUnit XML test report");
    }
    if bugreport || lower.contains("bugreport") && lower.ends_with(".txt") && ts_ratio < 0.5 {
        return Classification::new(C::Log, Some(LogKind::Bugreport), "Android bugreport");
    }
    // Code / documents only when the text has few log prefixes: Python
    // tracebacks and config dumps inside logs must stay logs.
    let shebang = lines[0].starts_with("#!");
    // Content-based guesses only for text with (almost) no log signals.
    let quiet = signals < 3 && signals * 10 < n && entries <= MAX_GUESSED_DOC_ENTRIES;
    if ts_ratio < 0.2 {
        let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        if DOC_NAMES.contains(&base) || DOC_NAMES.iter().any(|d| base.starts_with(&format!("{d}.")))
        {
            return Classification::new(C::Document, None, format!("project file ({base})"));
        }
        if SCRIPT_EXTS.contains(&ext.as_str()) || SCRIPT_NAMES.contains(&base) || shebang {
            let why = if shebang {
                "script (shebang)".to_owned()
            } else {
                format!("source code (.{ext})")
            };
            return Classification::new(C::Script, None, why);
        }
        if quiet && code * 2 >= n && code >= 5 {
            return Classification::new(C::Script, None, "looks like source code");
        }
        // A README / markdown with pasted log output is kept as a log.
        if quiet && (DOC_EXTS.contains(&ext.as_str()) || ext == "json" || ext == "xml") {
            return Classification::new(C::Document, None, format!("document / config (.{ext})"));
        }
        let first = lines[0].trim_start();
        if first.starts_with("<!DOCTYPE")
            || first.starts_with("<html")
            || first.starts_with("<?xml")
        {
            return Classification::new(C::Document, None, "markup document");
        }
        if quiet && doc * 10 >= n * 7 && n >= 5 && ci == 0 {
            return Classification::new(C::Document, None, "looks like a document / config");
        }
    }
    let modem = lines
        .iter()
        .take(200)
        .filter(|l| crate::modem::canonicalize_3gpp_entry(l).is_some())
        .count();
    if modem * 5 >= n.min(200) && modem >= 3 {
        return Classification::new(C::Log, Some(LogKind::Modem3gpp), "3GPP / modem signaling");
    }
    if let Some((k, c)) = best_kind
        && c * 3 >= n
    {
        if k == LogKind::IsoApp && ci >= 2 {
            return Classification::new(C::Log, Some(LogKind::Ci), "CI / build output");
        }
        let why = match k {
            LogKind::Logcat => "Android logcat",
            LogKind::Kernel => "kernel ring buffer",
            LogKind::Syslog => "syslog",
            LogKind::IsoApp => "ISO-timestamped application log",
            _ => "log",
        };
        return Classification::new(C::Log, Some(k), why);
    }
    if ci >= 2 || lower.contains("job") && ci >= 1 {
        return Classification::new(C::Log, Some(LogKind::Ci), "CI / build output");
    }
    if ts_ratio >= 0.3 {
        return Classification::new(C::Log, Some(LogKind::Generic), "timestamped log");
    }
    Classification::new(C::Log, Some(LogKind::PlainText), "plain text output")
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

    #[test]
    fn normalizes_utf16_gbk_shiftjis_and_bare_cr() {
        let dir = tempfile::tempdir().unwrap();
        let line1 = "2026-12-07 10:00:00 INFO ok\n";
        let line2 = "2026-12-07 10:00:01 ERROR 数据库连接超时\n";
        let sample = format!("{line1}{line2}");

        // UTF-16LE with BOM
        let mut u16le = vec![0xffu8, 0xfe];
        for u in sample.encode_utf16() {
            u16le.extend_from_slice(&u.to_le_bytes());
        }
        let p_le = dir.path().join("u16le.log");
        std::fs::write(&p_le, &u16le).unwrap();
        let prep_le = prepare_path(&p_le).unwrap();
        let LogSource::Memory(m_le) = prep_le.source else {
            panic!("expected memory");
        };
        assert_eq!(std::str::from_utf8(&m_le).unwrap(), sample);

        // UTF-16BE with BOM
        let mut u16be = vec![0xfeu8, 0xff];
        for u in sample.encode_utf16() {
            u16be.extend_from_slice(&u.to_be_bytes());
        }
        let p_be = dir.path().join("u16be.log");
        std::fs::write(&p_be, &u16be).unwrap();
        let prep_be = prepare_path(&p_be).unwrap();
        let LogSource::Memory(m_be) = prep_be.source else {
            panic!("expected memory");
        };
        assert_eq!(std::str::from_utf8(&m_be).unwrap(), sample);

        // Bare \r
        let p_cr = dir.path().join("cr.log");
        std::fs::write(&p_cr, b"line1\rline2\r\nline3\r").unwrap();
        let prep_cr = prepare_path(&p_cr).unwrap();
        let LogSource::Memory(m_cr) = prep_cr.source else {
            panic!("expected memory");
        };
        assert_eq!(std::str::from_utf8(&m_cr).unwrap(), "line1\nline2\nline3\n");

        // GBK & Shift-JIS
        let gbk_src = sample.repeat(10);
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode(&gbk_src);
        let p_gbk = dir.path().join("gbk.log");
        std::fs::write(&p_gbk, &*gbk_bytes).unwrap();
        let prep_gbk = prepare_path(&p_gbk).unwrap();
        let LogSource::Memory(m_gbk) = prep_gbk.source else {
            panic!("expected memory");
        };
        let s_gbk = std::str::from_utf8(&m_gbk).unwrap();
        assert!(s_gbk.contains("数据库连接超时"));

        let ja_sample = "2026-12-07 10:00:00 INFO ユーザー認証成功\n".repeat(10);
        let (sjis_bytes, _, _) = encoding_rs::SHIFT_JIS.encode(&ja_sample);
        let p_sjis = dir.path().join("sjis.log");
        std::fs::write(&p_sjis, &*sjis_bytes).unwrap();
        let prep_sjis = prepare_path(&p_sjis).unwrap();
        let LogSource::Memory(m_sjis) = prep_sjis.source else {
            panic!("expected memory");
        };
        let s_sjis = std::str::from_utf8(&m_sjis).unwrap();
        assert!(s_sjis.contains("ユーザー認証成功"));
    }

    #[test]
    fn decodes_evtx_inside_zip_and_targz() {
        let evtx_fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("bench");
        // Build minimal zip & tar.gz with a text file and a stub .evtx-named binary check:
        // verify copy_member_stream attempts evtx decoding rather than skipping .evtx silently.
        let _ = evtx_fixture;
        let dir = tempfile::tempdir().unwrap();
        let zip_p = dir.path().join("mix.zip");
        {
            let f = File::create(&zip_p).unwrap();
            let mut z = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("a.log", opts).unwrap();
            z.write_all(b"2026-12-07 10:00:00 INFO ok\n").unwrap();
            z.start_file("sub/b.evtx", opts).unwrap();
            z.write_all(b"ElfFile\x00not_a_full_evtx").unwrap();
            z.finish().unwrap();
        }
        // Invalid evtx inside zip should surface an evtx decode error rather than
        // silently skipping sub/b.evtx.
        assert!(prepare_path(&zip_p).is_err());

        let tgz_p = dir.path().join("mix.tar.gz");
        {
            let f = File::create(&tgz_p).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut tb = tar::Builder::new(enc);
            let data = b"ElfFile\x00not_a_full_evtx";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "sub/b.evtx", &data[..]).unwrap();
            tb.finish().unwrap();
        }
        assert!(prepare_path(&tgz_p).is_err());
    }

    #[test]
    fn decompresses_xz_and_tar_xz_and_decodes_pcap_in_zip() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Plain .log.xz
        let xz_p = dir.path().join("app.log.xz");
        {
            let mut input: &[u8] =
                b"2026-12-08 10:00:00 INFO boot ok\n2026-12-08 10:00:01 ERROR boom\n";
            let mut compressed = Vec::new();
            lzma_rs::xz_compress(&mut input, &mut compressed).unwrap();
            std::fs::write(&xz_p, &compressed).unwrap();
        }
        let prep_xz = prepare_path(&xz_p).unwrap();
        assert_eq!(prep_xz.container_kind, "xz");

        // 2. .tar.xz archive
        let txz_p = dir.path().join("bundle.tar.xz");
        {
            let mut tar_bytes = Vec::new();
            {
                let mut tb = tar::Builder::new(&mut tar_bytes);
                let data = b"2026-12-08 10:00:00 INFO tar xz ok\n";
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, "logs/node.log", &data[..])
                    .unwrap();
                tb.finish().unwrap();
            }
            let mut compressed = Vec::new();
            lzma_rs::xz_compress(&mut tar_bytes.as_slice(), &mut compressed).unwrap();
            std::fs::write(&txz_p, &compressed).unwrap();
        }
        let prep_txz = prepare_path(&txz_p).unwrap();
        assert_eq!(prep_txz.container_kind, "tar.xz");
        assert_eq!(prep_txz.members.len(), 1);

        // 3. .pcap inside .zip (should decode instead of failing "no text member")
        let zip_pcap = dir.path().join("capture.zip");
        {
            let mut pcap = Vec::new();
            pcap.extend_from_slice(&[
                0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ]);
            // Minimal 14-byte Ethernet + 20-byte IPv4 + 8-byte UDP DNS packet
            let pkt: [u8; 42] = [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00, // eth
                0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 64, 17, 0, 0, 10, 0, 0, 1, 8, 8, 8,
                8, // ipv4 proto=17
                0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00, // udp dst=53
            ];
            pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&pkt);

            let f = File::create(&zip_pcap).unwrap();
            let mut z = zip::ZipWriter::new(f);
            z.start_file("CU-AMF.pcap", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(&pcap).unwrap();
            z.finish().unwrap();
        }
        let prep_pcap_zip = prepare_path(&zip_pcap).unwrap();
        assert_eq!(prep_pcap_zip.container_kind, "zip");
        assert_eq!(prep_pcap_zip.members.len(), 1);
    }

    #[test]
    fn has_bare_cr_does_not_panic_at_8192_boundary_and_fake_pcap_falls_back_to_text() {
        let mut buf = vec![b'a'; 8192];
        buf[8190] = b'\r';
        buf[8191] = b'\n';
        assert!(!has_bare_cr(&buf));

        let dir = tempfile::tempdir().unwrap();
        let fake_pcap = dir.path().join("fake.pcap");
        std::fs::write(&fake_pcap, b"<!DOCTYPE html><html>404</html>\n").unwrap();
        let prep = prepare_path(&fake_pcap).unwrap();
        assert_eq!(prep.container_kind, "file");
    }

    #[test]
    fn zip_supports_nested_tar_gz_nested_zip_and_stray_nul_logs() {
        let dir = tempfile::tempdir().unwrap();

        // 1. zip containing a .tar.gz
        let outer_tgz = dir.path().join("outer_tgz.zip");
        {
            let mut tar_bytes = Vec::new();
            {
                let mut tb = tar::Builder::new(&mut tar_bytes);
                let data = b"2026-12-09 10:00:00 ERROR inner tar gz ok\n";
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, "logs/inner.log", &data[..])
                    .unwrap();
                tb.finish().unwrap();
            }
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gz.write_all(&tar_bytes).unwrap();
            let tgz_bytes = gz.finish().unwrap();

            let f = File::create(&outer_tgz).unwrap();
            let mut z = zip::ZipWriter::new(f);
            z.start_file("logs.tar.gz", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(&tgz_bytes).unwrap();
            z.finish().unwrap();
        }
        let p1 = prepare_path(&outer_tgz).unwrap();
        assert_eq!(p1.members.len(), 1);

        // 2. zip containing a nested .zip
        let outer_zip = dir.path().join("outer_zip.zip");
        {
            let mut inner_buf = Cursor::new(Vec::new());
            {
                let mut iz = zip::ZipWriter::new(&mut inner_buf);
                iz.start_file("sub/app.log", zip::write::SimpleFileOptions::default())
                    .unwrap();
                iz.write_all(b"2026-12-09 10:00:01 INFO nested zip ok\n")
                    .unwrap();
                iz.finish().unwrap();
            }
            let f = File::create(&outer_zip).unwrap();
            let mut z = zip::ZipWriter::new(f);
            z.start_file("inner.zip", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(&inner_buf.into_inner()).unwrap();
            z.finish().unwrap();
        }
        let p2 = prepare_path(&outer_zip).unwrap();
        assert_eq!(p2.members.len(), 1);

        // 3. zip containing a log with stray NUL bytes
        let nul_zip = dir.path().join("stray_nul.zip");
        {
            let f = File::create(&nul_zip).unwrap();
            let mut z = zip::ZipWriter::new(f);
            z.start_file("uart.log", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b"2026-12-09 10:00:02 WARN uart\x00 ring\x00 buffer ok\n")
                .unwrap();
            z.finish().unwrap();
        }
        let p3 = prepare_path(&nul_zip).unwrap();
        assert_eq!(p3.members.len(), 1);
    }

    #[test]
    fn rejects_git_packfile_magic_and_extension() {
        assert!(has_binary_ext("pack-1234.pack"));
        let dir = tempfile::tempdir().unwrap();
        let pack_p = dir.path().join("pack-test.pack");
        std::fs::write(&pack_p, b"PACK\x00\x00\x00\x02\x00\x00\x00\x01data").unwrap();
        assert!(matches!(
            prepare_path(&pack_p),
            Err(CoreError::Unsupported(_))
        ));
    }
}
