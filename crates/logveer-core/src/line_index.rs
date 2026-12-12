//! Raw line index for showing a file before it is analysed: one newline scan
//! (no parsing, no clustering), so a 1 GB file can be paged within a few
//! hundred milliseconds while [`crate::analysis::Analysis::start`] builds the
//! full index in the background.
//!
//! Line numbers are 1-based and count lines exactly as the indexer does
//! (`IndexedLogFile::entry_raw_line_no`): every `\n` ends a line, and bytes
//! after the last `\n` form one more line. Text is cleaned the same way too
//! (trailing `\r` and ANSI sequences removed, invalid UTF-8 replaced).
//!
//! Memory: one byte offset per [`STRIDE`] lines.

use crate::Result;
use crate::bundle::PreparedInput;
use crate::error::CoreError;
use crate::indexer;
use crate::models::{BundleMember, LogSource};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchHit {
    pub line: usize,
    pub text: String,
    pub match_start: usize,
    pub match_end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub hits: Vec<SearchHit>,
    pub total_matches: usize,
    pub truncated: bool,
}

/// Lines between two remembered offsets.
pub const STRIDE: usize = 256;
const CHUNK: usize = 4 << 20;

#[derive(Debug, Clone)]
pub struct LineIndex {
    name: String,
    source: LogSource,
    size: u64,
    lines: usize,
    /// Byte offset of line `k * STRIDE + 1`.
    marks: Vec<u64>,
    container_kind: String,
    members: Vec<BundleMember>,
}

impl LineIndex {
    /// Index a plain file on disk by streaming it.
    pub fn from_file(path: &Path) -> Result<Self> {
        Self::from_disk_source(
            &path.display().to_string(),
            path,
            LogSource::File(path.to_path_buf()),
        )
    }

    fn from_disk_source(name: &str, disk_path: &Path, source: LogSource) -> Result<Self> {
        let mut f = File::open(disk_path)?;
        let mut buf = vec![0u8; CHUNK];
        let mut b = Builder::default();
        let mut base = 0u64;
        loop {
            let n = read_some(&mut f, &mut buf)?;
            if n == 0 {
                break;
            }
            b.feed(base, &buf[..n]);
            base += n as u64;
        }
        Ok(b.finish(name.to_owned(), base, source))
    }

    /// Build a [`LineIndex`] from an already prepared input (plain file,
    /// directory bundle, or archive).
    pub fn from_prepared(p: &PreparedInput) -> Result<Self> {
        let mut ix = match &p.source {
            LogSource::File(path) => {
                Self::from_disk_source(&p.display_name, path, p.source.clone())?
            }
            LogSource::Spool(s) => {
                Self::from_disk_source(&p.display_name, s.path(), p.source.clone())?
            }
            LogSource::Memory(bytes) => Self::from_bytes(&p.display_name, bytes.clone()),
        };
        ix.container_kind = p.container_kind.clone();
        ix.members = p.members.clone();
        Ok(ix)
    }

    /// Index bytes already in memory (decompressed input, clipboard).
    pub fn from_bytes(name: &str, bytes: Arc<Vec<u8>>) -> Self {
        let mut b = Builder::default();
        b.feed(0, &bytes);
        let size = bytes.len() as u64;
        b.finish(name.to_owned(), size, LogSource::Memory(bytes))
    }

    pub fn path(&self) -> &str {
        &self.name
    }
    pub fn size_bytes(&self) -> u64 {
        self.size
    }
    pub fn line_count(&self) -> usize {
        self.lines
    }
    pub fn source(&self) -> &LogSource {
        &self.source
    }
    pub fn container_kind(&self) -> &str {
        &self.container_kind
    }
    pub fn members(&self) -> &[BundleMember] {
        &self.members
    }

    /// Up to `limit` lines from 1-based line `first` on, cleaned.
    pub fn read_lines(&self, first: usize, limit: usize) -> Result<Vec<String>> {
        if first == 0 || first > self.lines.max(1) {
            return Err(CoreError::InvalidArgument(format!(
                "line {first} out of 1..={}",
                self.lines
            )));
        }
        let want = limit.min(self.lines + 1 - first);
        let mut out = Vec::with_capacity(want);
        if want == 0 {
            return Ok(out);
        }
        let k = (first - 1) / STRIDE;
        let skip = (first - 1) % STRIDE;
        let mut scratch = Vec::new();
        let mut take = |line: &[u8], out: &mut Vec<String>| {
            out.push(indexer::clean_line(line, &mut scratch).into_owned());
        };
        match &self.source {
            LogSource::Memory(bytes) => {
                let mut rest = &bytes[self.marks[k] as usize..];
                let mut seen = 0usize;
                while out.len() < want {
                    let (line, next) = match memchr::memchr(b'\n', rest) {
                        Some(i) => (&rest[..i], &rest[i + 1..]),
                        None => (rest, &rest[rest.len()..]),
                    };
                    if seen >= skip {
                        take(line, &mut out);
                    }
                    seen += 1;
                    rest = next;
                }
            }
            LogSource::File(_) | LogSource::Spool(_) => {
                let path = self.source.disk_path().expect("disk path");
                let mut f = File::open(path)?;
                f.seek(SeekFrom::Start(self.marks[k]))?;
                let mut r = std::io::BufReader::with_capacity(1 << 16, f);
                let mut line = Vec::new();
                let mut seen = 0usize;
                while out.len() < want {
                    line.clear();
                    let n = std::io::BufRead::read_until(&mut r, b'\n', &mut line)?;
                    if n == 0 {
                        break; // file shrank since it was indexed
                    }
                    if line.last() == Some(&b'\n') {
                        line.pop();
                    }
                    if seen >= skip {
                        take(&line, &mut out);
                    }
                    seen += 1;
                }
            }
        }
        Ok(out)
    }

    /// Streaming full-text or regex search over the entire file/spool/memory
    /// source without loading the whole file into RAM.
    pub fn search(
        &self,
        query: &str,
        is_regex: bool,
        case_sensitive: bool,
        max_matches: usize,
    ) -> Result<SearchResult> {
        if query.is_empty() || self.lines == 0 {
            return Ok(SearchResult {
                hits: Vec::new(),
                total_matches: 0,
                truncated: false,
            });
        }
        let limit = max_matches.clamp(1, 2000);
        let matcher = if !is_regex && case_sensitive {
            SearchMatcher::Plain(Box::new(memchr::memmem::Finder::new(query.as_bytes())))
        } else {
            let pat = if is_regex {
                query.to_owned()
            } else {
                regex::escape(query)
            };
            let re = regex::RegexBuilder::new(&pat)
                .case_insensitive(!case_sensitive)
                .build()
                .map_err(|e| CoreError::InvalidArgument(format!("invalid search pattern: {e}")))?;
            SearchMatcher::Regex(re)
        };

        let mut hits = Vec::new();
        let mut total_matches = 0usize;
        let mut truncated = false;
        let mut scratch = Vec::new();

        let mut visit = |line_no: usize, raw: &[u8]| -> bool {
            if let SearchMatcher::Plain(ref finder) = matcher
                && finder.find(raw).is_none()
            {
                return true;
            }
            let text = indexer::clean_line(raw, &mut scratch);
            let found = match &matcher {
                SearchMatcher::Plain(finder) => {
                    finder.find(text.as_bytes()).map(|s| (s, s + query.len()))
                }
                SearchMatcher::Regex(re) => re.find(&text).map(|m| (m.start(), m.end())),
            };
            if let Some((ms, me)) = found {
                total_matches += 1;
                if hits.len() < limit {
                    let (snippet, ns, ne) = clip_match_snippet(&text, ms, me, 1000);
                    hits.push(SearchHit {
                        line: line_no,
                        text: snippet,
                        match_start: ns,
                        match_end: ne,
                    });
                } else {
                    truncated = true;
                    return false;
                }
            }
            true
        };

        match &self.source {
            LogSource::Memory(bytes) => {
                let mut rest = bytes.as_slice();
                let mut line_no = 1usize;
                while !rest.is_empty() {
                    let (line, next) = match memchr::memchr(b'\n', rest) {
                        Some(i) => (&rest[..i], &rest[i + 1..]),
                        None => (rest, &rest[rest.len()..]),
                    };
                    if !visit(line_no, line) {
                        break;
                    }
                    line_no += 1;
                    rest = next;
                }
            }
            LogSource::File(_) | LogSource::Spool(_) => {
                let path = self.source.disk_path().expect("disk path");
                let f = File::open(path)?;
                let mut r = std::io::BufReader::with_capacity(256 << 10, f);
                let mut buf = Vec::with_capacity(4096);
                let mut line_no = 1usize;
                loop {
                    buf.clear();
                    let n = r.read_until(b'\n', &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if buf.last() == Some(&b'\n') {
                        buf.pop();
                    }
                    if !visit(line_no, &buf) {
                        break;
                    }
                    line_no += 1;
                }
            }
        }

        Ok(SearchResult {
            hits,
            total_matches,
            truncated,
        })
    }
}

enum SearchMatcher<'a> {
    Plain(Box<memchr::memmem::Finder<'a>>),
    Regex(regex::Regex),
}

fn clip_match_snippet(
    text: &str,
    ms: usize,
    me: usize,
    max_bytes: usize,
) -> (String, usize, usize) {
    if text.len() <= max_bytes {
        return (text.to_owned(), ms, me);
    }
    let mut start = ms.saturating_sub(max_bytes / 3);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + max_bytes).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    let slice = &text[start..end];
    let ns = ms.saturating_sub(start).min(slice.len());
    let ne = me.saturating_sub(start).min(slice.len());
    (slice.to_owned(), ns, ne)
}

#[derive(Default)]
struct Builder {
    lines: usize,
    marks: Vec<u64>,
    /// Bytes after the last `\n` seen so far.
    open: bool,
}

impl Builder {
    fn feed(&mut self, base: u64, chunk: &[u8]) {
        let mut start = 0usize;
        for nl in memchr::memchr_iter(b'\n', chunk) {
            if !self.open {
                self.begin(base + start as u64);
            }
            self.open = false;
            start = nl + 1;
        }
        if start < chunk.len() && !self.open {
            self.begin(base + start as u64);
            self.open = true;
        }
    }

    fn begin(&mut self, offset: u64) {
        if self.lines.is_multiple_of(STRIDE) {
            self.marks.push(offset);
        }
        self.lines += 1;
    }

    fn finish(mut self, name: String, size: u64, source: LogSource) -> LineIndex {
        if self.marks.is_empty() {
            self.marks.push(0);
        }
        LineIndex {
            name,
            source,
            size,
            lines: self.lines,
            marks: self.marks,
            container_kind: "file".to_owned(),
            members: Vec::new(),
        }
    }
}

fn read_some(r: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::ExactAssigner;

    fn all(ix: &LineIndex) -> Vec<String> {
        ix.read_lines(1, usize::MAX).unwrap()
    }

    #[test]
    fn counts_like_the_indexer() {
        for text in [
            "",
            "a",
            "a\n",
            "a\nb",
            "a\n\nb\n",
            "\n\n",
            "x\r\ny\r\n",
            "\x1b[31mred\x1b[0m\nz",
        ] {
            let ix = LineIndex::from_bytes("t", Arc::new(text.as_bytes().to_vec()));
            let f = indexer::index_bytes(
                "t",
                text.as_bytes().to_vec(),
                &indexer::IndexOptions::default(),
                &mut ExactAssigner::default(),
            )
            .unwrap();
            assert_eq!(ix.line_count(), f.meta.total_raw_lines, "{text:?}");
        }
    }

    #[test]
    fn reads_any_page_from_memory_and_file() {
        let mut text = String::new();
        for i in 1..=1000 {
            text.push_str(&format!("line {i}\r\n"));
            if i % 7 == 0 {
                text.push('\n'); // empty lines count
            }
        }
        text.push_str("tail without newline");
        let expect: Vec<String> = text
            .split('\n')
            .map(|l| l.trim_end_matches('\r').to_owned())
            .collect();

        let dir = std::env::temp_dir().join(format!("lf_line_index_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.log");
        std::fs::write(&p, &text).unwrap();
        let from_file = LineIndex::from_file(&p).unwrap();
        let from_mem = LineIndex::from_bytes("x", Arc::new(text.clone().into_bytes()));
        for ix in [&from_file, &from_mem] {
            assert_eq!(ix.line_count(), expect.len());
            assert_eq!(all(ix), expect);
            for first in [1, 2, 255, 256, 257, 512, 513, expect.len()] {
                let got = ix.read_lines(first, 3).unwrap();
                let want: Vec<String> = expect[first - 1..].iter().take(3).cloned().collect();
                assert_eq!(got, want, "first {first}");
            }
            assert!(ix.read_lines(0, 1).is_err());
            assert!(ix.read_lines(expect.len() + 1, 1).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chunk_boundaries_do_not_matter() {
        let text = b"ab\ncd\n\nef";
        let mut b = Builder::default();
        for (i, c) in text.iter().enumerate() {
            b.feed(i as u64, std::slice::from_ref(c));
        }
        let ix = b.finish(
            "t".into(),
            text.len() as u64,
            LogSource::Memory(Arc::new(text.to_vec())),
        );
        assert_eq!(ix.line_count(), 4);
        assert_eq!(all(&ix), vec!["ab", "cd", "", "ef"]);
    }

    #[test]
    fn empty_file() {
        let ix = LineIndex::from_bytes("t", Arc::new(Vec::new()));
        assert_eq!(ix.line_count(), 0);
        assert!(ix.read_lines(1, 5).unwrap().is_empty());
    }

    #[test]
    fn search_plain_regex_and_truncation() {
        let text =
            "2026-12-07 INFO ok\n2026-12-07 ERROR timeout code=504\n2026-12-07 error retry\n";
        let dir = std::env::temp_dir().join(format!("lf_search_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("s.log");
        std::fs::write(&p, text).unwrap();

        let ix_file = LineIndex::from_file(&p).unwrap();
        let ix_mem = LineIndex::from_bytes("s.log", Arc::new(text.as_bytes().to_vec()));
        for ix in [&ix_file, &ix_mem] {
            let r1 = ix.search("ERROR", false, true, 50).unwrap();
            assert_eq!(r1.hits.len(), 1);
            assert_eq!(r1.hits[0].line, 2);

            let r2 = ix.search("error", false, false, 50).unwrap();
            assert_eq!(r2.hits.len(), 2);

            let r3 = ix.search(r"code=\d{3}", true, true, 50).unwrap();
            assert_eq!(r3.hits.len(), 1);
            assert_eq!(r3.hits[0].line, 2);

            let r4 = ix.search("error", false, false, 1).unwrap();
            assert_eq!(r4.hits.len(), 1);
            assert!(r4.truncated);

            assert!(ix.search("[unclosed", true, false, 10).is_err());
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
