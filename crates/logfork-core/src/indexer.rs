//! Streaming offset index over plain text, `.gz` and `.zip` inputs, with ANSI
//! stripping, non-UTF-8 tolerance and multi-line entry merging.
//! Owner: wave 1 module A.

use crate::models::{IndexedLogFile, LogSource};
use crate::{Result, TemplateAssigner};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct IndexOptions {
    /// Index of this file within the analysis (passed to the assigner).
    pub file_idx: usize,
    /// Max number of continuation lines merged into one entry.
    pub max_lines_per_entry: usize,
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            file_idx: 0,
            max_lines_per_entry: 200,
        }
    }
}

/// Index a file on disk. Detects `.gz` / `.zip` by magic bytes, not extension.
/// For a `.zip` with several members, index the largest text member.
pub fn index_path(
    path: &Path,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    let _ = (path, opts, assigner);
    todo!("module A: index_path")
}

/// Index in-memory bytes (clipboard paste, tests). `name` goes to `meta.path`.
pub fn index_bytes(
    name: &str,
    bytes: Vec<u8>,
    opts: &IndexOptions,
    assigner: &mut dyn TemplateAssigner,
) -> Result<IndexedLogFile> {
    let _ = (name, bytes, opts, assigner);
    todo!("module A: index_bytes")
}

/// Text of one entry (all its lines, ANSI stripped, lossy UTF-8).
pub fn read_entry_text(file: &IndexedLogFile, entry: usize) -> Result<String> {
    let _ = (file, entry);
    todo!("module A: read_entry_text")
}

/// Message part of one entry (prefix removed), as passed to the assigner.
pub fn read_entry_message(file: &IndexedLogFile, entry: usize) -> Result<String> {
    let _ = (file, entry);
    todo!("module A: read_entry_message")
}

/// Convenience for callers that need the raw source.
pub fn source_of(file: &IndexedLogFile) -> &LogSource {
    &file.source
}
