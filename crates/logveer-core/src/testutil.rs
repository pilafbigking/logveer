//! Test helpers that do not depend on the real indexer, so modules can be
//! tested in parallel. Enabled for this crate's tests and via the `testutil`
//! feature for other crates.

use crate::TemplateAssigner;
use crate::models::{FileIndexMeta, IndexedLogFile, LogSource};
use std::collections::HashMap;
use std::sync::Arc;

/// Build an `IndexedLogFile` from (timestamp ms, module, message) entries,
/// one line per entry, assigning templates through `assigner`.
pub fn mock_file(
    name: &str,
    file_idx: usize,
    entries: &[(Option<i64>, Option<&str>, &str)],
    assigner: &mut dyn TemplateAssigner,
) -> IndexedLogFile {
    let mut bytes = Vec::new();
    let mut entry_offsets = Vec::with_capacity(entries.len());
    let mut entry_raw_line_no = Vec::with_capacity(entries.len());
    let mut entry_timestamps = crate::models::Timestamps::default();
    let mut entry_templates = Vec::with_capacity(entries.len());
    let mut entry_modules = crate::models::Tags::default();
    let mut template_index: HashMap<u32, Vec<u32>> = HashMap::new();

    for (i, (ts, module, msg)) in (0u32..).zip(entries) {
        let start = bytes.len() as u64;
        bytes.extend_from_slice(msg.as_bytes());
        entry_offsets.push((start, msg.len() as u32));
        bytes.push(b'\n');
        entry_raw_line_no.push(i + 1);
        entry_timestamps.push(*ts);
        entry_modules.push(*module);
        let t = assigner.assign(file_idx, msg);
        entry_templates.push(t);
        template_index.entry(t).or_default().push(i);
    }

    let ts: Vec<i64> = entry_timestamps.iter().flatten().collect();
    IndexedLogFile {
        meta: FileIndexMeta {
            path: name.to_owned(),
            size_bytes: bytes.len() as u64,
            total_entries: entries.len(),
            total_raw_lines: entries.len(),
            start_timestamp_ms: ts.first().copied(),
            end_timestamp_ms: ts.last().copied(),
            container_kind: "memory".to_owned(),
            members: Vec::new(),
            low_memory: false,
            skipped_members: Vec::new(),
            bugreport: None,
        },
        source: LogSource::Memory(Arc::new(bytes)),
        entry_offsets,
        entry_raw_line_no,
        entry_timestamps,
        entry_templates,
        entry_modules,
        template_index,
    }
}

/// Trivial assigner for tests that should not depend on Drain: messages with
/// digits replaced by `#` share a template.
#[derive(Default)]
pub struct ExactAssigner {
    ids: HashMap<String, u32>,
}

impl ExactAssigner {
    pub fn pattern_of(&self, id: u32) -> Option<&str> {
        self.ids
            .iter()
            .find(|(_, v)| **v == id)
            .map(|(k, _)| k.as_str())
    }
}

impl TemplateAssigner for ExactAssigner {
    fn assign(&mut self, _file_idx: usize, message: &str) -> u32 {
        let key: String = message
            .chars()
            .map(|c| if c.is_ascii_digit() { '#' } else { c })
            .collect();
        let next = self.ids.len() as u32;
        *self.ids.entry(key).or_insert(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_file_builds_consistent_index() {
        let mut a = ExactAssigner::default();
        let f = mock_file(
            "x",
            0,
            &[
                (Some(1), Some("net"), "connect 1"),
                (Some(5), None, "connect 2"),
                (None, None, "boom"),
            ],
            &mut a,
        );
        assert_eq!(f.meta.total_entries, 3);
        assert_eq!(f.entry_templates[0], f.entry_templates[1]);
        assert_ne!(f.entry_templates[0], f.entry_templates[2]);
        assert_eq!(f.template_index[&f.entry_templates[0]], vec![0, 1]);
        assert_eq!(f.meta.end_timestamp_ms, Some(5));
    }
}
