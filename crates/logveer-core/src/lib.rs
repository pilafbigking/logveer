//! Logveer core engine: indexing, template clustering, semantic diff,
//! cross-file segment matching and local redaction. No Tauri dependency.
//!
//! Module ownership in phase 1 (see AGENTS.md): each module is developed on its
//! own branch; public signatures declared here are the contract between them.
//! Change a signature only together with every caller, and say so in the report.

pub mod activation;
pub mod analysis;
pub mod bugreport;
pub mod bundle;
pub mod clues;
pub mod decoder;
pub mod diff_engine;
pub mod domain;
pub mod drain;
pub mod error;
pub mod hint;
pub mod incidents;
pub mod indexer;
pub mod license;
pub mod line_index;
pub mod models;
pub mod modem;
pub mod redactor;
pub mod scenarios;
pub mod segment_matcher;
pub mod synth;
pub mod timestamp;

#[cfg(any(test, feature = "testutil"))]
pub mod testutil;

pub use error::{CoreError, Result};

/// Assigns a template id to one log message (the part of an entry after the
/// timestamp / pid / module prefix, continuation lines included).
///
/// `file_idx` identifies the file inside one analysis (good files first in
/// `good_paths` order, then the bad file). Implementations may record
/// per-file statistics (counts, numeric slot values) keyed by it.
///
/// Template ids must be stable across files within one assigner, so that the
/// same message shape in a good and a bad file gets the same id.
pub trait TemplateAssigner {
    fn assign(&mut self, file_idx: usize, message: &str) -> u32;

    /// The Drain behind this assigner, if any. The indexer then prepares
    /// messages on worker threads and commits them in order
    /// ([`drain::Drain::commit`]), with the same result as `assign`.
    fn as_drain(&mut self) -> Option<&mut drain::Drain> {
        None
    }
}
