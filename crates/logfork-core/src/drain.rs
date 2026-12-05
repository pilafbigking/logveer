//! Drain-style template clustering shared across all files of one analysis,
//! plus per-file numeric parameter statistics for drift detection.
//! Owner: wave 1 module B.

use crate::TemplateAssigner;

#[derive(Debug, Clone)]
pub struct DrainConfig {
    /// Parse tree depth (Drain paper default 4).
    pub depth: usize,
    /// Similarity threshold for joining an existing cluster (0..1).
    pub sim_threshold: f32,
    pub max_children: usize,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            depth: 4,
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

pub struct Drain {
    pub config: DrainConfig,
    // Implementation-defined fields.
}

impl Drain {
    pub fn new(config: DrainConfig) -> Self {
        let _ = config;
        todo!("module B: Drain::new")
    }

    /// Number of templates created so far. Ids are `0..template_count()`.
    pub fn template_count(&self) -> usize {
        todo!("module B")
    }

    /// Current pattern of a template, variables shown as `<*>`.
    pub fn template_pattern(&self, template_id: u32) -> &str {
        let _ = template_id;
        todo!("module B")
    }

    /// Numeric slot statistics for (template, file). Slot i = i-th numeric
    /// variable position in the template. Empty when the file never hit it.
    pub fn numeric_stats(&self, template_id: u32, file_idx: usize) -> &[SlotStats] {
        let _ = (template_id, file_idx);
        todo!("module B")
    }
}

impl TemplateAssigner for Drain {
    fn assign(&mut self, file_idx: usize, message: &str) -> u32 {
        let _ = (file_idx, message);
        todo!("module B: Drain::assign")
    }
}
