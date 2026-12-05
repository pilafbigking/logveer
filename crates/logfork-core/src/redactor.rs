//! Local reversible redaction before anything leaves the machine.
//! Covers IPv4/IPv6, emails, tokens / API keys / JWT / bearer, IMEI/IMSI,
//! MAC addresses, user home paths, and user-supplied extra patterns.
//! Owner: wave 1 module D.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RedactKind {
    Ipv4,
    Ipv6,
    Email,
    Token,
    Imei,
    Imsi,
    Mac,
    UserPath,
    Custom,
}

#[derive(Debug, Clone, Default)]
pub struct RedactorConfig {
    /// Kinds to skip.
    pub disabled: Vec<RedactKind>,
    /// Extra regexes, redacted as `Custom`.
    pub extra_patterns: Vec<String>,
}

/// Stateful redactor: the same original value always maps to the same
/// placeholder (e.g. `<IP_1>`) within one redactor, so evidence stays readable
/// and AI answers can be mapped back with `restore`.
pub struct Redactor {
    // Implementation-defined fields.
}

impl Redactor {
    pub fn new(config: RedactorConfig) -> crate::Result<Self> {
        let _ = config;
        todo!("module D: Redactor::new")
    }

    pub fn redact(&mut self, text: &str) -> String {
        let _ = text;
        todo!("module D: redact")
    }

    /// Replace placeholders produced by this redactor with the originals.
    pub fn restore(&self, text: &str) -> String {
        let _ = text;
        todo!("module D: restore")
    }

    /// (kind, placeholder, original) for showing the user what was hidden.
    pub fn mappings(&self) -> Vec<(RedactKind, String, String)> {
        todo!("module D: mappings")
    }
}
