//! Canonical error types and the [`Diagnostic`] trait for Alphonso Desktop.
//!
//! Every library crate implements [`Diagnostic`] with an exhaustive `match` on its
//! error kind so new error variants cannot ship unclassified.

use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

/// High-level semantic classification of an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// Temporary condition that may succeed on retry (for example `EAGAIN` or bus reconnect).
    Transient,
    /// Host, device, driver, permission, or external service condition outside our process.
    Environment,
    /// Invalid user input, protocol frame, or configuration supplied by a caller.
    InvalidInput,
    /// Quota, memory, queue capacity, file descriptor, or disk limit reached.
    ResourceExhausted,
    /// Authentication, authorization, lock, or sandbox boundary enforcement.
    Security,
    /// Internal invariant or logic defect in Alphonso code.
    Bug,
}

impl ErrorClass {
    /// Returns the stable lowercase label used in structured telemetry fields.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::Environment => "environment",
            Self::InvalidInput => "invalid_input",
            Self::ResourceExhausted => "resource_exhausted",
            Self::Security => "security",
            Self::Bug => "bug",
        }
    }
}

/// Recommended or executed recovery strategy for an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recovery {
    /// Operation should be retried (typically with bounded backoff).
    Retry,
    /// Subsystem fell back to an alternative implementation (for example GPU to CPU).
    Fallback,
    /// Subsystem continues running in degraded mode with reduced functionality.
    Degrade,
    /// Current operation fails cleanly while the process remains healthy.
    FailOp,
    /// Process cannot continue safely and must terminate cleanly for supervision.
    FailProcess,
}

impl Recovery {
    /// Returns the stable lowercase label used in structured telemetry fields.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Fallback => "fallback",
            Self::Degrade => "degrade",
            Self::FailOp => "fail_op",
            Self::FailProcess => "fail_process",
        }
    }
}

/// Diagnostic contract implemented by every Alphonso Desktop error type.
pub trait Diagnostic: Error {
    /// Stable, never-reused machine error code (for example `"SESSION.RETRY_EXHAUSTED"`).
    fn code(&self) -> &'static str;

    /// High-level semantic classification of this error.
    fn class(&self) -> ErrorClass;

    /// Recovery posture for this error.
    fn recovery(&self) -> Recovery;

    /// Whether this error represents expected boundary rejection rather than a fault.
    fn is_expected(&self) -> bool {
        matches!(self.class(), ErrorClass::InvalidInput | ErrorClass::Security)
            && matches!(self.recovery(), Recovery::FailOp)
    }
}

/// Walks an error's [`Error::source`] chain into a bounded vector of display strings.
#[must_use]
pub fn error_chain(err: &(dyn Error + 'static)) -> Vec<String> {
    const MAX_CHAIN_DEPTH: usize = 16;
    let mut chain = Vec::new();
    let mut current: Option<&(dyn Error + 'static)> = Some(err);
    while let Some(e) = current {
        if chain.len() >= MAX_CHAIN_DEPTH {
            break;
        }
        chain.push(e.to_string());
        current = e.source();
    }
    chain
}

/// Classification of errors produced by `alphonso-icu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IcuErrorKind {
    /// Filesystem or operating system I/O failure.
    Io,
    /// Invalid configuration, environment variable, or CLI argument.
    InvalidConfig,
    /// Event name violated grammar or was absent from the taxonomy registry.
    Taxonomy,
    /// JSON or wire serialization/deserialization error.
    Serialization,
    /// Systemd journal native socket transmission error.
    Journald,
    /// Diagnostic or crash bundle creation/retention failure.
    Bundle,
    /// MCP JSON-RPC protocol or tool dispatch failure.
    Mcp,
    /// Dynamic `EnvFilter` directive parse or reload failure.
    FilterReload,
    /// Internal ICU subsystem error.
    Internal,
}

/// Canonical error struct returned by `alphonso-icu` operations.
#[derive(Debug)]
pub struct IcuError {
    kind: IcuErrorKind,
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl IcuError {
    /// Creates a new ICU error with the given kind and message.
    #[must_use]
    pub fn new(kind: IcuErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    /// Creates a new ICU error wrapping a source error.
    #[must_use]
    pub fn with_source(
        kind: IcuErrorKind,
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    /// Returns the error classification kind.
    #[must_use]
    pub const fn kind(&self) -> IcuErrorKind {
        self.kind
    }
}

impl fmt::Display for IcuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl Error for IcuError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn Error + 'static))
    }
}

impl Diagnostic for IcuError {
    fn code(&self) -> &'static str {
        match self.kind {
            IcuErrorKind::Io => "ICU.IO",
            IcuErrorKind::InvalidConfig => "ICU.INVALID_CONFIG",
            IcuErrorKind::Taxonomy => "ICU.TAXONOMY",
            IcuErrorKind::Serialization => "ICU.SERIALIZATION",
            IcuErrorKind::Journald => "ICU.JOURNALD",
            IcuErrorKind::Bundle => "ICU.BUNDLE",
            IcuErrorKind::Mcp => "ICU.MCP",
            IcuErrorKind::FilterReload => "ICU.FILTER_RELOAD",
            IcuErrorKind::Internal => "ICU.INTERNAL",
        }
    }

    fn class(&self) -> ErrorClass {
        match self.kind {
            IcuErrorKind::Io | IcuErrorKind::Journald => ErrorClass::Environment,
            IcuErrorKind::InvalidConfig | IcuErrorKind::FilterReload | IcuErrorKind::Mcp => {
                ErrorClass::InvalidInput
            }
            IcuErrorKind::Taxonomy | IcuErrorKind::Internal => ErrorClass::Bug,
            IcuErrorKind::Serialization | IcuErrorKind::Bundle => ErrorClass::Environment,
        }
    }

    fn recovery(&self) -> Recovery {
        match self.kind {
            IcuErrorKind::Journald => Recovery::Fallback,
            IcuErrorKind::Io
            | IcuErrorKind::InvalidConfig
            | IcuErrorKind::Taxonomy
            | IcuErrorKind::Serialization
            | IcuErrorKind::Bundle
            | IcuErrorKind::Mcp
            | IcuErrorKind::FilterReload
            | IcuErrorKind::Internal => Recovery::FailOp,
        }
    }
}

impl From<std::io::Error> for IcuError {
    fn from(err: std::io::Error) -> Self {
        let msg = err.to_string();
        Self::with_source(IcuErrorKind::Io, msg, err)
    }
}

impl From<serde_json::Error> for IcuError {
    fn from(err: serde_json::Error) -> Self {
        let msg = err.to_string();
        Self::with_source(IcuErrorKind::Serialization, msg, err)
    }
}

/// Convenience result alias for `alphonso-icu`.
pub type IcuResult<T> = Result<T, IcuError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_error_chain_walks_sources() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "missing file");
        let icu_err = IcuError::with_source(IcuErrorKind::Bundle, "bundle read failed", io_err);
        assert_eq!(icu_err.code(), "ICU.BUNDLE");
        assert_eq!(icu_err.class(), ErrorClass::Environment);
        assert_eq!(icu_err.recovery(), Recovery::FailOp);
        let chain = error_chain(&icu_err);
        assert_eq!(chain.len(), 2);
        assert!(chain[0].contains("bundle read failed"));
        assert!(chain[1].contains("missing file"));
    }
}
