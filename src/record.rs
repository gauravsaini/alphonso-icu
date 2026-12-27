//! Canonical [`IcuRecord`] schema and systemd journal native wire encoding.
//!
//! One redacted [`IcuRecord`] feeds every sink (`journald`, `fmt`, `jsonl`, flight ring).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::ProcessIdentity;
use crate::redact::FieldValue;

/// Severity level mapped to syslog / systemd `PRIORITY` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Trace severity (syslog priority 7).
    Trace,
    /// Debug severity (syslog priority 7).
    Debug,
    /// Info severity (syslog priority 6).
    Info,
    /// Warn severity (syslog priority 4).
    Warn,
    /// Error severity (syslog priority 3).
    Error,
}

impl Severity {
    /// Converts a `tracing::Level` into [`Severity`].
    #[must_use]
    pub fn from_tracing(level: &tracing::Level) -> Self {
        match *level {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            tracing::Level::DEBUG => Self::Debug,
            tracing::Level::TRACE => Self::Trace,
        }
    }

    /// Returns the syslog / systemd journal `PRIORITY` integer string.
    #[must_use]
    pub const fn syslog_priority(self) -> &'static str {
        match self {
            Self::Error => "3",
            Self::Warn => "4",
            Self::Info => "6",
            Self::Debug | Self::Trace => "7",
        }
    }

    /// Returns the uppercase ASCII severity label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Parses a case-insensitive severity label (`TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "TRACE" => Some(Self::Trace),
            "DEBUG" => Some(Self::Debug),
            "INFO" => Some(Self::Info),
            "WARN" | "WARNING" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Standardized outcome value for operations and boundary events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Operation succeeded.
    Ok,
    /// Operation failed with an error.
    Err,
    /// Operation was rejected cleanly at a validation or security boundary.
    Rejected,
    /// Operation timed out.
    Timeout,
    /// Operation was cancelled.
    Cancelled,
    /// Primary path failed and deterministic fallback succeeded.
    Fallback,
}

impl Outcome {
    /// Returns the canonical lowercase string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Err => "err",
            Self::Rejected => "rejected",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Fallback => "fallback",
        }
    }
}

/// Canonical redacted telemetry record emitted across all Alphonso Desktop sinks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IcuRecord {
    /// Realtime wall-clock timestamp in Unix milliseconds.
    pub ts_unix_ms: u64,
    /// `CLOCK_MONOTONIC` timestamp in nanoseconds.
    pub mono_ns: u64,
    /// `CLOCK_BOOTTIME` timestamp in nanoseconds (advances across suspend).
    pub boot_ns: u64,
    /// Severity level.
    pub level: Severity,
    /// Registered taxonomy event name (or `None` for legacy/untyped tracing logs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// Rust tracing target (crate::module).
    pub target: String,
    /// Optional source file:line callsite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callsite: Option<String>,
    /// Process name (`alphonso-comp`, `alphonso-session`, etc.).
    pub proc_name: String,
    /// Process version.
    pub version: String,
    /// Operating system PID.
    pub pid: u32,
    /// Supervisor restart generation.
    pub generation: u32,
    /// 128-bit session identifier.
    pub session_id: String,
    /// Kernel boot identifier.
    pub boot_id: String,
    /// Active operation correlation ID, if inside an operation span.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_id: Option<String>,
    /// Parent cross-process operation ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_op: Option<String>,
    /// Active span names from outermost to innermost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub span_stack: Vec<String>,
    /// Redacted human-readable message.
    pub message: String,
    /// Redacted structured key-value fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, FieldValue>,
}

impl IcuRecord {
    /// Estimates the serialized memory footprint of this record in bytes for ring accounting.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let mut size = 192
            + self.target.len()
            + self.proc_name.len()
            + self.session_id.len()
            + self.boot_id.len()
            + self.message.len();
        if let Some(ref ev) = self.event {
            size += ev.len();
        }
        if let Some(ref op) = self.op_id {
            size += op.len();
        }
        if let Some(ref cs) = self.callsite {
            size += cs.len();
        }
        for s in &self.span_stack {
            size += s.len() + 8;
        }
        for (k, v) in &self.fields {
            size += k.len() + 16;
            if let FieldValue::Str(s) = v {
                size += s.len();
            }
        }
        size
    }

    /// Creates a minimal record stamped with process identity and clocks.
    #[must_use]
    pub fn new(
        identity: &ProcessIdentity,
        ts_unix_ms: u64,
        mono_ns: u64,
        boot_ns: u64,
        level: Severity,
        target: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            ts_unix_ms,
            mono_ns,
            boot_ns,
            level,
            event: None,
            target: target.into(),
            callsite: None,
            proc_name: identity.proc_name.clone(),
            version: identity.version.clone(),
            pid: identity.pid,
            generation: identity.generation,
            session_id: identity.session_id.clone(),
            boot_id: identity.boot_id.clone(),
            op_id: None,
            parent_op: identity.parent_op_id.clone(),
            span_stack: Vec::new(),
            message: message.into(),
            fields: BTreeMap::new(),
        }
    }
}

/// Converts a redacted [`IcuRecord`] into systemd journal structured `(KEY, VALUE)` fields.
#[must_use]
pub fn to_journald_fields(record: &IcuRecord) -> Vec<(String, Vec<u8>)> {
    let mut fields: Vec<(String, Vec<u8>)> = Vec::with_capacity(14 + record.fields.len());
    fields.push((
        "PRIORITY".to_owned(),
        record.level.syslog_priority().as_bytes().to_vec(),
    ));
    fields.push(("MESSAGE".to_owned(), record.message.as_bytes().to_vec()));
    fields.push((
        "SYSLOG_IDENTIFIER".to_owned(),
        record.proc_name.as_bytes().to_vec(),
    ));
    fields.push((
        "ALPHONSO_PROC".to_owned(),
        record.proc_name.as_bytes().to_vec(),
    ));
    fields.push((
        "ALPHONSO_VERSION".to_owned(),
        record.version.as_bytes().to_vec(),
    ));
    fields.push((
        "ALPHONSO_SESSION_ID".to_owned(),
        record.session_id.as_bytes().to_vec(),
    ));
    fields.push((
        "ALPHONSO_GEN".to_owned(),
        record.generation.to_string().into_bytes(),
    ));
    fields.push((
        "ALPHONSO_TARGET".to_owned(),
        record.target.as_bytes().to_vec(),
    ));
    fields.push((
        "ALPHONSO_MONO_NS".to_owned(),
        record.mono_ns.to_string().into_bytes(),
    ));
    fields.push((
        "ALPHONSO_BOOT_NS".to_owned(),
        record.boot_ns.to_string().into_bytes(),
    ));
    if let Some(ref ev) = record.event {
        fields.push(("ALPHONSO_EVENT".to_owned(), ev.as_bytes().to_vec()));
    }
    if let Some(ref op) = record.op_id {
        fields.push(("ALPHONSO_OP_ID".to_owned(), op.as_bytes().to_vec()));
    }
    if let Some(ref pop) = record.parent_op {
        fields.push(("ALPHONSO_PARENT_OP".to_owned(), pop.as_bytes().to_vec()));
    }
    if let Some(ref cs) = record.callsite {
        fields.push(("CODE_LINE_REF".to_owned(), cs.as_bytes().to_vec()));
    }
    for (k, v) in &record.fields {
        let jkey = sanitize_journald_key(k);
        let jval = field_value_to_string(v);
        fields.push((jkey, jval.into_bytes()));
    }
    fields
}

/// Encodes `(KEY, VALUE)` pairs into systemd's native journal datagram wire protocol.
///
/// Single-line values without `\n` or `\0` encode as `KEY=VALUE\n`.
/// Multiline or binary values encode as `KEY\n` + 8-byte little-endian length + raw bytes + `\n`.
#[must_use]
pub fn encode_journald_payload(fields: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    for (key, value) in fields {
        if key.is_empty() {
            continue;
        }
        let is_simple = !value.iter().any(|&b| b == b'\n' || b == 0);
        if is_simple {
            out.extend_from_slice(key.as_bytes());
            out.push(b'=');
            out.extend_from_slice(value);
            out.push(b'\n');
        } else {
            out.extend_from_slice(key.as_bytes());
            out.push(b'\n');
            let len = value.len() as u64;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(value);
            out.push(b'\n');
        }
    }
    out
}

fn sanitize_journald_key(key: &str) -> String {
    let mut out = String::with_capacity(11 + key.len());
    out.push_str("ALPHONSO_F_");
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

/// Formats a [`FieldValue`] cleanly for human or journald display.
#[must_use]
pub fn field_value_to_string(v: &FieldValue) -> String {
    match v {
        FieldValue::Str(s) => s.clone(),
        FieldValue::Int(i) => i.to_string(),
        FieldValue::Uint(u) => u.to_string(),
        FieldValue::Float(f) => format!("{f:.3}"),
        FieldValue::Bool(b) => b.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journald_wire_encodes_single_and_multiline_fields() {
        let fields = vec![
            ("PRIORITY".to_owned(), b"6".to_vec()),
            ("MESSAGE".to_owned(), b"line1\nline2".to_vec()),
        ];
        let payload = encode_journald_payload(&fields);
        let mut expected = Vec::new();
        expected.extend_from_slice(b"PRIORITY=6\n");
        expected.extend_from_slice(b"MESSAGE\n");
        expected.extend_from_slice(&(11_u64).to_le_bytes());
        expected.extend_from_slice(b"line1\nline2\n");
        assert_eq!(payload, expected);
    }
}
