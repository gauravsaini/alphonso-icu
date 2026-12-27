//! Human-readable `stderr` formatter for TTY, fallback, and `ALPHONSO_ICU_STDERR=1` tee.
//!
//! Always writes strictly to `stderr` (never `stdout`) so stdio MCP servers and CLI
//! binaries never corrupt protocol streams.

use std::fmt::Write as FmtWrite;
use std::io::{self, Write};

use crate::record::{IcuRecord, field_value_to_string};

/// Pure formatter converting a redacted [`IcuRecord`] into a single human-readable line.
#[must_use]
pub fn format_record_line(record: &IcuRecord) -> String {
    let mut line = String::with_capacity(160);
    let secs = record.ts_unix_ms / 1000;
    let ms = record.ts_unix_ms % 1000;
    let _ = write!(
        line,
        "[{secs}.{ms:03}] {:<5} {}[{}]",
        record.level.as_str(),
        record.proc_name,
        record.pid
    );
    if let Some(ref ev) = record.event {
        let _ = write!(line, " event={ev}");
    }
    if let Some(ref op) = record.op_id {
        let _ = write!(line, " op={op}");
    }
    let _ = write!(line, " {}", record.message);
    for (k, v) in &record.fields {
        let _ = write!(line, " {k}={}", field_value_to_string(v));
    }
    line.push('\n');
    line
}

/// Writes one formatted [`IcuRecord`] line to `stderr`.
pub fn emit_stderr(record: &IcuRecord) {
    let line = format_record_line(record);
    let mut err = io::stderr().lock();
    let _ = err.write_all(line.as_bytes());
}
