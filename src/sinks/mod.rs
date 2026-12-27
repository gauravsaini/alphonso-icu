//! Output sinks and shared atomic JSON file writer.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::error::IcuResult;

/// Human-readable stderr formatter for TTY and non-journald fallback.
pub mod fmt;
/// Pure-Rust systemd journal native wire protocol sink (`/run/systemd/journal/socket`).
pub mod journald;
/// Atomic line-delimited JSONL sink (`ALPHONSO_ICU_SINK=jsonl:<path>`).
pub mod jsonl;

pub use self::fmt::{emit_stderr, format_record_line};
pub use self::journald::JournaldSink;
pub use self::jsonl::JsonlSink;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Writes `value` as pretty JSON to `path` atomically using a unique `pid+seq` temp file + rename.
///
/// # Errors
///
/// Returns [`crate::error::IcuError`] on filesystem or serialization failure.
pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> IcuResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let encoded = serde_json::to_vec_pretty(value)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("icu");
    let tmp = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp, encoded)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
