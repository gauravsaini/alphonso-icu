//! Line-delimited JSONL sink (`ALPHONSO_ICU_SINK=jsonl:<path>`) for tests and E2E gates.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, TryLockError};

use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::record::IcuRecord;

/// Thread-safe JSONL file sink appending one redacted [`IcuRecord`] per line.
#[derive(Debug)]
pub struct JsonlSink {
    file: Mutex<File>,
}

impl JsonlSink {
    /// Opens or creates `path` in append mode.
    ///
    /// # Errors
    ///
    /// Returns [`IcuErrorKind::Io`] if parent directories or file cannot be opened.
    pub fn open(path: impl AsRef<Path>) -> IcuResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    /// Appends one serialized JSON line for `record`.
    ///
    /// # Errors
    ///
    /// Returns [`IcuError`] on serialization or write failure.
    pub fn emit(&self, record: &IcuRecord) -> IcuResult<()> {
        let mut line = serde_json::to_string(record)?;
        line.push('\n');
        let mut guard = self
            .file
            .lock()
            .map_err(|_| IcuError::new(IcuErrorKind::Internal, "jsonl sink mutex poisoned"))?;
        guard.write_all(line.as_bytes())?;
        Ok(())
    }

    /// Best-effort non-blocking write used inside the panic hook (never deadlocks).
    pub(crate) fn try_emit_nonblocking(&self, record: &IcuRecord) {
        let Ok(mut line) = serde_json::to_string(record) else {
            return;
        };
        line.push('\n');
        let mut guard = match self.file.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let _ = guard.write_all(line.as_bytes());
    }
}
