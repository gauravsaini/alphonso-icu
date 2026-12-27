//! Pure runtime blind-spot detectors powering `alphonso-icu reflect`.
//!
//! Whenever emitted telemetry fails to explain an error, stall, exit, or latency
//! spike, ICU records a structured [`GapEntry`] keyed by `(kind, callsite)` so
//! engineers and agents receive a concrete instrumentation backlog.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::IcuResult;
use crate::record::{IcuRecord, Severity};
use crate::taxonomy::lookup_event;

/// Seven canonical classes of observability blind spots detected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapKind {
    /// `ERROR` or `WARN` emitted with no enclosing operation span (`op_id`).
    OrphanError,
    /// Span exceeded its latency budget while child spans explained `< 50%` of its duration.
    UnexplainedLatency,
    /// Supervised child exited abnormally with no `ERROR` emitted in its final window.
    SilentExit,
    /// Error event lacked a structured `Diagnostic` `err.code`.
    UnclassifiedError,
    /// Event emitted an `event = "..."` name missing from `taxonomy::EVENTS`.
    UnknownEvent,
    /// Telemetry itself dropped records (flight ring eviction or S2 child log drops).
    DroppedTelemetry,
    /// Heartbeat watchdog detected a stall while loop phase was `"unknown"`.
    StallUnattributed,
}

impl GapKind {
    /// Returns the canonical dot-separated gap identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrphanError => "gap.orphan_error",
            Self::UnexplainedLatency => "gap.unexplained_latency",
            Self::SilentExit => "gap.silent_exit",
            Self::UnclassifiedError => "gap.unclassified_error",
            Self::UnknownEvent => "gap.unknown_event",
            Self::DroppedTelemetry => "gap.dropped",
            Self::StallUnattributed => "gap.stall_unattributed",
        }
    }

    /// Returns the actionable recommendation for closing this gap kind.
    #[must_use]
    pub const fn recommended_action(self) -> &'static str {
        match self {
            Self::OrphanError => "Wrap caller in a root op span (`op_id`) so errors correlate end-to-end.",
            Self::UnexplainedLatency => "Add child spans inside this slow span to attribute >50% of latency.",
            Self::SilentExit => "Instrument the exit/error path of this service with structured ERROR events.",
            Self::UnclassifiedError => "Map this error via `alphonso_icu::Diagnostic` and record `err.code`.",
            Self::UnknownEvent => "Register the event in `crates/alphonso-icu/src/taxonomy.rs`.",
            Self::DroppedTelemetry => "Reduce steady-state verbosity or increase bounded channel/ring headroom.",
            Self::StallUnattributed => "Add explicit `Heartbeat::beat(phase)` markers around work phases.",
        }
    }
}

/// Deduplicated runtime observability blind-spot entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapEntry {
    /// Gap classification.
    pub kind: GapKind,
    /// Source callsite (`file:line`) or target symbol.
    pub callsite: String,
    /// Process where this gap occurred.
    pub proc_name: String,
    /// Number of times this blind spot occurred.
    pub count: u64,
    /// Latest Unix millisecond timestamp observed.
    pub last_seen_ms: u64,
    /// Short diagnostic detail.
    pub detail: String,
}

/// Persistent aggregated runtime gap report (`$XDG_STATE_HOME/alphonso/icu/gaps.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapsReport {
    /// Keyed by `"<gap_kind>|<proc>|<callsite>"` for deterministic merging.
    pub entries: BTreeMap<String, GapEntry>,
}

impl GapsReport {
    /// Loads an existing gaps report from `path`, returning empty if absent.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Atomically persists the gaps report via temp file + rename.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::IcuError`] on I/O or serialization failure.
    pub fn save(&self, path: &Path) -> IcuResult<()> {
        crate::sinks::write_json_atomic(path, self)
    }

    /// Merges `incoming` gaps into `path` under an exclusive `flock` to prevent cross-process races.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::IcuError`] on I/O or serialization failure.
    pub fn merge_and_save_locked(path: &Path, incoming: &[GapEntry]) -> IcuResult<()> {
        if incoming.is_empty() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock_path = path.with_extension("lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        let _ = rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::LockExclusive);
        let merged = merge_gaps(Self::load(path), incoming);
        let res = merged.save(path);
        let _ = rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::Unlock);
        res
    }
}

/// Pure gap detector evaluated on every redacted [`IcuRecord`].
#[must_use]
pub fn detect_record_gaps(record: &IcuRecord) -> Vec<GapEntry> {
    let mut out = Vec::new();
    let callsite = record
        .callsite
        .clone()
        .unwrap_or_else(|| record.target.clone());

    // 1. Unknown event name not registered in taxonomy.
    if let Some(ref ev) = record.event
        && lookup_event(ev).is_none()
    {
        out.push(GapEntry {
            kind: GapKind::UnknownEvent,
            callsite: callsite.clone(),
            proc_name: record.proc_name.clone(),
            count: 1,
            last_seen_ms: record.ts_unix_ms,
            detail: format!("unregistered event '{ev}'"),
        });
    }

    // 2. Orphan error/warn outside any operation span (excluding ICU internal events).
    let is_icu_internal = record
        .event
        .as_deref()
        .is_some_and(|e| e.starts_with("icu."));
    if matches!(record.level, Severity::Error | Severity::Warn)
        && record.op_id.is_none()
        && !is_icu_internal
    {
        out.push(GapEntry {
            kind: GapKind::OrphanError,
            callsite: callsite.clone(),
            proc_name: record.proc_name.clone(),
            count: 1,
            last_seen_ms: record.ts_unix_ms,
            detail: format!(
                "{} emitted without enclosing op_id ({})",
                record.level.as_str(),
                record.event.as_deref().unwrap_or("untyped")
            ),
        });
    }

    // 3. Unclassified error: ERROR event without `err.code` / `err_code` (excluding invariants/panics/bounds).
    let is_non_error_code_event = record.event.as_deref().is_some_and(|e| {
        matches!(
            e,
            "icu.process.panicked"
                | "icu.invariant.violated"
                | "icu.bound.exceeded"
                | "session.service.restart_storm"
                | "session.service.retry_exhausted"
                | "lock.surface.crashed"
                | "xwm.process.crashed"
        )
    });
    if record.level == Severity::Error
        && !is_non_error_code_event
        && !record.fields.contains_key("err.code")
        && !record.fields.contains_key("err_code")
    {
        out.push(GapEntry {
            kind: GapKind::UnclassifiedError,
            callsite: callsite.clone(),
            proc_name: record.proc_name.clone(),
            count: 1,
            last_seen_ms: record.ts_unix_ms,
            detail: format!("ERROR record lacks Diagnostic err.code: {}", record.target),
        });
    }

    // 4. Unattributed watchdog stall.
    if record.event.as_deref() == Some("icu.loop.stalled")
        && let Some(crate::redact::FieldValue::Str(phase)) = record.fields.get("phase")
        && phase == "unknown"
    {
        out.push(GapEntry {
            kind: GapKind::StallUnattributed,
            callsite: callsite.clone(),
            proc_name: record.proc_name.clone(),
            count: 1,
            last_seen_ms: record.ts_unix_ms,
            detail: "watchdog stall occurred in phase 'unknown'".to_owned(),
        });
    }

    // 5. Telemetry drop signal.
    if record.event.as_deref() == Some("session.child_log.dropped") {
        out.push(GapEntry {
            kind: GapKind::DroppedTelemetry,
            callsite,
            proc_name: record.proc_name.clone(),
            count: 1,
            last_seen_ms: record.ts_unix_ms,
            detail: "bounded child log channel dropped messages".to_owned(),
        });
    }

    out
}

/// Pure detector for spans exceeding `budget_us` whose child spans cover `< 50%` of total time.
#[must_use]
pub fn detect_span_latency_gap(
    proc_name: &str,
    span_name: &str,
    callsite: &str,
    total_us: u64,
    child_sum_us: u64,
    budget_us: u64,
    ts_unix_ms: u64,
) -> Option<GapEntry> {
    if total_us <= budget_us || child_sum_us.saturating_mul(2) >= total_us {
        return None;
    }
    Some(GapEntry {
        kind: GapKind::UnexplainedLatency,
        callsite: callsite.to_owned(),
        proc_name: proc_name.to_owned(),
        count: 1,
        last_seen_ms: ts_unix_ms,
        detail: format!(
            "span '{span_name}' took {total_us}us (budget {budget_us}us) with only {child_sum_us}us attributed to children"
        ),
    })
}

/// Pure merger combining incoming gap entries into an existing [`GapsReport`].
#[must_use]
pub fn merge_gaps(mut existing: GapsReport, incoming: &[GapEntry]) -> GapsReport {
    for gap in incoming {
        let key = format!("{}|{}|{}", gap.kind.as_str(), gap.proc_name, gap.callsite);
        existing
            .entries
            .entry(key)
            .and_modify(|e| {
                e.count = e.count.saturating_add(gap.count);
                e.last_seen_ms = e.last_seen_ms.max(gap.last_seen_ms);
                e.detail.clone_from(&gap.detail);
            })
            .or_insert_with(|| gap.clone());
    }
    existing
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{EnvSnapshot, identity_from};

    #[test]
    fn detects_orphan_unclassified_and_unknown_event_gaps() {
        let id = identity_from(&EnvSnapshot::default(), "alphonso-comp", "0.1.0", 7, "b", "s");
        let mut rec = IcuRecord::new(&id, 100, 1000, 1000, Severity::Error, "comp::drm", "boom");
        rec.event = Some("comp.not.registered".to_owned());
        rec.callsite = Some("crates/alphonso-comp/src/runtime.rs:42".to_owned());

        let gaps = detect_record_gaps(&rec);
        assert!(gaps.iter().any(|g| g.kind == GapKind::UnknownEvent));
        assert!(gaps.iter().any(|g| g.kind == GapKind::OrphanError));
        assert!(gaps.iter().any(|g| g.kind == GapKind::UnclassifiedError));

        let merged = merge_gaps(GapsReport::default(), &gaps);
        let merged2 = merge_gaps(merged, &gaps);
        assert!(merged2.entries.values().all(|e| e.count == 2));
    }

    #[test]
    fn detects_unexplained_span_latency() {
        let gap = detect_span_latency_gap(
            "alphonso-session",
            "session.startup",
            "crates/alphonso-session/src/session.rs:184",
            100_000,
            10_000,
            50_000,
            1234,
        );
        assert!(gap.is_some());
        let ok = detect_span_latency_gap(
            "alphonso-session",
            "session.startup",
            "crates/alphonso-session/src/session.rs:184",
            100_000,
            70_000,
            50_000,
            1234,
        );
        assert!(ok.is_none());
    }
}
