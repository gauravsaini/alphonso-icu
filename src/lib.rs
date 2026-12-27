//! Alphonso ICU (`alphonso-icu`) — strictly local, offline-first, self-reflecting
//! observability and telemetry library for Alphonso Desktop.
//!
//! Supports two compile-time modes via Cargo feature `enabled` (default on):
//! - `--with-icu` (`feature = "enabled"`): full redacted `IcuLayer`, pure-Rust journald
//!   sink, bounded flight ring, fixed-memory metrics, heartbeat watchdog, panic/child-death
//!   bundles, runtime blind-spot gap detectors, and local stdio MCP server.
//! - `--without-icu` (`--no-default-features`): zero-cost no-op handles + minimal stderr
//!   `tracing_subscriber::fmt` fallback, spawning zero threads and writing zero state files,
//!   so all 32 workspace crates compile identically with zero `#[cfg]` clutter.

#![forbid(unsafe_code)]

/// Local anomaly detection: EWMA+MAD per-host baselines, monotonic leak trends, restart storms.
pub mod anomaly;
/// Canonical `IcuError` and the [`Diagnostic`] trait implemented by all workspace crates.
pub mod error;
/// Process identity, cross-process correlation IDs, and monotonic/boottime clocks.
pub mod identity;
/// Pure `/proc` and cgroup v2 `memory.events` parsers plus Linux sampling adapters.
pub mod procfs;
/// Always-on privacy redaction and pure-Rust SHA-256 hashing.
pub mod redact;

#[cfg(feature = "enabled")]
/// Crash, child-death, and exportable offline diagnostic bundles plus retention planning.
pub mod bundle;
#[cfg(feature = "enabled")]
pub(crate) mod crash;
#[cfg(feature = "enabled")]
/// Seven pure runtime blind-spot gap detectors powering self-reflection.
pub mod gaps;
#[cfg(feature = "enabled")]
/// Idle-safe event-loop heartbeat watchdog (`arm`/`beat`/`disarm`).
pub mod heartbeat;
#[cfg(feature = "enabled")]
/// Runtime invariant assertions, capacity bound monitors, FSM transitions, and lock timing.
pub mod invariant;
#[cfg(feature = "enabled")]
pub(crate) mod layer;
#[cfg(feature = "enabled")]
/// Local stdio JSON-RPC 2.0 MCP server (`2025-06-18`) exposing 10 redacted tools.
pub mod mcp;
#[cfg(feature = "enabled")]
/// Explicit-handle fixed-memory metrics registry (`Counter`, `Gauge`, 64-bucket `Histogram`).
pub mod metrics;
#[cfg(feature = "enabled")]
/// Pure event filtering, cross-process `OpTree` stitching, startup waterfall, and readers.
pub mod query;
#[cfg(feature = "enabled")]
/// Canonical redacted [`IcuRecord`] and systemd journal native wire protocol encoder.
pub mod record;
#[cfg(feature = "enabled")]
/// Self-reflection backlog ranker (`reflect`) and FSM regression test codegen (`repro`).
pub mod reflect;
#[cfg(feature = "enabled")]
/// Bounded in-memory diagnostic flight ring (`8192` records / `4 MiB` cap).
pub mod ring;
#[cfg(feature = "enabled")]
/// Output sinks (`journald` native socket + `memfd`, `jsonl`, `fmt` stderr).
pub mod sinks;
#[cfg(feature = "enabled")]
pub(crate) mod snapshot_writer;
#[cfg(feature = "enabled")]
/// Compact sorted event taxonomy and naming-grammar validator.
pub mod taxonomy;

#[cfg(not(feature = "enabled"))]
mod stub;

pub use crate::error::{
    Diagnostic, ErrorClass, IcuError, IcuErrorKind, IcuResult, Recovery, error_chain,
};
pub use crate::identity::{
    ALPHONSO_ICU_GENERATION, ALPHONSO_ICU_LOGIN_OP, ALPHONSO_ICU_MODE, ALPHONSO_ICU_PARENT_OP,
    ALPHONSO_ICU_SESSION_ID, ALPHONSO_ICU_SINK, ALPHONSO_ICU_STDERR, ALPHONSO_ICU_STRICT,
    ALPHONSO_LOG, EnvSnapshot, ProcessIdentity, boottime_ns, mint_op_id, mint_session_id,
    monotonic_ns, realtime_ms,
};
pub use crate::redact::{RedactPolicy, hash_username};

#[cfg(feature = "enabled")]
pub use crate::bundle::{
    BundleManifest, ChildDeathBundleInput, CrashReason, StateProvider, create_diagnostic_bundle,
    list_crash_bundles,
};
#[cfg(feature = "enabled")]
pub use crate::crash::current_thread_context;
#[cfg(feature = "enabled")]
pub use crate::heartbeat::Heartbeat;
#[cfg(feature = "enabled")]
pub use crate::metrics::{Counter, Gauge, Histogram, MetricsSnapshot, Registry};
#[cfg(feature = "enabled")]
pub use crate::record::{IcuRecord, Outcome, Severity};
#[cfg(feature = "enabled")]
pub use crate::snapshot_writer::{
    FilterOverride, Icu, ProcessHealth, ProcessSpec, RuntimeSnapshot, init,
    load_runtime_snapshots, write_filter_override,
};

#[cfg(not(feature = "enabled"))]
pub use crate::stub::{
    ChildDeathBundleInput, Counter, Gauge, Heartbeat, Histogram, Icu, ProcessSpec, Registry,
    StateProvider, init,
};
