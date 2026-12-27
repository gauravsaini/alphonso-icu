//! Zero-cost stub implementation compiled when `alphonso-icu` is built `--without-icu`
//! (`--no-default-features`). Spawns zero threads, allocates zero ring buffers, and
//! installs only a minimal stderr `tracing_subscriber::fmt` filter.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use tracing_subscriber::EnvFilter;

use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::identity::{
    EnvSnapshot, ProcessIdentity, identity_from, mint_session_id, read_boot_id,
};
use crate::procfs::CgroupMemoryEvents;
use crate::redact::RedactPolicy;

/// Minimal configuration mirroring full [`ProcessSpec`].
#[derive(Debug, Clone)]
pub struct ProcessSpec {
    /// Logical binary name.
    pub proc_name: String,
    /// Crate version string.
    pub version: String,
    /// Default log filter when neither `ALPHONSO_LOG` nor `RUST_LOG` is set.
    pub default_filter: String,
    /// CLI mode marker.
    pub cli_mode: bool,
    /// Unused in stub mode.
    pub sample_interval: Duration,
}

impl ProcessSpec {
    /// Creates a standard daemon/app process spec.
    #[must_use]
    pub fn new(proc_name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            proc_name: proc_name.into(),
            version: version.into(),
            default_filter: "info".to_owned(),
            cli_mode: false,
            sample_interval: Duration::from_secs(10),
        }
    }

    /// Creates a lightweight CLI process spec.
    #[must_use]
    pub fn cli(proc_name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            proc_name: proc_name.into(),
            version: version.into(),
            default_filter: "warn".to_owned(),
            cli_mode: true,
            sample_interval: Duration::from_secs(10),
        }
    }
}

/// Trait stub mirroring `StateProvider`.
pub trait StateProvider: Send + Sync + std::fmt::Debug {
    /// Stable component key.
    fn name(&self) -> &'static str;
    /// JSON snapshot of canonical component state.
    fn snapshot(&self) -> Value;
}

/// Input struct stub mirroring `ChildDeathBundleInput`.
#[derive(Debug, Clone)]
pub struct ChildDeathBundleInput {
    /// Supervised service name.
    pub service: String,
    /// Dead child PID if known.
    pub child_pid: Option<u32>,
    /// Supervisor restart generation.
    pub generation: u32,
    /// Exit code if exited normally.
    pub exit_code: Option<i32>,
    /// Signal number if terminated by signal.
    pub signal: Option<i32>,
    /// Child uptime prior to exit in milliseconds.
    pub uptime_ms: u64,
    /// Retained stderr lines.
    pub stderr_tail: Vec<String>,
    /// Cgroup memory events if available.
    pub cgroup_memory_events: Option<CgroupMemoryEvents>,
    /// Observed `oom_kill` delta.
    pub oom_kill_delta: u64,
}

/// Zero-sized no-op counter handle.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counter;

impl Counter {
    /// No-op increment.
    #[inline]
    pub fn inc(&self) {}

    /// No-op increment by delta.
    #[inline]
    pub fn inc_by(&self, _delta: u64) {}

    /// Always returns `0` in stub mode.
    #[must_use]
    #[inline]
    pub const fn get(&self) -> u64 {
        0
    }
}

/// Zero-sized no-op gauge handle.
#[derive(Debug, Clone, Copy, Default)]
pub struct Gauge;

impl Gauge {
    /// No-op set.
    #[inline]
    pub fn set(&self, _value: i64) {}

    /// No-op add.
    #[inline]
    pub fn add(&self, _delta: i64) {}

    /// Always returns `0` in stub mode.
    #[must_use]
    #[inline]
    pub const fn get(&self) -> i64 {
        0
    }
}

/// Zero-sized no-op histogram handle.
#[derive(Debug, Clone, Copy, Default)]
pub struct Histogram;

impl Histogram {
    /// No-op observation.
    #[inline]
    pub fn observe(&self, _value: u64) {}
}

/// Zero-sized no-op metrics registry.
#[derive(Debug, Clone, Copy, Default)]
pub struct Registry;

impl Registry {
    /// Creates a zero-cost no-op [`Registry`].
    #[must_use]
    #[inline]
    pub const fn new() -> Self {
        Self
    }

    /// Returns a zero-cost no-op [`Counter`].
    #[must_use]
    #[inline]
    pub const fn counter(&self, _name: &str) -> Counter {
        Counter
    }

    /// Returns a zero-cost no-op [`Gauge`].
    #[must_use]
    #[inline]
    pub const fn gauge(&self, _name: &str) -> Gauge {
        Gauge
    }

    /// Returns a zero-cost no-op [`Histogram`].
    #[must_use]
    #[inline]
    pub const fn histogram(&self, _name: &str) -> Histogram {
        Histogram
    }
}

/// Zero-sized no-op heartbeat handle.
#[derive(Debug, Clone, Copy, Default)]
pub struct Heartbeat;

impl Heartbeat {
    /// No-op arm.
    #[inline]
    pub fn arm(&self, _phase: &'static str) {}

    /// No-op beat.
    #[inline]
    pub fn beat(&self, _phase: &'static str) {}

    /// No-op disarm.
    #[inline]
    pub fn disarm(&self) {}
}

/// Lightweight ICU stub handle spawning zero background threads.
#[derive(Debug)]
pub struct Icu {
    identity: ProcessIdentity,
    policy: RedactPolicy,
    registry: Registry,
}

impl Icu {
    /// Returns the no-op [`Registry`].
    #[must_use]
    #[inline]
    pub const fn metrics(&self) -> &Registry {
        &self.registry
    }

    /// Returns the process identity.
    #[must_use]
    #[inline]
    pub const fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }

    /// Returns the default redaction policy.
    #[must_use]
    #[inline]
    pub const fn redact_policy(&self) -> &RedactPolicy {
        &self.policy
    }

    /// Returns a no-op [`Heartbeat`].
    #[must_use]
    #[inline]
    pub const fn heartbeat(&self, _loop_name: &'static str, _budget: Duration) -> Heartbeat {
        Heartbeat
    }

    /// No-op state provider registration.
    #[inline]
    pub fn register_state(&self, _provider: Box<dyn StateProvider>) {}

    /// No-op child death bundle writer in `--without-icu` mode.
    ///
    /// # Errors
    ///
    /// Never returns an error in stub mode.
    pub fn write_child_death_bundle(&self, _input: &ChildDeathBundleInput) -> IcuResult<PathBuf> {
        Ok(PathBuf::new())
    }
}

/// Installs a minimal stderr `tracing_subscriber::fmt` subscriber with zero ICU overhead.
///
/// # Errors
///
/// Returns [`IcuErrorKind::FilterReload`] if `ALPHONSO_LOG` or `RUST_LOG` is invalid.
pub fn init(spec: ProcessSpec) -> IcuResult<Icu> {
    let env = EnvSnapshot::from_process_env();
    let filter = if let Some(ref raw) = env.log_filter {
        EnvFilter::try_new(raw).map_err(|err| {
            IcuError::new(
                IcuErrorKind::FilterReload,
                format!("invalid ALPHONSO_LOG/RUST_LOG directive '{raw}': {err}"),
            )
        })?
    } else {
        EnvFilter::try_new(&spec.default_filter).unwrap_or_else(|_| EnvFilter::default())
    };

    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let identity = identity_from(
        &env,
        &spec.proc_name,
        &spec.version,
        std::process::id(),
        &read_boot_id(),
        &mint_session_id(),
    );

    Ok(Icu {
        identity,
        policy: RedactPolicy {
            salt: [0xA5; 32],
            home_dir: env.home_dir,
        },
        registry: Registry,
    })
}

/// No-op invariant macro in `--without-icu` mode (still logs at error level on violation).
#[macro_export]
macro_rules! invariant {
    ($cond:expr, $id:expr $(, $($field:tt)+)?) => {
        if !($cond) {
            tracing::error!(invariant_id = $id, $( $($field)+, )? "runtime invariant violated");
        }
    };
}

/// Zero-cost no-op bound macro in `--without-icu` mode.
#[macro_export]
macro_rules! bound {
    ($current:expr, $capacity:expr, $id:expr) => {{
        let _ = ($current, $capacity, $id);
    }};
}

/// Zero-cost no-op FSM transition macro in `--without-icu` mode.
#[macro_export]
macro_rules! transition {
    (machine = $machine:expr, from = ?$from:expr, to = ?$to:expr, on = ?$on:expr) => {
        let _ = ($machine, &$from, &$to, &$on);
    };
    (rejected, machine = $machine:expr, from = ?$from:expr, on = ?$on:expr) => {
        let _ = ($machine, &$from, &$on);
    };
}
