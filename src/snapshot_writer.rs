//! Consolidated [`IcuCore`], background sampler, atomic snapshot writer, TTL filter reloader,
//! and the [`Icu`] lifecycle guard.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::anomaly::{leak_trend_recovered, Anomaly, AnomalyKind, BaselineStore, leak_trend};
use crate::bundle::{
    ChildDeathBundleInput, CrashReason, StateProvider, write_child_death_bundle, write_crash_bundle,
};
use crate::crash::install_panic_hook;
use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::gaps::{GapEntry, GapsReport};
use crate::heartbeat::{Heartbeat, Watchdog};
use crate::identity::{
    EnvSnapshot, ProcessIdentity, identity_from, mint_session_id, read_boot_id, realtime_ms,
    realtime_secs,
};
use crate::layer::IcuLayer;
use crate::metrics::{Counter, MetricsSnapshot, Registry};
use crate::procfs::sample_self_procfs;
use crate::redact::{RedactPolicy, load_or_create_salt};
use crate::ring::{FlightRing, RingStats};
use crate::sinks::{JournaldSink, JsonlSink, write_json_atomic};

/// Default periodic snapshot interval (`10 s`, <= 1 timer wakeup / 10 s idle).
pub(crate) const DEFAULT_SAMPLE_INTERVAL: Duration = Duration::from_secs(10);
/// Minimum interval between repeated leak-trend warnings for the same metric (`10 min`).
const LEAK_WARN_COOLDOWN_SECS: u64 = 600;

/// Consolidated shared state backing [`Icu`], [`IcuLayer`], panic hook, and background sampler.
#[derive(Debug)]
pub(crate) struct IcuCore {
    pub identity: ProcessIdentity,
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub policy: RedactPolicy,
    pub registry: Registry,
    pub ring: Mutex<FlightRing>,
    pub pending_gaps: Mutex<Vec<GapEntry>>,
    pub state_providers: Mutex<Vec<Box<dyn StateProvider>>>,
    pub anomalies: Mutex<Vec<Anomaly>>,
    pub sink_filter: RwLock<EnvFilter>,
    pub journald: Option<JournaldSink>,
    pub jsonl: Option<JsonlSink>,
    pub use_fmt_stderr: bool,
    pub tee_stderr: bool,
    pub events_counter: Counter,
    pub ring_evicted_counter: Counter,
    pub invariants_counter: Counter,
    pub started_at: Instant,
}

/// Health status reported in each process's runtime snapshot file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessHealth {
    /// Process operating within all bounds and invariants.
    Healthy,
    /// Process experienced warnings, anomalies, stalls, or fallbacks.
    Degraded,
    /// Process experienced invariant violations or critical failures.
    Failed,
}

/// Atomic runtime snapshot written to `$XDG_RUNTIME_DIR/alphonso/icu/<proc>-<pid>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    /// Process identity (`proc_name`, `version`, `pid`, `generation`, `session_id`).
    pub identity: ProcessIdentity,
    /// Snapshot timestamp in Unix milliseconds.
    pub updated_unix_ms: u64,
    /// Process uptime in milliseconds.
    pub uptime_ms: u64,
    /// Current health verdict.
    pub health: ProcessHealth,
    /// Optional human-readable degradation reason.
    pub health_reason: Option<String>,
    /// Whether the process exited cleanly via quiescent teardown.
    pub exited_cleanly: bool,
    /// Current metrics snapshot (counters, gauges, histograms with p50/p90/p99).
    pub metrics: MetricsSnapshot,
    /// Flight ring occupancy statistics.
    pub ring_stats: RingStats,
    /// Locally detected anomalies in this process.
    #[serde(default)]
    pub anomalies: Vec<Anomaly>,
}

/// Dynamic TTL filter override stored at `$XDG_RUNTIME_DIR/alphonso/icu/filter-<proc>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterOverride {
    /// Target process name (for example `"alphonso-comp"`).
    pub proc_name: String,
    /// Valid `tracing_subscriber::EnvFilter` directives (for example `"debug"`).
    pub directives: String,
    /// Unix epoch timestamp in seconds when this override automatically expires.
    pub expires_at_unix_s: u64,
}

/// Configuration for initializing ICU in a binary entrypoint.
#[derive(Debug, Clone)]
pub struct ProcessSpec {
    /// Logical binary name (`"alphonso-session"`, `"alphonso-comp"`, etc.).
    pub proc_name: String,
    /// Crate version string (`env!("CARGO_PKG_VERSION")`).
    pub version: String,
    /// Default log filter when neither `ALPHONSO_LOG` nor `RUST_LOG` is set.
    pub default_filter: String,
    /// Whether this process is a short-lived CLI tool (skips threads, snapshots, and lifecycle noise).
    pub cli_mode: bool,
    /// Sampling interval for background procfs/snapshot updates.
    pub sample_interval: Duration,
}

impl ProcessSpec {
    /// Creates a standard long-running daemon/app specification with `info` default filter.
    #[must_use]
    pub fn new(proc_name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            proc_name: proc_name.into(),
            version: version.into(),
            default_filter: "info".to_owned(),
            cli_mode: false,
            sample_interval: DEFAULT_SAMPLE_INTERVAL,
        }
    }

    /// Creates a lightweight CLI specification (zero background threads, zero snapshot litter).
    #[must_use]
    pub fn cli(proc_name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            proc_name: proc_name.into(),
            version: version.into(),
            default_filter: "warn".to_owned(),
            cli_mode: true,
            sample_interval: DEFAULT_SAMPLE_INTERVAL,
        }
    }
}

/// Live ICU telemetry handle returned by [`init`].
///
/// Hold this guard for the lifetime of `main()`: dropping it performs quiescent teardown,
/// stops background threads, flushes pending gaps/snapshots, and emits `icu.process.stopped`.
#[derive(Debug)]
pub struct Icu {
    core: Arc<IcuCore>,
    cli_mode: bool,
    watchdog: Option<Watchdog>,
    sampler_shutdown_tx: Option<mpsc::Sender<()>>,
    sampler_thread: Option<JoinHandle<()>>,
}

impl Icu {
    /// Returns the explicit process metrics [`Registry`].
    #[must_use]
    pub fn metrics(&self) -> &Registry {
        &self.core.registry
    }

    /// Returns the immutable [`ProcessIdentity`].
    #[must_use]
    pub fn identity(&self) -> &ProcessIdentity {
        &self.core.identity
    }

    /// Returns the active [`RedactPolicy`].
    #[must_use]
    pub fn redact_policy(&self) -> &RedactPolicy {
        &self.core.policy
    }

    /// Registers an event-loop [`Heartbeat`] monitored by the ICU watchdog (or unmonitored if disabled).
    #[must_use]
    pub fn heartbeat(&self, loop_name: &'static str, budget: Duration) -> Heartbeat {
        match self.watchdog {
            Some(ref wd) => wd.register(loop_name, budget),
            None => Heartbeat::unmonitored(loop_name, budget),
        }
    }

    /// Registers a [`StateProvider`] included in crash and flight-ring bundles.
    pub fn register_state(&self, provider: Box<dyn StateProvider>) {
        if let Ok(mut guard) = self.core.state_providers.lock() {
            guard.push(provider);
        }
    }

    /// Writes an on-demand flight-ring dump bundle for the given `trigger` reason.
    ///
    /// # Errors
    ///
    /// Returns [`IcuError`] if writing the bundle fails.
    pub fn dump_flight_ring(&self, trigger: &str) -> IcuResult<PathBuf> {
        let records = self
            .core
            .ring
            .lock()
            .map(|r| r.snapshot())
            .unwrap_or_default();
        let metrics = self.core.registry.snapshot();
        let mut states = BTreeMap::new();
        if let Ok(providers) = self.core.state_providers.lock() {
            for p in providers.iter() {
                states.insert(p.name().to_owned(), p.snapshot());
            }
        }
        let path = write_crash_bundle(
            &self.core.state_dir,
            &self.core.identity,
            CrashReason::FlightDump {
                trigger: trigger.to_owned(),
            },
            &records,
            &metrics,
            &states,
            &self.core.policy,
        )?;
        tracing::info!(
            event = "icu.bundle.written",
            bundle_kind = "flight_dump",
            reason = trigger,
            "flight ring dump written"
        );
        Ok(path)
    }

    /// Writes a child-death bundle for an abnormally terminated supervised process.
    ///
    /// # Errors
    ///
    /// Returns [`IcuError`] on filesystem or serialization failure.
    pub fn write_child_death_bundle(&self, input: &ChildDeathBundleInput) -> IcuResult<PathBuf> {
        let path = write_child_death_bundle(
            &self.core.runtime_dir,
            &self.core.state_dir,
            &self.core.identity,
            input,
            &self.core.policy,
        )?;
        tracing::info!(
            event = "icu.bundle.written",
            bundle_kind = "child_death",
            reason = %input.service,
            "child death bundle written"
        );
        Ok(path)
    }

    /// Forces an immediate atomic runtime snapshot write and locked gaps flush.
    pub fn flush_snapshot(&self, exited_cleanly: bool) {
        if self.cli_mode {
            return;
        }
        let _ = write_runtime_snapshot(&self.core, exited_cleanly);
        flush_pending_gaps(&self.core);
    }
}

impl Drop for Icu {
    fn drop(&mut self) {
        if let Some(tx) = self.sampler_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.sampler_thread.take() {
            let _ = handle.join();
        }
        let _ = self.watchdog.take();

        if self.cli_mode {
            return;
        }

        let clean = !thread::panicking();
        if clean {
            let uptime_ms =
                u64::try_from(self.core.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            tracing::info!(
                event = "icu.process.stopped",
                proc = %self.core.identity.proc_name,
                uptime_ms,
                "process completed quiescent ICU teardown"
            );
        }
        self.flush_snapshot(clean);
    }
}

/// Initializes Alphonso ICU telemetry for the current process.
///
/// # Errors
///
/// Returns [`IcuErrorKind::InvalidConfig`] or [`IcuErrorKind::FilterReload`] if
/// `ALPHONSO_ICU_SINK` or `ALPHONSO_LOG`/`RUST_LOG` is explicitly invalid.
pub fn init(spec: ProcessSpec) -> IcuResult<Icu> {
    let env = EnvSnapshot::from_process_env();
    let runtime_dir = env.icu_runtime_dir();
    let state_dir = env.icu_state_dir();
    if !spec.cli_mode {
        let _ = fs::create_dir_all(&runtime_dir);
        let _ = fs::create_dir_all(&state_dir);
    }

    let boot_id = read_boot_id();
    let fallback_sid = mint_session_id();
    let identity = identity_from(
        &env,
        &spec.proc_name,
        &spec.version,
        std::process::id(),
        &boot_id,
        &fallback_sid,
    );

    let salt = if spec.cli_mode {
        crate::redact::load_existing_salt(&state_dir)
    } else {
        load_or_create_salt(&state_dir).unwrap_or([0xA5; 32])
    };
    let policy = RedactPolicy {
        salt,
        home_dir: env.home_dir.clone(),
    };

    // Parse explicit ALPHONSO_ICU_SINK (`stderr`, `journald`, `jsonl:<path>`).
    let (journald, jsonl, use_fmt_stderr) = match env.sink.as_deref() {
        Some("stderr") => (None, None, true),
        Some("journald") => (JournaldSink::try_default(), None, true),
        Some(raw) if raw.starts_with("jsonl:") => {
            let p = raw.trim_start_matches("jsonl:").trim();
            if p.is_empty() {
                return Err(IcuError::new(
                    IcuErrorKind::InvalidConfig,
                    "ALPHONSO_ICU_SINK=jsonl:<path> requires a non-empty file path",
                ));
            }
            (None, Some(JsonlSink::open(p)?), false)
        }
        Some(other) => {
            return Err(IcuError::new(
                IcuErrorKind::InvalidConfig,
                format!("unsupported ALPHONSO_ICU_SINK directive: '{other}'"),
            ));
        }
        None => (JournaldSink::try_default(), None, true),
    };

    // Validate explicit ALPHONSO_LOG / RUST_LOG strictly; fallback safely without panicking.
    let (default_directives, base_filter) = if let Some(ref raw_filter) = env.log_filter {
        let parsed = EnvFilter::try_new(raw_filter).map_err(|err| {
            IcuError::new(
                IcuErrorKind::FilterReload,
                format!("invalid ALPHONSO_LOG/RUST_LOG directive '{raw_filter}': {err}"),
            )
        })?;
        (raw_filter.clone(), parsed)
    } else {
        let parsed = EnvFilter::try_new(&spec.default_filter)
            .unwrap_or_else(|_| EnvFilter::default());
        (spec.default_filter.clone(), parsed)
    };

    let registry = Registry::new();
    let core = Arc::new(IcuCore {
        identity,
        runtime_dir,
        state_dir,
        policy,
        events_counter: registry.counter("icu.events_total"),
        ring_evicted_counter: registry.counter("icu.ring_evicted_total"),
        invariants_counter: registry.counter("icu.invariants_violated_total"),
        registry,
        ring: Mutex::new(FlightRing::default()),
        pending_gaps: Mutex::new(Vec::new()),
        state_providers: Mutex::new(Vec::new()),
        anomalies: Mutex::new(Vec::new()),
        sink_filter: RwLock::new(base_filter),
        journald,
        jsonl,
        use_fmt_stderr,
        tee_stderr: env.tee_stderr,
        started_at: Instant::now(),
    });

    let layer = IcuLayer::new(Arc::clone(&core));
    let _ = tracing_subscriber::registry().with(layer).try_init();

    install_panic_hook(Arc::clone(&core));

    let (watchdog, sampler_shutdown_tx, sampler_thread) = if spec.cli_mode || env.minimal {
        (None, None, None)
    } else {
        let wd = Watchdog::start(
            Duration::from_millis(100),
            core.registry.counter("icu.loop_stalls_total"),
        );
        let (tx, rx) = mpsc::channel::<()>();
        let bg_core = Arc::clone(&core);
        let bg_interval = spec.sample_interval.max(Duration::from_secs(1));

        let thread = thread::Builder::new()
            .name("alphonso-icu-bg".to_owned())
            .spawn(move || {
                run_background_sampler(rx, bg_interval, bg_core, default_directives);
            })
            .ok();
        (Some(wd), Some(tx), thread)
    };

    let icu = Icu {
        core,
        cli_mode: spec.cli_mode,
        watchdog,
        sampler_shutdown_tx,
        sampler_thread,
    };

    if !spec.cli_mode {
        tracing::info!(
            event = "icu.process.started",
            proc = %icu.core.identity.proc_name,
            version = %icu.core.identity.version,
            session_id = %icu.core.identity.session_id,
            "initialized Alphonso ICU telemetry"
        );
        icu.flush_snapshot(false);
    }

    Ok(icu)
}

fn run_background_sampler(
    shutdown_rx: mpsc::Receiver<()>,
    interval: Duration,
    core: Arc<IcuCore>,
    default_directives: String,
) {
    let rss_gauge = core.registry.gauge("proc.rss_bytes");
    let threads_gauge = core.registry.gauge("proc.threads");
    let fds_gauge = core.registry.gauge("proc.open_fds");
    let cpu_user_counter = core.registry.counter("proc.cpu_user_ms");
    let cpu_sys_counter = core.registry.counter("proc.cpu_sys_ms");
    let ctxt_vol_counter = core.registry.counter("proc.ctxt_voluntary");
    let ctxt_invol_counter = core.registry.counter("proc.ctxt_involuntary");
    let io_read_counter = core.registry.counter("proc.io_read_bytes");
    let io_write_counter = core.registry.counter("proc.io_write_bytes");

    let mut prev_utime = 0_u64;
    let mut prev_stime = 0_u64;
    let mut prev_vol = 0_u64;
    let mut prev_invol = 0_u64;
    let mut prev_read = 0_u64;
    let mut prev_write = 0_u64;
    let mut rss_history: VecDeque<(f64, f64)> = VecDeque::new();
    let mut active_override: Option<String> = None;
    let mut last_leak_warn_s = 0_u64;

    // Per-process baseline file eliminates cross-process clobbering across 20 daemons.
    let baselines_path = core
        .state_dir
        .join("baselines")
        .join(format!("{}.json", core.identity.proc_name));
    let mut baseline_store = BaselineStore::load(&baselines_path);
    let mut baseline_dirty = false;

    loop {
        match shutdown_rx.recv_timeout(interval) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let sample = sample_self_procfs();
                rss_gauge.set(i64::try_from(sample.status.rss_bytes).unwrap_or(i64::MAX));
                threads_gauge.set(i64::try_from(sample.status.threads).unwrap_or(i64::MAX));
                fds_gauge.set(i64::try_from(sample.open_fds).unwrap_or(i64::MAX));

                cpu_user_counter
                    .inc_by(sample.cpu.utime_ticks.saturating_sub(prev_utime).saturating_mul(10));
                cpu_sys_counter
                    .inc_by(sample.cpu.stime_ticks.saturating_sub(prev_stime).saturating_mul(10));
                prev_utime = sample.cpu.utime_ticks;
                prev_stime = sample.cpu.stime_ticks;

                ctxt_vol_counter.inc_by(
                    sample
                        .status
                        .voluntary_ctxt_switches
                        .saturating_sub(prev_vol),
                );
                ctxt_invol_counter.inc_by(
                    sample
                        .status
                        .nonvoluntary_ctxt_switches
                        .saturating_sub(prev_invol),
                );
                prev_vol = sample.status.voluntary_ctxt_switches;
                prev_invol = sample.status.nonvoluntary_ctxt_switches;

                io_read_counter.inc_by(sample.io.read_bytes.saturating_sub(prev_read));
                io_write_counter.inc_by(sample.io.write_bytes.saturating_sub(prev_write));
                prev_read = sample.io.read_bytes;
                prev_write = sample.io.write_bytes;

                let now_s = realtime_secs();
                let rss_mib = (sample.status.rss_bytes as f64) / (1024.0 * 1024.0);
                let bkey = "proc.rss_mib".to_owned();
                let existing_b = baseline_store.baselines.get(&bkey).copied().unwrap_or_default();
                let (next_b, spike) = existing_b.update(&bkey, rss_mib, now_s, 0.15, 5.0, 12);
                baseline_store.baselines.insert(bkey, next_b);
                baseline_dirty = true;

                if let Some(anom) = spike {
                    record_anomaly(&core.anomalies, anom);
                }

                // Keep a 40-minute sliding time window regardless of sample_interval.
                let elapsed_s = core.started_at.elapsed().as_secs_f64();
                rss_history.push_back((elapsed_s, rss_mib));
                while let Some(&(front_t, _)) = rss_history.front() {
                    if elapsed_s - front_t > 2400.0 || rss_history.len() > 2400 {
                        let _ = rss_history.pop_front();
                    } else {
                        break;
                    }
                }
                let slice: Vec<(f64, f64)> = rss_history.iter().copied().collect();
                if let Some(leak) = leak_trend("proc.rss_mib", &slice, 1800.0, 32.0, 0.85) {
                    if now_s.saturating_sub(last_leak_warn_s) >= LEAK_WARN_COOLDOWN_SECS {
                        last_leak_warn_s = now_s;
                        record_anomaly(
                            &core.anomalies,
                            Anomaly {
                                kind: AnomalyKind::LeakTrend,
                                subject: leak.metric,
                                value: leak.latest_value,
                                baseline: leak.slope_per_hour,
                                summary: format!(
                                    "sustained RSS growth {:.1} MiB/hr (monotonic={:.2})",
                                    leak.slope_per_hour, leak.monotonic_ratio
                                ),
                            },
                        );
                    }
                } else if leak_trend_recovered(&slice, 900.0, 32.0, 0.85) {
                    clear_anomaly(&core.anomalies, AnomalyKind::LeakTrend, "proc.rss_mib");
                }

                check_filter_override(&core, now_s, &mut active_override, &default_directives);
                let _ = write_runtime_snapshot(&core, false);
                flush_pending_gaps(&core);
            }
        }
    }

    if baseline_dirty {
        let _ = baseline_store.save(&baselines_path);
    }
}

fn record_anomaly(store: &Mutex<Vec<Anomaly>>, anom: Anomaly) {
    tracing::warn!(
        event = "icu.anomaly.detected",
        metric = %anom.subject,
        anomaly_kind = ?anom.kind,
        value = anom.value,
        baseline = anom.baseline,
        "{}",
        anom.summary
    );
    if let Ok(mut guard) = store.lock() {
        if anom.kind == AnomalyKind::LeakTrend {
            guard.retain(|existing| {
                !(existing.kind == AnomalyKind::LeakTrend && existing.subject == anom.subject)
            });
        }
        if guard.len() >= 64 {
            let _ = guard.remove(0);
        }
        guard.push(anom);
    }
}

fn clear_anomaly(store: &Mutex<Vec<Anomaly>>, kind: AnomalyKind, subject: &str) {
    let removed = if let Ok(mut guard) = store.lock() {
        let before = guard.len();
        guard.retain(|existing| !(existing.kind == kind && existing.subject == subject));
        before.saturating_sub(guard.len())
    } else {
        0
    };
    if removed > 0 {
        tracing::info!(
            event = "icu.anomaly.cleared",
            metric = subject,
            anomaly_kind = ?kind,
            removed_count = removed,
            "cleared resolved anomaly after sustained flat plateau"
        );
    }
}

fn check_filter_override(
    core: &IcuCore,
    now_s: u64,
    active_override: &mut Option<String>,
    default_directives: &str,
) {
    let path = filter_override_path(&core.runtime_dir, &core.identity.proc_name);
    match fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<FilterOverride>(&s).ok())
    {
        Some(ov) if ov.expires_at_unix_s > now_s => {
            if active_override.as_deref() != Some(ov.directives.as_str())
                && let Ok(parsed) = EnvFilter::try_new(&ov.directives)
                && let Ok(mut guard) = core.sink_filter.write()
            {
                *guard = parsed;
                drop(guard);
                tracing::callsite::rebuild_interest_cache();
                *active_override = Some(ov.directives.clone());
                tracing::info!(
                    event = "icu.filter.reloaded",
                    directives = %ov.directives,
                    reverted = false,
                    "applied TTL dynamic log filter override"
                );
            }
        }
        maybe_expired => {
            if maybe_expired.is_some() {
                let _ = fs::remove_file(&path);
            }
            if active_override.is_some()
                && let Ok(parsed) = EnvFilter::try_new(default_directives)
                && let Ok(mut guard) = core.sink_filter.write()
            {
                *guard = parsed;
                drop(guard);
                tracing::callsite::rebuild_interest_cache();
                *active_override = None;
                tracing::info!(
                    event = "icu.filter.reloaded",
                    directives = default_directives,
                    reverted = true,
                    "reverted expired dynamic log filter override"
                );
            }
        }
    }
}

/// Returns the canonical path for a process's TTL filter override JSON file.
#[must_use]
pub(crate) fn filter_override_path(runtime_dir: &Path, proc_name: &str) -> PathBuf {
    runtime_dir.join(format!("filter-{proc_name}.json"))
}

/// Validates `directives` and writes a TTL-bounded [`FilterOverride`] under `runtime_dir`.
///
/// # Errors
///
/// Returns [`IcuErrorKind::FilterReload`] if `directives` cannot be parsed as a valid `EnvFilter`.
pub fn write_filter_override(
    runtime_dir: &Path,
    proc_name: &str,
    directives: &str,
    ttl_secs: u64,
) -> IcuResult<FilterOverride> {
    if proc_name.is_empty()
        || !proc_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IcuError::new(
            IcuErrorKind::InvalidConfig,
            format!("invalid target process name for filter override: '{proc_name}'"),
        ));
    }
    let _ = EnvFilter::try_new(directives).map_err(|err| {
        IcuError::new(
            IcuErrorKind::FilterReload,
            format!("invalid EnvFilter directive '{directives}': {err}"),
        )
    })?;

    let clamped_ttl = ttl_secs.clamp(1, 3600);
    let ov = FilterOverride {
        proc_name: proc_name.to_owned(),
        directives: directives.to_owned(),
        expires_at_unix_s: realtime_secs().saturating_add(clamped_ttl),
    };
    write_json_atomic(&filter_override_path(runtime_dir, proc_name), &ov)?;
    Ok(ov)
}

fn write_runtime_snapshot(core: &IcuCore, exited_cleanly: bool) -> IcuResult<()> {
    let metrics = core.registry.snapshot();
    let ring_stats = core.ring.lock().map(|r| r.stats()).unwrap_or(RingStats {
        max_records: 0,
        max_bytes: 0,
        len: 0,
        bytes: 0,
        total_pushed: 0,
        total_evicted: 0,
    });
    let anom_list = core
        .anomalies
        .lock()
        .map(|a| a.clone())
        .unwrap_or_default();

    let inv_count = metrics
        .counters
        .get("icu.invariants_violated_total")
        .copied()
        .unwrap_or(0);
    let stall_count = metrics
        .counters
        .get("icu.loop_stalls_total")
        .copied()
        .unwrap_or(0);

    let (health, health_reason) = if inv_count > 0 {
        (
            ProcessHealth::Failed,
            Some(format!("{inv_count} invariant violation(s)")),
        )
    } else if stall_count > 0 || !anom_list.is_empty() {
        (
            ProcessHealth::Degraded,
            Some(format!(
                "stalls={stall_count}, anomalies={}",
                anom_list.len()
            )),
        )
    } else {
        (ProcessHealth::Healthy, None)
    };

    let snap = RuntimeSnapshot {
        identity: core.identity.clone(),
        updated_unix_ms: realtime_ms(),
        uptime_ms: u64::try_from(core.started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
        health,
        health_reason,
        exited_cleanly,
        metrics,
        ring_stats,
        anomalies: anom_list,
    };

    let path = core
        .runtime_dir
        .join(format!("{}-{}.json", core.identity.proc_name, core.identity.pid));
    write_json_atomic(&path, &snap)
}

fn flush_pending_gaps(core: &IcuCore) {
    let drained: Vec<GapEntry> = match core.pending_gaps.lock() {
        Ok(mut guard) => {
            if guard.is_empty() {
                return;
            }
            std::mem::take(&mut *guard)
        }
        Err(_) => return,
    };
    let _ = GapsReport::merge_and_save_locked(&core.state_dir.join("gaps.json"), &drained);
}

/// Loads process [`RuntimeSnapshot`] files under `runtime_dir`, pruning stale clean-exit snapshots
/// older than 5 minutes whose PID is no longer alive.
#[must_use]
pub fn load_runtime_snapshots(runtime_dir: &Path) -> Vec<RuntimeSnapshot> {
    let now_ms = realtime_ms();
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(runtime_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let fname = entry.file_name().to_string_lossy().into_owned();
        if !fname.ends_with(".json") || fname.starts_with("filter-") || fname.starts_with('.') {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&path)
            && let Ok(snap) = serde_json::from_str::<RuntimeSnapshot>(&text)
        {
            let pid_alive = Path::new(&format!("/proc/{}", snap.identity.pid)).exists();
            if !pid_alive && snap.exited_cleanly && now_ms.saturating_sub(snap.updated_unix_ms) > 300_000 {
                let _ = fs::remove_file(&path);
                continue;
            }
            out.push(snap);
        }
    }
    out.sort_by(|a, b| a.identity.proc_name.cmp(&b.identity.proc_name));
    out
}
