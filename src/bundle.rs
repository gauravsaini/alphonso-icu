//! Crash bundles, `alphonso-session` child-death bundles, exportable diagnostic
//! bundles, and pure retention planning.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::gaps::GapsReport;
use crate::identity::{ProcessIdentity, realtime_ms, realtime_secs};
use crate::metrics::MetricsSnapshot;
use crate::procfs::CgroupMemoryEvents;
use crate::record::IcuRecord;
use crate::redact::{FieldValue, RedactPolicy, hash_edid_bytes, redact_field};

/// Default maximum crash bundles retained on disk.
pub const DEFAULT_MAX_BUNDLES: usize = 20;
/// Default maximum cumulative crash bundle storage (`200 MiB`).
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 200 * 1024 * 1024;

/// Strictly allow-listed environment variable names safe to include (after redaction) in bundles.
const ALLOWED_ENV_KEYS: &[&str] = &[
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP",
    "XDG_SESSION_TYPE",
    "DESKTOP_SESSION",
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "GDK_BACKEND",
    "QT_QPA_PLATFORM",
    "QT_QPA_PLATFORMTHEME",
    "ALPHONSO_LOG",
    "RUST_LOG",
    "ALPHONSO_ICU_SESSION_ID",
    "ALPHONSO_ICU_LOGIN_OP",
    "ALPHONSO_ICU_GENERATION",
    "ALPHONSO_DISABLE_DIRECT_SCANOUT",
];

/// Component state-snapshot provider invoked during crash or diagnostic bundle capture.
pub trait StateProvider: Send + Sync + std::fmt::Debug {
    /// Stable component key inside `state.json` (for example `"compositor"`).
    fn name(&self) -> &'static str;

    /// Returns a JSON snapshot of current canonical component state (must contain no secrets).
    fn snapshot(&self) -> Value;
}

/// Reason a crash or child-death bundle was generated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CrashReason {
    /// In-process Rust panic captured by the ICU panic hook.
    Panic {
        /// Redacted panic payload.
        message: String,
        /// Source `file:line:col` location if available.
        location: Option<String>,
        /// Thread name.
        thread: String,
        /// Active operation ID at panic time.
        op_id: Option<String>,
        /// Active span stack from outermost to innermost.
        span_stack: Vec<String>,
        /// Forced backtrace string.
        backtrace: String,
    },
    /// Abnormal supervised child termination observed by `alphonso-session` (SIGSEGV/SIGKILL/OOM).
    ChildDeath {
        /// Supervised service name.
        service: String,
        /// Child exit code if exited normally.
        exit_code: Option<i32>,
        /// Terminating Unix signal if killed by signal.
        signal: Option<i32>,
        /// Child uptime before death in milliseconds.
        uptime_ms: u64,
        /// Cgroup `memory.events` snapshot (if readable).
        cgroup_memory_events: Option<CgroupMemoryEvents>,
        /// Increase in cgroup `oom_kill` counter observed across child lifetime.
        oom_kill_delta: u64,
        /// Ready-to-run `coredumpctl` lookup hint.
        coredumpctl_hint: String,
    },
    /// Rate-limited flight-ring dump triggered by a critical invariant violation or user request.
    FlightDump {
        /// Trigger reason (for example invariant ID or `"manual"`).
        trigger: String,
    },
}

/// Top-level manifest written to `manifest.json` inside every crash or diagnostic bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    /// Bundle schema version (`1`).
    pub schema_version: u32,
    /// Stable bundle directory name.
    pub bundle_id: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_unix_ms: u64,
    /// Stable recurrence fingerprint (`proc + reason + top location`).
    pub fingerprint: String,
    /// Emitting process identity.
    pub identity: ProcessIdentity,
    /// Detailed crash or capture reason.
    pub reason: CrashReason,
}

/// Hardware summary captured locally with EDID serials hashed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareInfo {
    /// Detected DRM cards under `/sys/class/drm/card*`.
    pub drm_cards: Vec<String>,
    /// Detected DRM connectors and status (`connected`/`disconnected`) with hashed EDID serials.
    pub outputs: Vec<OutputHardwareInfo>,
    /// Detected input device names under `/sys/class/input/event*/device/name`.
    pub input_devices: Vec<String>,
}

/// Single DRM connector entry inside [`HardwareInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputHardwareInfo {
    /// Connector name (for example `card1-HDMI-A-1`).
    pub connector: String,
    /// Connector status (`connected` / `disconnected`).
    pub status: String,
    /// Salted hash of raw EDID bytes when present (`edid:<16-hex>`).
    pub edid_hash: Option<String>,
}

/// Metadata entry used by pure [`plan_retention`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleMeta {
    /// Full bundle path on disk.
    pub path: PathBuf,
    /// Creation timestamp in Unix milliseconds (older pruned first).
    pub created_unix_ms: u64,
    /// Total directory size in bytes.
    pub size_bytes: u64,
}

/// Disk retention bounds for crash bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Maximum number of bundles to retain.
    pub max_bundles: usize,
    /// Maximum cumulative bytes across retained bundles.
    pub max_bytes: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_bundles: DEFAULT_MAX_BUNDLES,
            max_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        }
    }
}

/// Pure retention planner returning paths of oldest bundles to delete so both count and byte caps hold.
#[must_use]
pub fn plan_retention(bundles: &[BundleMeta], policy: &RetentionPolicy) -> Vec<PathBuf> {
    if bundles.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<&BundleMeta> = bundles.iter().collect();
    // Sort newest first; prune from the tail (oldest).
    ordered.sort_by(|a, b| {
        b.created_unix_ms
            .cmp(&a.created_unix_ms)
            .then_with(|| b.path.cmp(&a.path))
    });

    let mut kept_count = 0_usize;
    let mut kept_bytes = 0_u64;
    let mut to_delete = Vec::new();

    for meta in ordered {
        let within_count = kept_count < policy.max_bundles;
        let within_bytes = kept_bytes.saturating_add(meta.size_bytes) <= policy.max_bytes
            || kept_count == 0;
        if within_count && within_bytes {
            kept_count += 1;
            kept_bytes = kept_bytes.saturating_add(meta.size_bytes);
        } else {
            to_delete.push(meta.path.clone());
        }
    }
    to_delete
}

/// Computes a deterministic recurrence fingerprint for a [`CrashReason`].
#[must_use]
pub fn compute_fingerprint(proc_name: &str, reason: &CrashReason) -> String {
    match reason {
        CrashReason::Panic { location, .. } => {
            format!(
                "{proc_name}:panic:{}",
                location.as_deref().unwrap_or("unknown")
            )
        }
        CrashReason::ChildDeath {
            service,
            exit_code,
            signal,
            oom_kill_delta,
            ..
        } => {
            if *oom_kill_delta > 0 {
                format!("{service}:oom_kill")
            } else if let Some(sig) = signal {
                format!("{service}:signal:{sig}")
            } else {
                format!("{service}:exit:{}", exit_code.unwrap_or(-1))
            }
        }
        CrashReason::FlightDump { trigger } => format!("{proc_name}:dump:{trigger}"),
    }
}

/// Collects allow-listed, redacted environment variables for bundle `env.json`.
#[must_use]
pub fn collect_redacted_env(policy: &RedactPolicy) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for &key in ALLOWED_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            let redacted = redact_field(key, FieldValue::Str(val), policy);
            if let FieldValue::Str(s) = redacted {
                out.insert(key.to_owned(), s);
            }
        }
    }
    out
}

/// Probes `/sys/class/drm` and `/sys/class/input` locally and hashes EDID serial bytes.
#[must_use]
pub fn collect_hardware_info(policy: &RedactPolicy) -> HardwareInfo {
    let mut info = HardwareInfo::default();
    if let Ok(entries) = fs::read_dir("/sys/class/drm") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("card") && !name.contains('-') {
                info.drm_cards.push(name);
            } else if name.starts_with("card") && name.contains('-') {
                let status = fs::read_to_string(entry.path().join("status"))
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_else(|_| "unknown".to_owned());
                let edid_hash = fs::read(entry.path().join("edid"))
                    .ok()
                    .filter(|b| !b.is_empty())
                    .map(|bytes| hash_edid_bytes(&bytes, policy));
                info.outputs.push(OutputHardwareInfo {
                    connector: name,
                    status,
                    edid_hash,
                });
            }
        }
    }
    info.drm_cards.sort();
    info.outputs.sort_by(|a, b| a.connector.cmp(&b.connector));

    if let Ok(entries) = fs::read_dir("/sys/class/input") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("event")
                && let Ok(dev_name) = fs::read_to_string(entry.path().join("device/name"))
            {
                let trimmed = dev_name.trim();
                if !trimmed.is_empty() {
                    info.input_devices.push(trimmed.to_owned());
                }
            }
        }
    }
    info.input_devices.sort();
    info
}

/// Writes a crash or flight-dump bundle under `<state_dir>/crashes/<ts>-<proc>-<pid>/`.
///
/// # Errors
///
/// Returns [`IcuErrorKind::Bundle`] or [`IcuErrorKind::Io`] if writing files fails.
pub fn write_crash_bundle(
    state_dir: &Path,
    identity: &ProcessIdentity,
    reason: CrashReason,
    ring_records: &[IcuRecord],
    metrics: &MetricsSnapshot,
    state_snapshots: &BTreeMap<String, Value>,
    policy: &RedactPolicy,
) -> IcuResult<PathBuf> {
    let now_ms = realtime_ms();
    let crashes_dir = state_dir.join("crashes");
    fs::create_dir_all(&crashes_dir)?;

    let bundle_id = format!("{now_ms}-{}-{}", identity.proc_name, identity.pid);
    let bundle_dir = crashes_dir.join(&bundle_id);
    fs::create_dir_all(&bundle_dir)?;

    let manifest = BundleManifest {
        schema_version: 1,
        bundle_id,
        created_unix_ms: now_ms,
        fingerprint: compute_fingerprint(&identity.proc_name, &reason),
        identity: identity.clone(),
        reason,
    };

    write_json_file(&bundle_dir.join("manifest.json"), &manifest)?;
    write_jsonl_file(&bundle_dir.join("ring.jsonl"), ring_records)?;
    write_json_file(&bundle_dir.join("metrics.json"), metrics)?;
    write_json_file(&bundle_dir.join("state.json"), state_snapshots)?;
    write_json_file(
        &bundle_dir.join("hardware.json"),
        &collect_hardware_info(policy),
    )?;
    write_json_file(&bundle_dir.join("env.json"), &collect_redacted_env(policy))?;

    enforce_retention(&crashes_dir, &RetentionPolicy::default());
    Ok(bundle_dir)
}

/// Inputs for writing a child-death bundle from `alphonso-session` on abnormal child exit.
#[derive(Debug, Clone)]
pub struct ChildDeathBundleInput {
    /// Logical supervised service name (for example `"alphonso-shell"`).
    pub service: String,
    /// Dead child PID if known.
    pub child_pid: Option<u32>,
    /// Supervisor restart generation of the dead child.
    pub generation: u32,
    /// Exit code if the child exited normally with non-zero code.
    pub exit_code: Option<i32>,
    /// Signal number if killed by signal (for example `11` for `SIGSEGV`, `9` for `SIGKILL`).
    pub signal: Option<i32>,
    /// Child uptime prior to exit in milliseconds.
    pub uptime_ms: u64,
    /// Last 256 stderr/stdout lines retained by `ChildLogHub`.
    pub stderr_tail: Vec<String>,
    /// Current cgroup `memory.events`, if readable.
    pub cgroup_memory_events: Option<CgroupMemoryEvents>,
    /// Observed delta in `oom_kill` across this child's lifetime.
    pub oom_kill_delta: u64,
}

/// Writes a child-death bundle capturing stderr tail, last runtime metrics snapshot, and cgroup OOM info.
///
/// # Errors
///
/// Returns [`IcuError`] on filesystem or JSON serialization error.
pub fn write_child_death_bundle(
    runtime_dir: &Path,
    state_dir: &Path,
    supervisor_identity: &ProcessIdentity,
    input: &ChildDeathBundleInput,
    policy: &RedactPolicy,
) -> IcuResult<PathBuf> {
    let now_ms = realtime_ms();
    let crashes_dir = state_dir.join("crashes");
    fs::create_dir_all(&crashes_dir)?;

    let pid = input.child_pid.unwrap_or(0);
    let bundle_id = format!("{now_ms}-{}-{pid}-death", input.service);
    let bundle_dir = crashes_dir.join(&bundle_id);
    fs::create_dir_all(&bundle_dir)?;

    let coredumpctl_hint = if pid > 0 {
        format!("coredumpctl info {pid}")
    } else {
        format!("coredumpctl list {}", input.service)
    };

    let reason = CrashReason::ChildDeath {
        service: input.service.clone(),
        exit_code: input.exit_code,
        signal: input.signal,
        uptime_ms: input.uptime_ms,
        cgroup_memory_events: input.cgroup_memory_events,
        oom_kill_delta: input.oom_kill_delta,
        coredumpctl_hint,
    };

    let mut child_identity = supervisor_identity.clone();
    child_identity.proc_name = input.service.clone();
    child_identity.pid = pid;
    child_identity.generation = input.generation;

    let manifest = BundleManifest {
        schema_version: 1,
        bundle_id,
        created_unix_ms: now_ms,
        fingerprint: compute_fingerprint(&input.service, &reason),
        identity: child_identity,
        reason,
    };

    write_json_file(&bundle_dir.join("manifest.json"), &manifest)?;

    // Copy child's last runtime metrics snapshot if present (<= 10s stale).
    if pid > 0 {
        let snap_path = runtime_dir.join(format!("{}-{pid}.json", input.service));
        if let Ok(raw) = fs::read_to_string(&snap_path) {
            let _ = fs::write(bundle_dir.join("metrics.json"), raw);
        }
    }

    // Write redacted stderr tail as JSONL records for uniform inspection.
    let redacted_lines: Vec<String> = input
        .stderr_tail
        .iter()
        .map(|l| crate::redact::redact_text(l, policy))
        .collect();
    write_json_file(&bundle_dir.join("stderr_tail.json"), &redacted_lines)?;
    write_json_file(
        &bundle_dir.join("hardware.json"),
        &collect_hardware_info(policy),
    )?;
    write_json_file(&bundle_dir.join("env.json"), &collect_redacted_env(policy))?;

    enforce_retention(&crashes_dir, &RetentionPolicy::default());
    Ok(bundle_dir)
}

/// Creates an exportable offline diagnostic bundle under `<state_dir>/bundles/`.
///
/// Collects recent journald entries (when `journalctl` is available), runtime snapshots,
/// crash manifests, runtime gaps, and hardware info. Optionally creates a `.tar.gz` archive.
///
/// # Errors
///
/// Returns [`IcuError`] if bundle creation fails.
pub fn create_diagnostic_bundle(
    runtime_dir: &Path,
    state_dir: &Path,
    session_id: Option<&str>,
    minutes: u32,
    create_tar: bool,
    policy: &RedactPolicy,
) -> IcuResult<PathBuf> {
    let now_s = realtime_secs();
    let bundles_root = state_dir.join("bundles");
    fs::create_dir_all(&bundles_root)?;

    let name = format!("alphonso-diag-{now_s}");
    let out_dir = bundles_root.join(&name);
    fs::create_dir_all(&out_dir)?;

    // 1. Copy runtime snapshots.
    let mut snapshots: BTreeMap<String, Value> = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(runtime_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Ok(text) = fs::read_to_string(&path)
                && let Ok(val) = serde_json::from_str::<Value>(&text)
            {
                let key = entry.file_name().to_string_lossy().into_owned();
                snapshots.insert(key, val);
            }
        }
    }
    write_json_file(&out_dir.join("runtime_snapshots.json"), &snapshots)?;

    // 2. Copy gaps report & crash manifests.
    let gaps = GapsReport::load(&state_dir.join("gaps.json"));
    write_json_file(&out_dir.join("gaps.json"), &gaps)?;

    let crashes = list_crash_bundles(state_dir);
    write_json_file(&out_dir.join("crashes.json"), &crashes)?;

    // 3. Hardware & redacted env.
    write_json_file(&out_dir.join("hardware.json"), &collect_hardware_info(policy))?;
    write_json_file(&out_dir.join("env.json"), &collect_redacted_env(policy))?;

    // 4. Optional local journalctl capture for the current session (strictly offline).
    let mut journal_cmd = Command::new("journalctl");
    journal_cmd
        .arg("--user")
        .arg("-o")
        .arg("json")
        .arg("--since")
        .arg(format!("-{}min", minutes.max(1)));
    if let Some(sid) = session_id
        && !sid.is_empty()
    {
        journal_cmd.arg(format!("ALPHONSO_SESSION_ID={sid}"));
    }
    if let Ok(output) = journal_cmd.output()
        && output.status.success()
    {
        let raw = String::from_utf8_lossy(&output.stdout);
        let redacted = crate::redact::redact_text(&raw, policy);
        let _ = fs::write(out_dir.join("journal.jsonl"), redacted);
    }

    if create_tar {
        let tar_path = bundles_root.join(format!("{name}.tar.gz"));
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&tar_path)
            .arg("-C")
            .arg(&bundles_root)
            .arg(&name)
            .status()
            .map_err(|err| {
                IcuError::with_source(
                    IcuErrorKind::Bundle,
                    format!("failed invoking tar for diagnostic bundle: {err}"),
                    err,
                )
            })?;
        if !status.success() {
            return Err(IcuError::new(
                IcuErrorKind::Bundle,
                format!("tar exited with status {status}"),
            ));
        }
        return Ok(tar_path);
    }

    Ok(out_dir)
}

/// Lists crash and child-death manifests under `<state_dir>/crashes/`, newest first.
#[must_use]
pub fn list_crash_bundles(state_dir: &Path) -> Vec<BundleManifest> {
    let crashes_dir = state_dir.join("crashes");
    let mut manifests = Vec::new();
    let Ok(entries) = fs::read_dir(&crashes_dir) else {
        return manifests;
    };
    for entry in entries.flatten() {
        let manifest_path = entry.path().join("manifest.json");
        if let Ok(text) = fs::read_to_string(&manifest_path)
            && let Ok(manifest) = serde_json::from_str::<BundleManifest>(&text)
        {
            manifests.push(manifest);
        }
    }
    manifests.sort_by_key(|b| std::cmp::Reverse(b.created_unix_ms));
    manifests
}

fn enforce_retention(crashes_dir: &Path, policy: &RetentionPolicy) {
    let Ok(entries) = fs::read_dir(crashes_dir) else {
        return;
    };
    let mut metas = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let created_unix_ms = fs::read_to_string(path.join("manifest.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<BundleManifest>(&s).ok())
            .map_or(0, |m| m.created_unix_ms);
        let size_bytes = dir_size_bytes(&path);
        metas.push(BundleMeta {
            path,
            created_unix_ms,
            size_bytes,
        });
    }
    for old in plan_retention(&metas, policy) {
        let _ = fs::remove_dir_all(old);
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0_u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(md) = entry.metadata() {
                total = total.saturating_add(md.len());
            }
        }
    }
    total
}

fn write_json_file<T: Serialize>(path: &Path, value: &T) -> IcuResult<()> {
    let data = serde_json::to_vec_pretty(value)?;
    fs::write(path, data)?;
    Ok(())
}

fn write_jsonl_file(path: &Path, records: &[IcuRecord]) -> IcuResult<()> {
    let mut buf = String::new();
    for rec in records {
        buf.push_str(&serde_json::to_string(rec)?);
        buf.push('\n');
    }
    fs::write(path, buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_prunes_oldest_by_count_and_size() {
        let metas = vec![
            BundleMeta {
                path: PathBuf::from("/tmp/b1"),
                created_unix_ms: 100,
                size_bytes: 50,
            },
            BundleMeta {
                path: PathBuf::from("/tmp/b2"),
                created_unix_ms: 200,
                size_bytes: 50,
            },
            BundleMeta {
                path: PathBuf::from("/tmp/b3"),
                created_unix_ms: 300,
                size_bytes: 50,
            },
        ];
        let policy = RetentionPolicy {
            max_bundles: 2,
            max_bytes: 1000,
        };
        assert_eq!(plan_retention(&metas, &policy), vec![PathBuf::from("/tmp/b1")]);

        let tight = RetentionPolicy {
            max_bundles: 10,
            max_bytes: 75,
        };
        assert_eq!(
            plan_retention(&metas, &tight),
            vec![PathBuf::from("/tmp/b2"), PathBuf::from("/tmp/b1")]
        );
    }
}
