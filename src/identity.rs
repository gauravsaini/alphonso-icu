//! Process identity, cross-process correlation IDs, and monotonic/boottime clocks.
//!
//! Pure functions derive [`ProcessIdentity`] deterministically from an explicit
//! [`EnvSnapshot`] and `boot_id`; OS adapters use `rustix::rand::getrandom` and
//! `rustix::time::clock_gettime`.

use std::path::PathBuf;

use rustix::rand::{GetRandomFlags, getrandom};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};

/// Environment variable carrying the 128-bit hex session identifier across processes.
pub const ALPHONSO_ICU_SESSION_ID: &str = "ALPHONSO_ICU_SESSION_ID";
/// Environment variable carrying the greeter login operation ID into the user session.
pub const ALPHONSO_ICU_LOGIN_OP: &str = "ALPHONSO_ICU_LOGIN_OP";
/// Environment variable carrying a cross-process parent operation ID.
pub const ALPHONSO_ICU_PARENT_OP: &str = "ALPHONSO_ICU_PARENT_OP";
/// Environment variable carrying the supervisor restart generation counter for a service.
pub const ALPHONSO_ICU_GENERATION: &str = "ALPHONSO_ICU_GENERATION";
/// Environment variable selecting an explicit sink (`stderr`, `journald`, or `jsonl:<path>`).
pub const ALPHONSO_ICU_SINK: &str = "ALPHONSO_ICU_SINK";
/// Environment variable forcing stderr tee alongside journald (`1` or `true`, set by `alphonso-session`).
pub const ALPHONSO_ICU_STDERR: &str = "ALPHONSO_ICU_STDERR";
/// Environment variable enabling strict CI gate tracking (`1` or `true`).
pub const ALPHONSO_ICU_STRICT: &str = "ALPHONSO_ICU_STRICT";
/// Environment variable selecting ICU mode (`minimal` disables background sampling).
pub const ALPHONSO_ICU_MODE: &str = "ALPHONSO_ICU";
/// Primary log filter environment variable (falls back to `RUST_LOG`).
pub const ALPHONSO_LOG: &str = "ALPHONSO_LOG";

/// Snapshot of relevant process environment variables for pure identity construction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSnapshot {
    /// Inherited `ALPHONSO_ICU_SESSION_ID`, if present.
    pub session_id: Option<String>,
    /// Inherited `ALPHONSO_ICU_LOGIN_OP`, if present.
    pub login_op_id: Option<String>,
    /// Inherited `ALPHONSO_ICU_PARENT_OP`, if present.
    pub parent_op_id: Option<String>,
    /// Inherited `ALPHONSO_ICU_GENERATION`, if present.
    pub generation: Option<u32>,
    /// Optional `ALPHONSO_ICU_SINK` directive.
    pub sink: Option<String>,
    /// Whether `ALPHONSO_ICU_STDERR=1` tees logs to stderr even when journald is active.
    pub tee_stderr: bool,
    /// Whether `ALPHONSO_ICU_STRICT=1` is active.
    pub strict: bool,
    /// Whether `ALPHONSO_ICU=minimal` is active.
    pub minimal: bool,
    /// Resolved log filter directive (`ALPHONSO_LOG` or `RUST_LOG`).
    pub log_filter: Option<String>,
    /// Resolved `XDG_RUNTIME_DIR`.
    pub runtime_dir: Option<PathBuf>,
    /// Resolved `XDG_STATE_HOME`.
    pub state_home: Option<PathBuf>,
    /// Resolved `HOME` directory (used for path redaction and default XDG state).
    pub home_dir: Option<String>,
}

impl EnvSnapshot {
    /// Captures the current process environment into an [`EnvSnapshot`].
    #[must_use]
    pub fn from_process_env() -> Self {
        let non_empty = |key: &str| -> Option<String> {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let is_truthy = |key: &str| -> bool {
            non_empty(key).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        };
        let minimal =
            non_empty(ALPHONSO_ICU_MODE).is_some_and(|v| v.eq_ignore_ascii_case("minimal"));
        let generation = non_empty(ALPHONSO_ICU_GENERATION).and_then(|v| v.parse::<u32>().ok());
        let log_filter = non_empty(ALPHONSO_LOG).or_else(|| non_empty("RUST_LOG"));
        let runtime_dir = non_empty("XDG_RUNTIME_DIR").map(PathBuf::from);
        let state_home = non_empty("XDG_STATE_HOME").map(PathBuf::from);
        let home_dir = non_empty("HOME");

        Self {
            session_id: non_empty(ALPHONSO_ICU_SESSION_ID),
            login_op_id: non_empty(ALPHONSO_ICU_LOGIN_OP),
            parent_op_id: non_empty(ALPHONSO_ICU_PARENT_OP),
            generation,
            sink: non_empty(ALPHONSO_ICU_SINK),
            tee_stderr: is_truthy(ALPHONSO_ICU_STDERR),
            strict: is_truthy(ALPHONSO_ICU_STRICT),
            minimal,
            log_filter,
            runtime_dir,
            state_home,
            home_dir,
        }
    }

    /// Resolves the runtime ICU directory (`$XDG_RUNTIME_DIR/alphonso/icu` or `/tmp/alphonso-icu-runtime-<uid>`).
    #[must_use]
    pub fn icu_runtime_dir(&self) -> PathBuf {
        if let Some(ref rt) = self.runtime_dir {
            rt.join("alphonso").join("icu")
        } else {
            let uid = rustix::process::getuid().as_raw();
            PathBuf::from(format!("/tmp/alphonso-icu-runtime-{uid}"))
        }
    }

    /// Resolves the persistent state ICU directory (`$XDG_STATE_HOME/alphonso/icu` or `~/.local/state/alphonso/icu`).
    #[must_use]
    pub fn icu_state_dir(&self) -> PathBuf {
        if let Some(ref state) = self.state_home {
            state.join("alphonso").join("icu")
        } else if let Some(ref home) = self.home_dir {
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("alphonso")
                .join("icu")
        } else {
            let uid = rustix::process::getuid().as_raw();
            PathBuf::from(format!("/tmp/alphonso-icu-state-{uid}"))
        }
    }
}

/// Immutable telemetry identity attached to every record emitted by a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// Logical binary name (for example `"alphonso-comp"`).
    pub proc_name: String,
    /// Package version string.
    pub version: String,
    /// Operating system process ID.
    pub pid: u32,
    /// Supervisor restart generation (`0` for initial spawn).
    pub generation: u32,
    /// Kernel boot identifier (`/proc/sys/kernel/random/boot_id`).
    pub boot_id: String,
    /// 128-bit hex session identifier shared by all processes in one login session.
    pub session_id: String,
    /// Optional login operation ID inherited from `alphonso-greeter` via `greetd`.
    pub login_op_id: Option<String>,
    /// Optional parent operation ID inherited from the spawning process.
    pub parent_op_id: Option<String>,
}

/// Pure constructor deriving [`ProcessIdentity`] from explicit inputs.
#[must_use]
pub fn identity_from(
    env: &EnvSnapshot,
    proc_name: &str,
    version: &str,
    pid: u32,
    boot_id: &str,
    fallback_session_id: &str,
) -> ProcessIdentity {
    let session_id = env
        .session_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_session_id)
        .to_owned();
    let parent_op_id = env.parent_op_id.clone().or_else(|| env.login_op_id.clone());
    ProcessIdentity {
        proc_name: proc_name.to_owned(),
        version: version.to_owned(),
        pid,
        generation: env.generation.unwrap_or(0),
        boot_id: boot_id.trim().to_owned(),
        session_id,
        login_op_id: env.login_op_id.clone(),
        parent_op_id,
    }
}

/// Generates a random 128-bit lowercase hex session identifier (32 hex chars).
#[must_use]
pub fn mint_session_id() -> String {
    encode_hex(&random_bytes::<16>())
}

/// Generates a random 64-bit lowercase hex operation identifier (16 hex chars).
#[must_use]
pub fn mint_op_id() -> String {
    encode_hex(&random_bytes::<8>())
}

/// Reads `/proc/sys/kernel/random/boot_id`, returning `"unknown"` if unavailable.
#[must_use]
pub fn read_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Returns current `CLOCK_MONOTONIC` timestamp in nanoseconds.
#[must_use]
pub fn monotonic_ns() -> u64 {
    let ts = clock_gettime(ClockId::Monotonic);
    timespec_to_ns(ts.tv_sec, ts.tv_nsec)
}

/// Returns current `CLOCK_BOOTTIME` timestamp in nanoseconds (advances during suspend).
#[must_use]
pub fn boottime_ns() -> u64 {
    let ts = clock_gettime(ClockId::Boottime);
    timespec_to_ns(ts.tv_sec, ts.tv_nsec)
}

/// Returns current `CLOCK_REALTIME` timestamp in milliseconds since Unix epoch.
#[must_use]
pub fn realtime_ms() -> u64 {
    let ts = clock_gettime(ClockId::Realtime);
    timespec_to_ns(ts.tv_sec, ts.tv_nsec) / 1_000_000
}

/// Returns current `CLOCK_REALTIME` timestamp in seconds since Unix epoch.
#[must_use]
pub fn realtime_secs() -> u64 {
    let ts = clock_gettime(ClockId::Realtime);
    u64::try_from(ts.tv_sec).unwrap_or(0)
}

const fn timespec_to_ns(sec: i64, nsec: i64) -> u64 {
    let s = if sec < 0 { 0 } else { sec as u64 };
    let ns = if nsec < 0 { 0 } else { nsec as u64 };
    s.saturating_mul(1_000_000_000).saturating_add(ns)
}

/// Fills a fixed-size buffer via `rustix::rand::getrandom` (single syscall, zero fds).
#[must_use]
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0_u8; N];
    let mut filled = 0_usize;
    while filled < N {
        match getrandom(&mut buf[filled..], GetRandomFlags::empty()) {
            Ok(n) if n > 0 => filled += n,
            _ => {
                // Fallback mix only if kernel getrandom fails unexpectedly.
                let seed = monotonic_ns() ^ (u64::from(std::process::id()) << 32);
                for (i, b) in buf[filled..].iter_mut().enumerate() {
                    *b = ((seed >> ((i % 8) * 8)) ^ (i as u64)) as u8;
                }
                break;
            }
        }
    }
    buf
}

/// Encodes a byte slice into lowercase hexadecimal characters.
#[must_use]
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_from_uses_inherited_session_and_login_op() {
        let env = EnvSnapshot {
            session_id: Some("sess1234".to_owned()),
            login_op_id: Some("login99".to_owned()),
            generation: Some(2),
            ..EnvSnapshot::default()
        };
        let id = identity_from(&env, "alphonso-shell", "0.1.0", 42, "boot-a\n", "fallback");
        assert_eq!(id.session_id, "sess1234");
        assert_eq!(id.login_op_id.as_deref(), Some("login99"));
        assert_eq!(id.parent_op_id.as_deref(), Some("login99"));
        assert_eq!(id.generation, 2);
        assert_eq!(id.boot_id, "boot-a");
    }

    #[test]
    fn minted_ids_have_expected_lengths_and_uniqueness() {
        let s1 = mint_session_id();
        let s2 = mint_session_id();
        let o1 = mint_op_id();
        let o2 = mint_op_id();
        assert_eq!(s1.len(), 32);
        assert_eq!(o1.len(), 16);
        assert_ne!(s1, s2);
        assert_ne!(o1, o2);
    }
}
