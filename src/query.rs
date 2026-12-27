//! Pure event filtering, cross-process operation-tree stitching, startup waterfall
//! extraction, and offline JSONL / `journalctl` readers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::IcuResult;
use crate::record::{IcuRecord, Severity, field_value_to_string};
use crate::redact::FieldValue;

/// Query filter over redacted [`IcuRecord`] collections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFilter {
    /// Restrict to a specific `session_id`.
    pub session_id: Option<String>,
    /// Restrict to a specific `proc_name`.
    pub proc_name: Option<String>,
    /// Minimum severity level.
    pub min_level: Option<Severity>,
    /// Require `event` to start with this prefix (for example `"comp.output"`).
    pub event_prefix: Option<String>,
    /// Restrict to records matching `op_id` or `parent_op`.
    pub op_id: Option<String>,
    /// Restrict to records with `ts_unix_ms >= since_unix_ms`.
    pub since_unix_ms: Option<u64>,
    /// Maximum records returned (`0` means unlimited).
    pub limit: usize,
}

/// Pure filter over a slice of [`IcuRecord`] values.
#[must_use]
pub fn filter_records(records: &[IcuRecord], filter: &EventFilter) -> Vec<IcuRecord> {
    let mut out = Vec::new();
    for rec in records {
        if let Some(ref sid) = filter.session_id
            && rec.session_id != *sid
        {
            continue;
        }
        if let Some(ref proc) = filter.proc_name
            && rec.proc_name != *proc
        {
            continue;
        }
        if let Some(min_lvl) = filter.min_level
            && rec.level < min_lvl
        {
            continue;
        }
        if let Some(ref pref) = filter.event_prefix {
            let matches = rec.event.as_deref().is_some_and(|e| e.starts_with(pref));
            if !matches {
                continue;
            }
        }
        if let Some(ref op) = filter.op_id {
            let matches = rec.op_id.as_deref() == Some(op.as_str())
                || rec.parent_op.as_deref() == Some(op.as_str());
            if !matches {
                continue;
            }
        }
        if let Some(since) = filter.since_unix_ms
            && rec.ts_unix_ms < since
        {
            continue;
        }
        out.push(rec.clone());
        if filter.limit > 0 && out.len() >= filter.limit {
            break;
        }
    }
    out
}

/// One node in a cross-process causal [`OpTree`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpNode {
    /// Emitting process name.
    pub proc_name: String,
    /// Emitting PID.
    pub pid: u32,
    /// `CLOCK_BOOTTIME` timestamp in nanoseconds.
    pub boot_ns: u64,
    /// Elapsed milliseconds relative to the root event.
    pub offset_ms: u64,
    /// Severity level.
    pub level: Severity,
    /// Event name (if registered).
    pub event: Option<String>,
    /// Operation ID on this record.
    pub op_id: Option<String>,
    /// Parent operation ID on this record.
    pub parent_op: Option<String>,
    /// How this node joined the trace (`"op_id"`, `"parent_op"`, `"join_key"`).
    pub join_via: String,
    /// Redacted message.
    pub message: String,
}

/// Stitched cross-process causal trace rooted at `root_op`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpTree {
    /// Root operation ID queried.
    pub root_op: String,
    /// Total duration across matched events in milliseconds.
    pub total_duration_ms: u64,
    /// Chronologically ordered trace nodes across all involved processes.
    pub nodes: Vec<OpNode>,
}

/// Pure cross-process trace stitcher joining on `op_id`, `parent_op`, and natural boundary keys
/// (`(client_pid, wl_obj)`, `(dbus_sender, dbus_serial)`, `(crtc, flip_seq)`).
#[must_use]
pub fn build_op_tree(records: &[IcuRecord], root_op: &str) -> OpTree {
    let mut known_ops: BTreeSet<String> = BTreeSet::new();
    known_ops.insert(root_op.to_owned());

    // Iteratively expand transitive child op_ids via parent_op edges.
    let mut changed = true;
    while changed {
        changed = false;
        for rec in records {
            if let Some(ref pop) = rec.parent_op
                && known_ops.contains(pop)
                && let Some(ref op) = rec.op_id
                && known_ops.insert(op.clone())
            {
                changed = true;
            }
        }
    }

    // Collect natural boundary join keys emitted by any directly matched record.
    let mut join_keys: BTreeSet<String> = BTreeSet::new();
    for rec in records {
        let direct = rec.op_id.as_deref().is_some_and(|o| known_ops.contains(o))
            || rec
                .parent_op
                .as_deref()
                .is_some_and(|p| known_ops.contains(p));
        if direct {
            for key in extract_natural_join_keys(rec) {
                join_keys.insert(key);
            }
        }
    }

    let mut matched: Vec<(&IcuRecord, &'static str)> = Vec::new();
    for rec in records {
        if rec.op_id.as_deref().is_some_and(|o| known_ops.contains(o)) {
            matched.push((rec, "op_id"));
        } else if rec
            .parent_op
            .as_deref()
            .is_some_and(|p| known_ops.contains(p))
        {
            matched.push((rec, "parent_op"));
        } else if extract_natural_join_keys(rec)
            .iter()
            .any(|k| join_keys.contains(k))
        {
            matched.push((rec, "join_key"));
        }
    }

    matched.sort_by(|(a, _), (b, _)| a.boot_ns.cmp(&b.boot_ns).then_with(|| a.ts_unix_ms.cmp(&b.ts_unix_ms)));

    let start_boot = matched.first().map_or(0, |(r, _)| r.boot_ns);
    let end_boot = matched.last().map_or(start_boot, |(r, _)| r.boot_ns);
    let nodes = matched
        .into_iter()
        .map(|(rec, join_via)| OpNode {
            proc_name: rec.proc_name.clone(),
            pid: rec.pid,
            boot_ns: rec.boot_ns,
            offset_ms: rec.boot_ns.saturating_sub(start_boot) / 1_000_000,
            level: rec.level,
            event: rec.event.clone(),
            op_id: rec.op_id.clone(),
            parent_op: rec.parent_op.clone(),
            join_via: join_via.to_owned(),
            message: rec.message.clone(),
        })
        .collect();

    OpTree {
        root_op: root_op.to_owned(),
        total_duration_ms: end_boot.saturating_sub(start_boot) / 1_000_000,
        nodes,
    }
}

fn extract_natural_join_keys(rec: &IcuRecord) -> Vec<String> {
    let mut keys = Vec::new();
    if let (Some(pid), Some(obj)) = (rec.fields.get("client_pid"), rec.fields.get("wl_obj")) {
        keys.push(format!(
            "wl:{}:{}",
            field_value_to_string(pid),
            field_value_to_string(obj)
        ));
    }
    if let (Some(sender), Some(serial)) =
        (rec.fields.get("dbus_sender"), rec.fields.get("dbus_serial"))
    {
        keys.push(format!(
            "dbus:{}:{}",
            field_value_to_string(sender),
            field_value_to_string(serial)
        ));
    }
    if let (Some(crtc), Some(seq)) = (rec.fields.get("crtc"), rec.fields.get("flip_seq")) {
        keys.push(format!(
            "drm:{}:{}",
            field_value_to_string(crtc),
            field_value_to_string(seq)
        ));
    }
    keys
}

/// One milestone in the login-to-desktop [`StartupWaterfall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupPhase {
    /// Emitting process name.
    pub proc_name: String,
    /// Phase or event label.
    pub label: String,
    /// Offset in milliseconds from earliest startup milestone.
    pub offset_ms: u64,
    /// Optional reported phase duration in microseconds.
    pub dur_us: Option<u64>,
}

/// Ordered startup waterfall spanning `greeter.login.started` through `session.ready`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupWaterfall {
    /// Session ID associated with this waterfall, if known.
    pub session_id: Option<String>,
    /// Login op ID associated with this waterfall, if present.
    pub login_op_id: Option<String>,
    /// Total elapsed milliseconds from first milestone to last milestone.
    pub total_ms: u64,
    /// Ordered startup milestones.
    pub phases: Vec<StartupPhase>,
}

/// Pure builder extracting the login/session/compositor/shell startup waterfall.
#[must_use]
pub fn build_startup_waterfall(records: &[IcuRecord]) -> StartupWaterfall {
    const STARTUP_EVENTS: &[&str] = &[
        "greeter.login.started",
        "greeter.auth.succeeded",
        "session.startup.started",
        "session.phase.completed",
        "session.env.exported",
        "session.ready",
        "comp.backend.selected",
        "comp.xwayland.ready",
        "render.adapter.selected",
        "seat.backend.selected",
        "shell.surface.ready",
    ];

    let mut relevant: Vec<&IcuRecord> = records
        .iter()
        .filter(|r| {
            r.event
                .as_deref()
                .is_some_and(|e| STARTUP_EVENTS.contains(&e))
        })
        .collect();
    relevant.sort_by(|a, b| a.boot_ns.cmp(&b.boot_ns).then_with(|| a.ts_unix_ms.cmp(&b.ts_unix_ms)));

    let start_ns = relevant.first().map_or(0, |r| r.boot_ns);
    let end_ns = relevant.last().map_or(start_ns, |r| r.boot_ns);
    let session_id = relevant.iter().find_map(|r| {
        if r.proc_name == "alphonso-session" && !r.session_id.is_empty() {
            Some(r.session_id.clone())
        } else {
            None
        }
    });
    let login_op_id = relevant.iter().find_map(|r| {
        if r.event.as_deref() == Some("greeter.login.started") {
            r.op_id.clone()
        } else {
            r.parent_op.clone()
        }
    });

    let phases = relevant
        .into_iter()
        .map(|r| {
            let phase_name = r.fields.get("phase").and_then(|v| match v {
                FieldValue::Str(s) => Some(s.clone()),
                _ => None,
            });
            let ev = r.event.as_deref().unwrap_or("event");
            let label = match phase_name {
                Some(p) => format!("{ev}:{p}"),
                None => ev.to_owned(),
            };
            let dur_us = r.fields.get("dur_us").and_then(|v| match v {
                FieldValue::Uint(u) => Some(*u),
                FieldValue::Int(i) => u64::try_from(*i).ok(),
                FieldValue::Str(s) => s.parse::<u64>().ok(),
                _ => None,
            });
            StartupPhase {
                proc_name: r.proc_name.clone(),
                label,
                offset_ms: r.boot_ns.saturating_sub(start_ns) / 1_000_000,
                dur_us,
            }
        })
        .collect();

    StartupWaterfall {
        session_id,
        login_op_id,
        total_ms: end_ns.saturating_sub(start_ns) / 1_000_000,
        phases,
    }
}

/// Reads [`IcuRecord`] entries from a JSONL file (skipping malformed lines safely).
///
/// # Errors
///
/// Returns [`crate::error::IcuError`] if `path` cannot be opened.
pub fn load_records_from_jsonl(path: &Path) -> IcuResult<Vec<IcuRecord>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<IcuRecord>(trimmed) {
            records.push(rec);
        }
    }
    Ok(records)
}

/// Queries local systemd user journal entries via `journalctl --user -o json`.
///
/// Returns an empty vector gracefully when `journalctl` is unavailable (for example in
/// minimal containers or headless CI without systemd).
#[must_use]
pub fn load_records_from_journalctl(filter: &EventFilter, minutes: u32) -> Vec<IcuRecord> {
    let mut cmd = Command::new("journalctl");
    cmd.arg("--user")
        .arg("-o")
        .arg("json")
        .arg("--no-pager")
        .arg("--since")
        .arg(format!("-{}min", minutes.max(1)));
    if let Some(ref sid) = filter.session_id {
        cmd.arg(format!("ALPHONSO_SESSION_ID={sid}"));
    }
    if let Some(ref proc) = filter.proc_name {
        cmd.arg(format!("ALPHONSO_PROC={proc}"));
    }
    // Note: op_id filtering is applied in Rust via `filter_records` so both
    // `ALPHONSO_OP_ID` and `ALPHONSO_PARENT_OP` match consistently with JSONL.

    let Ok(output) = cmd.output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let mut records = Vec::new();
    for line in raw.lines() {
        if let Ok(val) = serde_json::from_str::<Value>(line)
            && let Some(rec) = parse_journald_json(&val)
        {
            records.push(rec);
        }
    }
    filter_records(&records, filter)
}

fn journald_value_to_string(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_owned());
    }
    if let Some(arr) = v.as_array() {
        let bytes: Vec<u8> = arr
            .iter()
            .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect();
        return Some(String::from_utf8_lossy(&bytes).into_owned());
    }
    None
}

fn parse_journald_json(val: &Value) -> Option<IcuRecord> {
    let obj = val.as_object()?;
    let str_field = |k: &str| -> Option<String> { obj.get(k).and_then(journald_value_to_string) };
    let proc_name = str_field("ALPHONSO_PROC")
        .or_else(|| str_field("SYSLOG_IDENTIFIER"))?;
    let ts_unix_ms = str_field("__REALTIME_TIMESTAMP")
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(0, |us| us / 1000);
    let mono_ns = str_field("ALPHONSO_MONO_NS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let boot_ns = str_field("ALPHONSO_BOOT_NS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(mono_ns);
    let level = match str_field("PRIORITY").as_deref() {
        Some("0" | "1" | "2" | "3") => Severity::Error,
        Some("4") => Severity::Warn,
        Some("5" | "6") => Severity::Info,
        _ => Severity::Debug,
    };
    let pid = str_field("_PID")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let generation = str_field("ALPHONSO_GEN")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let mut fields = BTreeMap::new();
    for (k, v) in obj {
        if let Some(rest) = k.strip_prefix("ALPHONSO_F_")
            && let Some(s) = journald_value_to_string(v)
        {
            fields.insert(rest.to_ascii_lowercase(), FieldValue::Str(s));
        }
    }

    Some(IcuRecord {
        ts_unix_ms,
        mono_ns,
        boot_ns,
        level,
        event: str_field("ALPHONSO_EVENT"),
        target: str_field("ALPHONSO_TARGET").unwrap_or_else(|| proc_name.clone()),
        callsite: str_field("CODE_LINE_REF"),
        proc_name,
        version: str_field("ALPHONSO_VERSION").unwrap_or_default(),
        pid,
        generation,
        session_id: str_field("ALPHONSO_SESSION_ID").unwrap_or_default(),
        boot_id: str_field("_BOOT_ID").unwrap_or_default(),
        op_id: str_field("ALPHONSO_OP_ID"),
        parent_op: str_field("ALPHONSO_PARENT_OP"),
        span_stack: Vec::new(),
        message: str_field("MESSAGE").unwrap_or_default(),
        fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{EnvSnapshot, identity_from};

    #[test]
    fn op_tree_stitches_parent_op_and_natural_join_keys() {
        let g_id = identity_from(&EnvSnapshot::default(), "alphonso-greeter", "0.1.0", 10, "b", "s1");
        let s_id = identity_from(&EnvSnapshot::default(), "alphonso-session", "0.1.0", 20, "b", "s1");
        let c_id = identity_from(&EnvSnapshot::default(), "alphonso-comp", "0.1.0", 30, "b", "s1");

        let mut r1 = IcuRecord::new(&g_id, 100, 1_000_000, 1_000_000, Severity::Info, "greeter", "login");
        r1.event = Some("greeter.login.started".to_owned());
        r1.op_id = Some("login-1".to_owned());

        let mut r2 = IcuRecord::new(&s_id, 150, 51_000_000, 51_000_000, Severity::Info, "session", "start");
        r2.event = Some("session.startup.started".to_owned());
        r2.op_id = Some("sess-1".to_owned());
        r2.parent_op = Some("login-1".to_owned());
        r2.fields.insert("client_pid".to_owned(), FieldValue::Uint(99));
        r2.fields.insert("wl_obj".to_owned(), FieldValue::Uint(7));

        let mut r3 = IcuRecord::new(&c_id, 180, 81_000_000, 81_000_000, Severity::Debug, "comp", "wl");
        r3.fields.insert("client_pid".to_owned(), FieldValue::Uint(99));
        r3.fields.insert("wl_obj".to_owned(), FieldValue::Uint(7));

        let tree = build_op_tree(&[r1, r2, r3], "login-1");
        assert_eq!(tree.nodes.len(), 3);
        assert_eq!(tree.nodes[0].join_via, "op_id");
        assert_eq!(tree.nodes[1].join_via, "op_id");
        assert_eq!(tree.nodes[2].join_via, "join_key");
        assert_eq!(tree.total_duration_ms, 80);
    }
}
