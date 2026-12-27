//! Self-reflection backlog ranking (`alphonso-icu reflect`) and deterministic
//! FSM regression test generation (`alphonso-icu repro`).

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;

use serde::{Deserialize, Serialize};

use crate::anomaly::Anomaly;
use crate::bundle::{BundleManifest, CrashReason};
use crate::gaps::{GapKind, GapsReport};
use crate::record::IcuRecord;
use crate::redact::FieldValue;

/// Per-crate static observability coverage entry produced by `verify-observability.mjs`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CrateCoverage {
    /// Crate name (for example `"alphonso-shell"`).
    pub crate_name: String,
    /// Total subsystem boundaries discovered in this crate.
    pub boundaries_total: u64,
    /// Boundaries with adjacent span, event, or bound instrumentation.
    pub boundaries_instrumented: u64,
    /// Coverage percentage (`0.0..=100.0`).
    pub coverage_pct: f64,
    /// Uninstrumented boundary callsites (`file:line`).
    #[serde(default)]
    pub uninstrumented_callsites: Vec<String>,
    /// Silent error-hygiene findings (`file:line`).
    #[serde(default)]
    pub error_hygiene_issues: Vec<String>,
}

/// Top-level static coverage report read from `data/icu/coverage.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageReport {
    /// Per-crate static boundary coverage map.
    #[serde(default)]
    pub crates: BTreeMap<String, CrateCoverage>,
}

/// Prioritized instrumentation or defect backlog entry produced by [`rank_backlog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacklogItem {
    /// Computed priority score (higher = more urgent).
    pub score: u64,
    /// Source category (`"crash"`, `"runtime_gap"`, `"anomaly"`, `"static_coverage"`).
    pub category: String,
    /// Process or crate name.
    pub subject: String,
    /// Concrete `file:line` or symbol callsite.
    pub callsite: String,
    /// Recurrence count.
    pub occurrences: u64,
    /// Diagnostic explanation.
    pub detail: String,
    /// Concrete next engineering action.
    pub action: String,
}

/// Complete ranked self-reflection backlog returned by `alphonso-icu reflect` and MCP `icu_gaps`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectBacklog {
    /// Total items ranked.
    pub total_items: usize,
    /// Highest-priority items first.
    pub items: Vec<BacklogItem>,
}

/// Pure ranker merging static coverage, runtime gaps, local anomalies, and crash recurrence.
#[must_use]
pub fn rank_backlog(
    coverage: Option<&CoverageReport>,
    gaps: &GapsReport,
    anomalies: &[Anomaly],
    crashes: &[BundleManifest],
) -> ReflectBacklog {
    let mut items: Vec<BacklogItem> = Vec::new();

    // 1. Recurring crash fingerprints (highest priority).
    let mut crash_counts: BTreeMap<String, (u64, &BundleManifest)> = BTreeMap::new();
    for m in crashes {
        crash_counts
            .entry(m.fingerprint.clone())
            .and_modify(|(c, _)| *c = c.saturating_add(1))
            .or_insert((1, m));
    }
    for (fp, (count, latest)) in crash_counts {
        items.push(BacklogItem {
            score: 1000_u64.saturating_add(count.saturating_mul(200)),
            category: "crash".to_owned(),
            subject: latest.identity.proc_name.clone(),
            callsite: fp.clone(),
            occurrences: count,
            detail: format!("crash fingerprint '{fp}' occurred {count} time(s)"),
            action: format!(
                "Inspect crash bundle '{}' and generate replay test via `alphonso-icu repro`.",
                latest.bundle_id
            ),
        });
    }

    // 2. Runtime blind-spot gaps.
    for entry in gaps.entries.values() {
        let base_weight: u64 = match entry.kind {
            GapKind::UnknownEvent => 700,
            GapKind::SilentExit => 650,
            GapKind::StallUnattributed => 600,
            GapKind::UnclassifiedError => 550,
            GapKind::DroppedTelemetry => 500,
            GapKind::UnexplainedLatency => 450,
            GapKind::OrphanError => 400,
        };
        items.push(BacklogItem {
            score: base_weight.saturating_add(entry.count.min(500)),
            category: "runtime_gap".to_owned(),
            subject: entry.proc_name.clone(),
            callsite: entry.callsite.clone(),
            occurrences: entry.count,
            detail: format!("[{}] {}", entry.kind.as_str(), entry.detail),
            action: entry.kind.recommended_action().to_owned(),
        });
    }

    // 3. Local anomalies (spikes, leaks, storms).
    for anom in anomalies {
        items.push(BacklogItem {
            score: 520,
            category: "anomaly".to_owned(),
            subject: anom.subject.clone(),
            callsite: anom.subject.clone(),
            occurrences: 1,
            detail: anom.summary.clone(),
            action: "Investigate resource growth or latency spike against local baseline."
                .to_owned(),
        });
    }

    // 4. Static coverage blind spots from `verify-observability.mjs`.
    if let Some(cov) = coverage {
        for crate_cov in cov.crates.values() {
            let uncov = crate_cov
                .boundaries_total
                .saturating_sub(crate_cov.boundaries_instrumented);
            for callsite in crate_cov.uninstrumented_callsites.iter().take(5) {
                items.push(BacklogItem {
                    score: 200_u64.saturating_add(uncov.min(100)),
                    category: "static_coverage".to_owned(),
                    subject: crate_cov.crate_name.clone(),
                    callsite: callsite.clone(),
                    occurrences: 1,
                    detail: format!(
                        "uninstrumented boundary in {} (coverage {:.1}%)",
                        crate_cov.crate_name, crate_cov.coverage_pct
                    ),
                    action: "Add a tracing span, registered taxonomy event, or `bound!` check at this boundary.".to_owned(),
                });
            }
            for issue in crate_cov.error_hygiene_issues.iter().take(5) {
                items.push(BacklogItem {
                    score: 300,
                    category: "error_hygiene".to_owned(),
                    subject: crate_cov.crate_name.clone(),
                    callsite: issue.clone(),
                    occurrences: 1,
                    detail: format!("silent error discard in {}", crate_cov.crate_name),
                    action: "Log structured Diagnostic `err.code` instead of silently discarding Result.".to_owned(),
                });
            }
        }
    }

    items.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.callsite.cmp(&b.callsite))
    });

    ReflectBacklog {
        total_items: items.len(),
        items,
    }
}

/// Renders a [`ReflectBacklog`] as clean Markdown for terminal or PR review.
#[must_use]
pub fn render_backlog_markdown(backlog: &ReflectBacklog) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Alphonso ICU Self-Reflection Backlog");
    let _ = writeln!(out);
    if backlog.items.is_empty() {
        let _ = writeln!(out, "No observability gaps, anomalies, or crashes detected.");
        return out;
    }
    let _ = writeln!(
        out,
        "| Rank | Score | Category | Subject | Callsite | Detail | Action |"
    );
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
    for (idx, item) in backlog.items.iter().enumerate() {
        let _ = writeln!(
            out,
            "| {} | {} | `{}` | `{}` | `{}` | {} | {} |",
            idx + 1,
            item.score,
            item.category,
            item.subject,
            item.callsite,
            item.detail.replace('|', "/"),
            item.action.replace('|', "/")
        );
    }
    out
}

/// Generates a deterministic Rust `#[test]` skeleton replaying recorded FSM transitions
/// (`lock.transition.applied` / `lock.transition.rejected`) from a diagnostic or crash bundle.
#[must_use]
pub fn generate_fsm_repro_test(bundle_id: &str, records: &[IcuRecord]) -> String {
    let transitions: Vec<&IcuRecord> = records
        .iter()
        .filter(|r| {
            matches!(
                r.event.as_deref(),
                Some("lock.transition.applied" | "lock.transition.rejected")
            )
        })
        .collect();

    let fn_suffix: String = bundle_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();

    let mut code = String::new();
    let _ = writeln!(
        code,
        "//! Auto-generated by `alphonso-icu repro` from bundle `{bundle_id}`."
    );
    let _ = writeln!(code, "#[test]");
    let _ = writeln!(code, "fn repro_fsm_{fn_suffix}() {{");

    if transitions.is_empty() {
        let _ = writeln!(
            code,
            "    // No FSM transition events were recorded in bundle `{bundle_id}`."
        );
        let _ = writeln!(code, "}}");
        return code;
    }

    let first_machine = transitions[0]
        .fields
        .get("machine")
        .and_then(|v| match v {
            FieldValue::Str(s) => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or("lock");

    if first_machine == "lock" {
        let _ = writeln!(
            code,
            "    use alphonso_greeter::{{LockEvent, SessionLockMachine}};"
        );
        let _ = writeln!(code, "    let mut machine = SessionLockMachine::new();");
        for (idx, rec) in transitions.iter().enumerate() {
            let on_ev = field_str(rec, "on").unwrap_or("RequestLock");
            let from_st = field_str(rec, "from").unwrap_or("Unlocked");
            let to_st = field_str(rec, "to").unwrap_or(from_st);
            let accepted = rec.event.as_deref() == Some("lock.transition.applied");
            let _ = writeln!(
                code,
                "    // Step {}: {} --({})--> {} (accepted={})",
                idx + 1,
                from_st,
                on_ev,
                to_st,
                accepted
            );
            if accepted {
                let _ = writeln!(
                    code,
                    "    let res_{idx} = machine.transition(LockEvent::{on_ev});"
                );
                let _ = writeln!(
                    code,
                    "    assert!(res_{idx}.is_ok(), \"step {} should succeed\");",
                    idx + 1
                );
                let _ = writeln!(
                    code,
                    "    assert_eq!(format!(\"{{:?}}\", machine.state()), \"{to_st}\");"
                );
            } else {
                let _ = writeln!(
                    code,
                    "    let res_{idx} = machine.transition(LockEvent::{on_ev});"
                );
                let _ = writeln!(
                    code,
                    "    assert!(res_{idx}.is_err(), \"step {} should be rejected (fail-closed)\");",
                    idx + 1
                );
            }
        }
    } else {
        let _ = writeln!(
            code,
            "    // Recorded transition trace for machine `{first_machine}`:"
        );
        for (idx, rec) in transitions.iter().enumerate() {
            let from_st = field_str(rec, "from").unwrap_or("?");
            let to_st = field_str(rec, "to").unwrap_or("?");
            let on_ev = field_str(rec, "on").unwrap_or("?");
            let _ = writeln!(
                code,
                "    // Step {}: {} --({})--> {}",
                idx + 1,
                from_st,
                on_ev,
                to_st
            );
        }
    }

    let _ = writeln!(code, "}}");
    code
}

/// Generates a deterministic Rust `#[test]` from a bundle `manifest.json` when the
/// bundle has no FSM transition events (for example `alphonso-session` child-death
/// bundles). The test pins the crash fingerprint, process name, and for child deaths
/// the recorded service, signal, and exit code.
#[must_use]
pub fn generate_crash_repro_test(bundle_id: &str, manifest: &BundleManifest) -> String {
    let manifest_json = serde_json::to_string(manifest).unwrap_or_else(|_| "{}".to_owned());
    let fn_suffix: String = bundle_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let mut code = String::new();
    let _ = writeln!(
        code,
        "//! Auto-generated by `alphonso-icu repro` from bundle `{bundle_id}`."
    );
    let _ = writeln!(
        code,
        "use alphonso_icu::bundle::{{BundleManifest, CrashReason, compute_fingerprint}};"
    );
    let _ = writeln!(code);
    let _ = writeln!(
        code,
        "const MANIFEST_JSON: &str = \"{}\";",
        escape_rust_string(&manifest_json)
    );
    let _ = writeln!(code);
    let _ = writeln!(code, "#[test]");
    let _ = writeln!(code, "fn repro_crash_{fn_suffix}() {{");
    let _ = writeln!(
        code,
        "    let parsed: Result<BundleManifest, _> = serde_json::from_str(MANIFEST_JSON);"
    );
    let _ = writeln!(
        code,
        "    assert!(parsed.is_ok(), \"bundle manifest must deserialize\");"
    );
    let _ = writeln!(code, "    let Ok(manifest) = parsed else {{ return; }};");
    let _ = writeln!(
        code,
        "    assert_eq!(manifest.identity.proc_name, \"{}\");",
        escape_rust_string(&manifest.identity.proc_name)
    );
    let _ = writeln!(
        code,
        "    assert_eq!(manifest.fingerprint, \"{}\");",
        escape_rust_string(&manifest.fingerprint)
    );
    let _ = writeln!(
        code,
        "    assert_eq!(manifest.fingerprint, compute_fingerprint(&manifest.identity.proc_name, &manifest.reason));"
    );
    match &manifest.reason {
        CrashReason::ChildDeath {
            service,
            exit_code,
            signal,
            ..
        } => {
            let _ = writeln!(
                code,
                "    assert!(matches!(manifest.reason, CrashReason::ChildDeath {{ .. }}));"
            );
            let _ = writeln!(
                code,
                "    if let CrashReason::ChildDeath {{ service, exit_code, signal, .. }} = &manifest.reason {{"
            );
            let _ = writeln!(
                code,
                "        assert_eq!(service, \"{}\");",
                escape_rust_string(service)
            );
            let _ = writeln!(code, "        assert_eq!(*exit_code, {exit_code:?});");
            let _ = writeln!(code, "        assert_eq!(*signal, {signal:?});");
            let _ = writeln!(
                code,
                "        assert!(signal.is_some() || exit_code.is_some_and(|code| code != 0));"
            );
            let _ = writeln!(code, "    }}");
        }
        CrashReason::Panic { .. } => {
            let _ = writeln!(
                code,
                "    assert!(matches!(manifest.reason, CrashReason::Panic {{ .. }}));"
            );
        }
        CrashReason::FlightDump { .. } => {
            let _ = writeln!(
                code,
                "    assert!(matches!(manifest.reason, CrashReason::FlightDump {{ .. }}));"
            );
        }
    }
    let _ = writeln!(code, "}}");
    code
}

fn escape_rust_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

fn field_str<'a>(rec: &'a IcuRecord, key: &str) -> Option<&'a str> {
    match rec.fields.get(key) {
        Some(FieldValue::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{EnvSnapshot, identity_from};
    use crate::record::Severity;

    #[test]
    fn generates_repro_test_from_lock_transitions() {
        let id = identity_from(&EnvSnapshot::default(), "alphonso-greeter", "0.1.0", 5, "b", "s");
        let mut r1 = IcuRecord::new(&id, 1, 100, 100, Severity::Info, "greeter::lock", "t");
        r1.event = Some("lock.transition.applied".to_owned());
        r1.fields.insert("machine".to_owned(), FieldValue::Str("lock".to_owned()));
        r1.fields.insert("from".to_owned(), FieldValue::Str("Unlocked".to_owned()));
        r1.fields.insert("to".to_owned(), FieldValue::Str("Locking".to_owned()));
        r1.fields.insert("on".to_owned(), FieldValue::Str("RequestLock".to_owned()));

        let mut r2 = IcuRecord::new(&id, 2, 200, 200, Severity::Warn, "greeter::lock", "t");
        r2.event = Some("lock.transition.rejected".to_owned());
        r2.fields.insert("machine".to_owned(), FieldValue::Str("lock".to_owned()));
        r2.fields.insert("from".to_owned(), FieldValue::Str("Locking".to_owned()));
        r2.fields.insert("to".to_owned(), FieldValue::Str("Locking".to_owned()));
        r2.fields.insert("on".to_owned(), FieldValue::Str("UnlockRequested".to_owned()));

        let code = generate_fsm_repro_test("crash-42", &[r1, r2]);
        assert!(code.contains("fn repro_fsm_crash_42()"));
        assert!(code.contains("LockEvent::RequestLock"));
        assert!(code.contains("LockEvent::UnlockRequested"));
        assert!(code.contains("res_1.is_err()"));
    }
}
