//! Integration test verifying `alphonso-icu repro` generates a faithful Rust FSM
//! regression test skeleton from recorded transition events.

#![cfg(feature = "enabled")]
#![expect(clippy::expect_used, reason = "integration test assertions")]

use std::fs;

use std::process::Command;

use alphonso_icu::bundle::{BundleManifest, CrashReason};
use alphonso_icu::identity::{EnvSnapshot, identity_from};
use alphonso_icu::query::load_records_from_jsonl;
use alphonso_icu::record::{IcuRecord, Severity};
use alphonso_icu::redact::FieldValue;
use alphonso_icu::reflect::{generate_crash_repro_test, generate_fsm_repro_test};
use alphonso_icu::sinks::JsonlSink;

#[test]
fn repro_codegen_reconstructs_full_lock_fsm_sequence_from_jsonl() {
    let dir = std::env::temp_dir().join(format!("alphonso-icu-repro-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let ring_path = dir.join("ring.jsonl");
    let sink = JsonlSink::open(&ring_path).expect("open ring");

    let id = identity_from(&EnvSnapshot::default(), "alphonso-greeter", "0.1.0", 77, "b", "s");
    let steps = [
        ("lock.transition.applied", "Unlocked", "Locking", "RequestLock"),
        ("lock.transition.applied", "Locking", "Locked { outputs_blanked: true }", "LockAcknowledged"),
        ("lock.transition.applied", "Locked { outputs_blanked: true }", "SurfaceCrashed { outputs_blanked: true }", "SurfaceCrashedOrDisconnected"),
        ("lock.transition.rejected", "SurfaceCrashed { outputs_blanked: true }", "SurfaceCrashed { outputs_blanked: true }", "AuthSucceeded"),
    ];

    for (idx, (ev, from, to, on)) in steps.iter().enumerate() {
        let mut rec = IcuRecord::new(&id, idx as u64, idx as u64 * 10, idx as u64 * 10, Severity::Info, "greeter::lock", "t");
        rec.event = Some((*ev).to_owned());
        rec.fields.insert("machine".to_owned(), FieldValue::Str("lock".to_owned()));
        rec.fields.insert("from".to_owned(), FieldValue::Str((*from).to_owned()));
        rec.fields.insert("to".to_owned(), FieldValue::Str((*to).to_owned()));
        rec.fields.insert("on".to_owned(), FieldValue::Str((*on).to_owned()));
        sink.emit(&rec).expect("emit transition");
    }

    let loaded = load_records_from_jsonl(&ring_path).expect("load ring");
    let code = generate_fsm_repro_test("lock-crash-01", &loaded);
    assert!(code.contains("fn repro_fsm_lock_crash_01()"));
    assert!(code.contains("LockEvent::RequestLock"));
    assert!(code.contains("LockEvent::LockAcknowledged"));
    assert!(code.contains("LockEvent::SurfaceCrashedOrDisconnected"));
    assert!(code.contains("LockEvent::AuthSucceeded"));
    assert!(code.contains("res_3.is_err()"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repro_codegen_pins_child_death_manifest_without_fsm_transitions() {
    let manifest = BundleManifest {
        schema_version: 1,
        bundle_id: "1798246724475-alphonso-shell-2188570-death".to_owned(),
        created_unix_ms: 1_798_246_724_475,
        fingerprint: "alphonso-shell:signal:9".to_owned(),
        identity: identity_from(
            &EnvSnapshot::default(),
            "alphonso-shell",
            "0.1.0",
            2_188_570,
            "boot-b",
            "sess-s",
        ),
        reason: CrashReason::ChildDeath {
            service: "alphonso-shell".to_owned(),
            exit_code: None,
            signal: Some(9),
            uptime_ms: 8,
            cgroup_memory_events: None,
            oom_kill_delta: 0,
            coredumpctl_hint: "coredumpctl info 2188570".to_owned(),
        },
    };
    let code = generate_crash_repro_test(
        "1798246724475-alphonso-shell-2188570-death",
        &manifest,
    );
    assert!(code.contains("fn repro_crash_1798246724475_alphonso_shell_2188570_death()"));
    assert!(code.contains("assert_eq!(manifest.identity.proc_name, \"alphonso-shell\")"));
    assert!(code.contains("assert_eq!(manifest.fingerprint, \"alphonso-shell:signal:9\")"));
    assert!(code.contains("assert_eq!(*signal, Some(9))"));
    assert!(code.contains("assert_eq!(*exit_code, None)"));
}

#[test]
fn repro_cli_accepts_child_death_bundle_without_ring_jsonl() {
    let dir = std::env::temp_dir().join(format!(
        "alphonso-icu-repro-child-death-{}",
        std::process::id()
    ));
    let bundle_dir = dir.join("1798246724468-alphonso-bg-2188491-death");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
    let manifest = BundleManifest {
        schema_version: 1,
        bundle_id: "1798246724468-alphonso-bg-2188491-death".to_owned(),
        created_unix_ms: 1_798_246_724_468,
        fingerprint: "alphonso-bg:exit:1".to_owned(),
        identity: identity_from(
            &EnvSnapshot::default(),
            "alphonso-bg",
            "0.1.0",
            2_188_491,
            "boot-b",
            "sess-s",
        ),
        reason: CrashReason::ChildDeath {
            service: "alphonso-bg".to_owned(),
            exit_code: Some(1),
            signal: None,
            uptime_ms: 10,
            cgroup_memory_events: None,
            oom_kill_delta: 0,
            coredumpctl_hint: "coredumpctl info 2188491".to_owned(),
        },
    };
    fs::write(
        bundle_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("encode manifest"),
    )
    .expect("write manifest");

    let output = Command::new(env!("CARGO_BIN_EXE_alphonso-icu"))
        .args(["repro", &bundle_dir.to_string_lossy()])
        .output()
        .expect("run repro");
    assert!(
        output.status.success(),
        "repro failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fn repro_crash_1798246724468_alphonso_bg_2188491_death()"));
    assert!(stdout.contains("assert_eq!(manifest.fingerprint, \"alphonso-bg:exit:1\")"));
    assert!(stdout.contains("assert_eq!(*exit_code, Some(1))"));

    let _ = fs::remove_dir_all(&dir);
}
