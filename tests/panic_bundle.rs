//! Integration test verifying synchronous panic-hook crash bundle generation with
//! active span stack, `op_id`, `StateProvider`, flight ring, metrics, and forced backtrace.

#![cfg(feature = "enabled")]
#![expect(clippy::expect_used, reason = "integration test assertions")]

use std::fs;
use std::process::Command;

use alphonso_icu::{BundleManifest, CrashReason, ProcessSpec, StateProvider};
use serde_json::{Value, json};

#[derive(Debug)]
struct FakeCompState;

impl StateProvider for FakeCompState {
    fn name(&self) -> &'static str {
        "compositor"
    }

    fn snapshot(&self) -> Value {
        json!({ "outputs": 2, "mode": "headless", "frames_rendered": 7 })
    }
}

#[test]
fn panic_hook_writes_complete_crash_bundle_in_child_process() {
    if std::env::var("ALPHONSO_ICU_PANIC_TEST_CHILD").as_deref() == Ok("1") {
        let icu = alphonso_icu::init(ProcessSpec::new("alphonso-panic-test", "0.1.0"))
            .expect("init icu in child");
        icu.register_state(Box::new(FakeCompState));
        icu.metrics().counter("test.before_panic").inc_by(3);

        let op_span = tracing::info_span!(
            "comp.output.hotplug",
            op_id = "op-panic-777",
            output_id = 1_u32
        );
        let _guard = op_span.enter();
        tracing::debug!(
            target: "alphonso_comp::runtime",
            event = "comp.output.hotplugged",
            output_id = 1_u32,
            width = 1920_u32,
            height = 1080_u32,
            "hotplug before simulated panic"
        );
        #[expect(clippy::panic, reason = "intentional panic to verify crash bundle hook")]
        {
            panic!("simulated compositor failure in /home/victim/secret.txt");
        }
    }

    let tmp_root = std::env::temp_dir().join(format!(
        "alphonso-icu-panic-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_root);
    let rt_dir = tmp_root.join("runtime");
    let st_dir = tmp_root.join("state");
    fs::create_dir_all(&rt_dir).expect("mkdir runtime");
    fs::create_dir_all(&st_dir).expect("mkdir state");

    let exe = std::env::current_exe().expect("current_exe");
    let output = Command::new(exe)
        .arg("--exact")
        .arg("panic_hook_writes_complete_crash_bundle_in_child_process")
        .arg("--nocapture")
        .env("ALPHONSO_ICU_PANIC_TEST_CHILD", "1")
        .env("XDG_RUNTIME_DIR", &rt_dir)
        .env("XDG_STATE_HOME", &st_dir)
        .env("HOME", "/home/victim")
        .env("ALPHONSO_ICU", "minimal")
        .output()
        .expect("spawn child test");

    assert!(
        !output.status.success(),
        "child process must exit non-zero on panic"
    );

    let icu_state = st_dir.join("alphonso").join("icu");
    let crashes_dir = icu_state.join("crashes");
    let entries: Vec<_> = fs::read_dir(&crashes_dir)
        .expect("read crashes dir")
        .flatten()
        .collect();
    assert_eq!(entries.len(), 1, "expected exactly 1 crash bundle");

    let bundle_dir = entries[0].path();
    for file in [
        "manifest.json",
        "ring.jsonl",
        "metrics.json",
        "state.json",
        "hardware.json",
        "env.json",
    ] {
        assert!(
            bundle_dir.join(file).is_file(),
            "missing bundle artifact {file}"
        );
    }

    let manifest_text = fs::read_to_string(bundle_dir.join("manifest.json")).expect("read manifest");
    assert!(
        !manifest_text.contains("/home/victim/secret.txt"),
        "panic message home path must be redacted in manifest"
    );
    let manifest: BundleManifest =
        serde_json::from_str(&manifest_text).expect("parse manifest");
    match manifest.reason {
        CrashReason::Panic {
            message,
            op_id,
            span_stack,
            backtrace,
            ..
        } => {
            assert!(message.contains("~/<redacted>.txt"), "msg={message}");
            assert_eq!(op_id.as_deref(), Some("op-panic-777"));
            assert!(span_stack.iter().any(|s| s == "comp.output.hotplug"));
            assert!(!backtrace.is_empty());
        }
        other => unreachable!("expected CrashReason::Panic, got {other:?}"),
    }

    let state_text = fs::read_to_string(bundle_dir.join("state.json")).expect("read state");
    assert!(state_text.contains("\"frames_rendered\": 7"));
    let ring_text = fs::read_to_string(bundle_dir.join("ring.jsonl")).expect("read ring");
    assert!(ring_text.contains("comp.output.hotplugged"));

    let _ = fs::remove_dir_all(&tmp_root);
}
