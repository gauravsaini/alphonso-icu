//! End-to-end integration tests spawning the compiled `alphonso-icu` binary in `mcp` mode
//! and speaking real newline-delimited JSON-RPC 2.0 (MCP `2025-06-18`) over child stdin/stdout.

#![cfg(feature = "enabled")]
#![expect(clippy::expect_used, reason = "integration test assertions")]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use alphonso_icu::bundle::{BundleManifest, CrashReason};
use alphonso_icu::identity::{EnvSnapshot, identity_from};
use alphonso_icu::mcp::MCP_PROTOCOL_VERSION;
use alphonso_icu::record::{IcuRecord, Severity};
use alphonso_icu::redact::FieldValue;
use alphonso_icu::sinks::JsonlSink;
use serde_json::{Value, json};

fn run_mcp_session(
    work_dir: &Path,
    rt_dir: &Path,
    st_dir: &Path,
    jsonl_path: &Path,
    home_dir: &str,
    frames: &[Value],
) -> (String, Vec<Value>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_alphonso-icu"))
        .args([
            "--runtime-dir",
            &rt_dir.to_string_lossy(),
            "--state-dir",
            &st_dir.to_string_lossy(),
            "--jsonl",
            &jsonl_path.to_string_lossy(),
            "mcp",
        ])
        .current_dir(work_dir)
        .env("HOME", home_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alphonso-icu mcp");

    {
        let mut stdin = child.stdin.take().expect("child stdin");
        for frame in frames {
            let line = serde_json::to_string(frame).expect("encode json-rpc frame");
            stdin.write_all(line.as_bytes()).expect("write frame");
            stdin.write_all(b"\n").expect("write newline");
        }
        stdin.flush().expect("flush stdin");
    }

    let output = child.wait_with_output().expect("wait for alphonso-icu mcp");
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "alphonso-icu mcp exited unsuccessfully ({:?}), stderr: {stderr_str}",
        output.status
    );

    let stdout_str = String::from_utf8(output.stdout).expect("stdout must be valid utf-8");
    let mut responses = Vec::new();
    for (idx, line) in stdout_str.lines().enumerate() {
        let parsed: Value = serde_json::from_str(line)
            .expect("every stdout line must be valid JSON-RPC 2.0 without log pollution");
        assert_eq!(
            parsed["jsonrpc"], "2.0",
            "line {idx} missing jsonrpc 2.0 header"
        );
        assert!(
            parsed.get("id").is_some(),
            "line {idx} missing JSON-RPC id"
        );
        let has_result = parsed.get("result").is_some();
        let has_error = parsed.get("error").is_some();
        assert!(
            has_result ^ has_error,
            "line {idx} must have exactly one of result or error"
        );
        responses.push(parsed);
    }
    (stdout_str, responses)
}

#[test]
fn live_binary_mcp_serves_all_ten_tools_over_real_stdio() {
    let dir = std::env::temp_dir().join(format!(
        "alphonso-icu-mcp-live-populated-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let rt_dir = dir.join("rt");
    let st_dir = dir.join("st");
    fs::create_dir_all(&rt_dir).expect("mkdir rt");
    fs::create_dir_all(&st_dir).expect("mkdir st");

    // 1. Populate JSONL event stream with startup, cross-process trace, violation, and unredacted secrets.
    let jsonl_path = dir.join("events.jsonl");
    let sink = JsonlSink::open(&jsonl_path).expect("open jsonl");
    let greeter_id = identity_from(
        &EnvSnapshot::default(),
        "alphonso-greeter",
        "0.1.0",
        101,
        "boot-live",
        "sess-live",
    );
    let session_id = identity_from(
        &EnvSnapshot::default(),
        "alphonso-session",
        "0.1.0",
        102,
        "boot-live",
        "sess-live",
    );

    let mut r1 = IcuRecord::new(
        &greeter_id,
        1_000,
        10_000_000,
        10_000_000,
        Severity::Info,
        "greeter",
        "login started from /home/tester/private/login.txt",
    );
    r1.event = Some("greeter.login.started".to_owned());
    r1.op_id = Some("login-live-1".to_owned());
    r1.fields
        .insert("password".to_owned(), FieldValue::Str("hunter2-secret".to_owned()));
    r1.fields
        .insert("username".to_owned(), FieldValue::Str("tester-alice".to_owned()));
    sink.emit(&r1).expect("emit r1");

    let mut r2 = IcuRecord::new(
        &session_id,
        1_050,
        60_000_000,
        60_000_000,
        Severity::Info,
        "session",
        "startup started",
    );
    r2.event = Some("session.startup.started".to_owned());
    r2.op_id = Some("sess-live-1".to_owned());
    r2.parent_op = Some("login-live-1".to_owned());
    sink.emit(&r2).expect("emit r2");

    let mut r3 = IcuRecord::new(
        &session_id,
        1_120,
        130_000_000,
        130_000_000,
        Severity::Info,
        "session",
        "session ready",
    );
    r3.event = Some("session.ready".to_owned());
    r3.op_id = Some("sess-live-1".to_owned());
    r3.parent_op = Some("login-live-1".to_owned());
    sink.emit(&r3).expect("emit r3");

    let mut r4 = IcuRecord::new(
        &session_id,
        1_150,
        160_000_000,
        160_000_000,
        Severity::Error,
        "session",
        "invariant check failed",
    );
    r4.event = Some("icu.invariant.violated".to_owned());
    r4.op_id = Some("sess-live-1".to_owned());
    sink.emit(&r4).expect("emit r4");

    // 2. Populate runtime snapshot JSON with metrics and an anomaly.
    let comp_identity = identity_from(
        &EnvSnapshot::default(),
        "alphonso-comp",
        "0.1.0",
        std::process::id(),
        "boot-live",
        "sess-live",
    );
    let snap = json!({
        "identity": comp_identity,
        "updated_unix_ms": 1_200,
        "uptime_ms": 4_500,
        "health": "degraded",
        "health_reason": "anomalies=1",
        "exited_cleanly": false,
        "metrics": {
            "counters": { "comp.frames_idle_total": 0 },
            "gauges": {},
            "histograms": {}
        },
        "ring_stats": {
            "max_records": 8192,
            "max_bytes": 4_194_304,
            "len": 4,
            "bytes": 1024,
            "total_pushed": 4,
            "total_evicted": 0
        },
        "anomalies": [{
            "kind": "baseline_spike",
            "subject": "comp.frame_render_us",
            "value": 25_000.0,
            "baseline": 1_000.0,
            "summary": "comp.frame_render_us spiked to 25000.00"
        }]
    });
    fs::write(
        rt_dir.join(format!("alphonso-comp-{}.json", std::process::id())),
        serde_json::to_vec_pretty(&snap).expect("encode snapshot"),
    )
    .expect("write snapshot");

    // 3. Populate one crash bundle with sensitive fields to confirm redaction.
    let bundle_id = "1700000000000-alphonso-shell-999";
    let crash_dir = st_dir.join("crashes").join(bundle_id);
    fs::create_dir_all(&crash_dir).expect("mkdir crash bundle");
    let manifest = BundleManifest {
        schema_version: 1,
        bundle_id: bundle_id.to_owned(),
        created_unix_ms: 1_700_000_000_000,
        fingerprint: "alphonso-shell:panic:main.rs:10".to_owned(),
        identity: identity_from(
            &EnvSnapshot::default(),
            "alphonso-shell",
            "0.1.0",
            999,
            "boot-live",
            "sess-live",
        ),
        reason: CrashReason::Panic {
            message: "panic reading /home/tester/secrets.db".to_owned(),
            location: Some("crates/alphonso-shell/src/main.rs:10:5".to_owned()),
            thread: "main".to_owned(),
            op_id: Some("sess-live-1".to_owned()),
            span_stack: vec!["shell.init".to_owned()],
            backtrace: "frame0".to_owned(),
        },
    };
    fs::write(
        crash_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("encode manifest"),
    )
    .expect("write manifest");
    fs::write(
        crash_dir.join("state.json"),
        serde_json::to_vec_pretty(&json!({
            "token": "tok_secret_xyz",
            "cwd": "/home/tester/workspace"
        }))
        .expect("encode state"),
    )
    .expect("write state");
    fs::write(
        crash_dir.join("ring.jsonl"),
        format!(
            "{}\n",
            serde_json::to_string(&r1).expect("encode ring line")
        ),
    )
    .expect("write ring");
    fs::write(
        crash_dir.join("stderr_tail.json"),
        serde_json::to_vec_pretty(&json!(["failed opening /home/tester/private.key"]))
            .expect("encode stderr_tail"),
    )
    .expect("write stderr_tail");

    // 4. Send full MCP 2025-06-18 session over real stdio.
    let frames = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "e2e-test", "version": "1.0"}}}),
        // Notification (no `id`) MUST produce zero response line on stdout.
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "resources/list"}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "prompts/list"}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "icu_status", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "icu_events", "arguments": {"session_id": "sess-live"}}}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "icu_trace", "arguments": {"op_id": "login-live-1"}}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "icu_startup", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "icu_metrics", "arguments": {"proc_name": "alphonso-comp"}}}),
        json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "icu_violations", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "icu_crashes", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "icu_crashes", "arguments": {"bundle_id": bundle_id}}}),
        json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "icu_gaps", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "icu_bundle", "arguments": {"minutes": 5, "tar": false}}}),
        json!({"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "icu_set_filter", "arguments": {"proc_name": "alphonso-comp", "directives": "debug", "ttl_secs": 300}}}),
        json!({"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "icu_set_filter", "arguments": {"proc_name": "alphonso-comp", "directives": "[invalid[["}}}),
    ];

    let (raw_stdout, responses) =
        run_mcp_session(&dir, &rt_dir, &st_dir, &jsonl_path, "/home/tester", &frames);

    // Exactly 17 responses for 18 frames (notifications/initialized produces zero line).
    assert_eq!(responses.len(), frames.len() - 1);

    // Zero leakage of raw secrets, plaintext usernames, or $HOME paths anywhere on stdout.
    assert!(!raw_stdout.contains("hunter2-secret"));
    assert!(!raw_stdout.contains("tok_secret_xyz"));
    assert!(!raw_stdout.contains("tester-alice"));
    assert!(!raw_stdout.contains("/home/tester/"));

    // id 1: initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION
    );
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "alphonso-icu");

    // id 2: ping (immediately after notification, confirming zero extra line)
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    // id 3: tools/list
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(
        responses[2]["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        10
    );

    // id 4: resources/list
    assert_eq!(responses[3]["id"], 4);
    assert_eq!(responses[3]["result"]["resources"], json!([]));

    // id 5: prompts/list
    assert_eq!(responses[4]["id"], 5);
    assert_eq!(responses[4]["result"]["prompts"], json!([]));

    // id 6: icu_status
    assert_eq!(responses[5]["id"], 6);
    assert_eq!(responses[5]["result"]["isError"], false);
    assert_eq!(
        responses[5]["result"]["structuredContent"]["processes"]
            .as_array()
            .expect("processes")
            .len(),
        1
    );
    assert_eq!(
        responses[5]["result"]["structuredContent"]["crash_bundle_count"],
        1
    );

    // id 7: icu_events
    assert_eq!(responses[6]["id"], 7);
    assert_eq!(responses[6]["result"]["structuredContent"]["count"], 4);

    // id 8: icu_trace
    assert_eq!(responses[7]["id"], 8);
    assert_eq!(
        responses[7]["result"]["structuredContent"]["nodes"]
            .as_array()
            .expect("trace nodes")
            .len(),
        4
    );
    assert_eq!(
        responses[7]["result"]["structuredContent"]["total_duration_ms"],
        150
    );

    // id 9: icu_startup
    assert_eq!(responses[8]["id"], 9);
    assert_eq!(
        responses[8]["result"]["structuredContent"]["login_op_id"],
        "login-live-1"
    );
    assert_eq!(
        responses[8]["result"]["structuredContent"]["phases"]
            .as_array()
            .expect("startup phases")
            .len(),
        3
    );

    // id 10: icu_metrics
    assert_eq!(responses[9]["id"], 10);
    assert_eq!(
        responses[9]["result"]["structuredContent"]["snapshots"]
            .as_array()
            .expect("snapshots")
            .len(),
        1
    );

    // id 11: icu_violations
    assert_eq!(responses[10]["id"], 11);
    assert_eq!(
        responses[10]["result"]["structuredContent"]["violations"]
            .as_array()
            .expect("violations")
            .len(),
        1
    );
    assert_eq!(
        responses[10]["result"]["structuredContent"]["anomalies"]
            .as_array()
            .expect("anomalies")
            .len(),
        1
    );

    // id 12: icu_crashes (list)
    assert_eq!(responses[11]["id"], 12);
    assert_eq!(
        responses[11]["result"]["structuredContent"]["crashes"]
            .as_array()
            .expect("crashes")
            .len(),
        1
    );

    // id 13: icu_crashes (inspect)
    assert_eq!(responses[12]["id"], 13);
    assert_eq!(
        responses[12]["result"]["structuredContent"]["manifest"]["bundle_id"],
        bundle_id
    );
    assert_eq!(
        responses[12]["result"]["structuredContent"]["state"]["token"],
        "<redacted:secret>"
    );

    // id 14: icu_gaps
    assert_eq!(responses[13]["id"], 14);
    assert!(
        responses[13]["result"]["structuredContent"]["total_items"]
            .as_u64()
            .expect("total_items")
            >= 2
    );

    // id 15: icu_bundle writes strictly inside <tmp>/st/bundles/
    assert_eq!(responses[14]["id"], 15);
    let bundle_path_str = responses[14]["result"]["structuredContent"]["bundle_path"]
        .as_str()
        .expect("bundle_path");
    let bundle_path = Path::new(bundle_path_str);
    assert!(
        bundle_path.starts_with(st_dir.join("bundles")),
        "bundle_path {bundle_path_str} must live strictly inside <st>/bundles/"
    );
    assert!(bundle_path.is_dir());

    // id 16: icu_set_filter writes filter-alphonso-comp.json
    assert_eq!(responses[15]["id"], 16);
    assert_eq!(
        responses[15]["result"]["structuredContent"]["proc_name"],
        "alphonso-comp"
    );
    assert_eq!(
        responses[15]["result"]["structuredContent"]["directives"],
        "debug"
    );
    assert!(rt_dir.join("filter-alphonso-comp.json").is_file());

    // id 17: invalid filter rejected with clean JSON-RPC -32602 error
    assert_eq!(responses[16]["id"], 17);
    assert_eq!(responses[16]["error"]["code"], -32602);
    assert!(responses[16].get("result").is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_binary_mcp_handles_empty_directories_cleanly() {
    let dir = std::env::temp_dir().join(format!(
        "alphonso-icu-mcp-live-empty-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let rt_dir = dir.join("rt");
    let st_dir = dir.join("st");
    fs::create_dir_all(&rt_dir).expect("mkdir rt");
    fs::create_dir_all(&st_dir).expect("mkdir st");
    let jsonl_path = dir.join("events.jsonl"); // intentionally absent

    let frames = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "icu_status"}}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "icu_events", "arguments": null}}),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "icu_trace", "arguments": {"op_id": "nonexistent"}}}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "icu_startup", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "icu_metrics", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "icu_violations", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "icu_crashes", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "icu_gaps", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "icu_bundle", "arguments": {"tar": false}}}),
        json!({"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "icu_set_filter", "arguments": {"proc_name": "alphonso-comp", "directives": "info"}}}),
    ];

    let (_, responses) =
        run_mcp_session(&dir, &rt_dir, &st_dir, &jsonl_path, "/home/tester", &frames);

    assert_eq!(responses.len(), frames.len() - 1);
    for resp in &responses {
        assert!(
            resp.get("error").is_none(),
            "unexpected error on empty dirs: {resp}"
        );
    }

    assert_eq!(responses[4]["result"]["structuredContent"]["processes"], json!([]));
    assert_eq!(responses[5]["result"]["structuredContent"]["count"], 0);
    assert_eq!(responses[6]["result"]["structuredContent"]["nodes"], json!([]));
    assert_eq!(responses[7]["result"]["structuredContent"]["phases"], json!([]));
    assert_eq!(responses[8]["result"]["structuredContent"]["snapshots"], json!([]));
    assert_eq!(responses[9]["result"]["structuredContent"]["violations"], json!([]));
    assert_eq!(responses[10]["result"]["structuredContent"]["crashes"], json!([]));
    assert_eq!(responses[11]["result"]["structuredContent"]["total_items"], 0);

    let bundle_path_str = responses[12]["result"]["structuredContent"]["bundle_path"]
        .as_str()
        .expect("bundle_path");
    assert!(Path::new(bundle_path_str).starts_with(st_dir.join("bundles")));
    assert!(Path::new(bundle_path_str).is_dir());
    assert!(rt_dir.join("filter-alphonso-comp.json").is_file());

    let _ = fs::remove_dir_all(&dir);
}
