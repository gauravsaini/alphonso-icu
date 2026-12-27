//! Integration test driving `alphonso_icu::mcp::McpServer::serve_stdio` over in-memory
//! buffers across `initialize`, `tools/list`, and all 10 MCP tools.

#![cfg(feature = "enabled")]
#![expect(clippy::expect_used, reason = "integration test assertions")]

use std::fs;
use std::io::Cursor;

use alphonso_icu::identity::{EnvSnapshot, identity_from};
use alphonso_icu::mcp::{MCP_PROTOCOL_VERSION, McpConfig, McpServer};
use alphonso_icu::record::{IcuRecord, Severity};
use alphonso_icu::sinks::JsonlSink;
use serde_json::{Value, json};

#[test]
fn mcp_server_lists_and_serves_all_ten_tools_over_stdio() {
    let dir = std::env::temp_dir().join(format!("alphonso-icu-mcp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let rt_dir = dir.join("runtime");
    let st_dir = dir.join("state");
    fs::create_dir_all(&rt_dir).expect("mkdir runtime");
    fs::create_dir_all(&st_dir).expect("mkdir state");

    let jsonl_path = dir.join("events.jsonl");
    let sink = JsonlSink::open(&jsonl_path).expect("open jsonl");
    let id = identity_from(&EnvSnapshot::default(), "alphonso-session", "0.1.0", 20, "b", "sess-mcp");

    let mut r1 = IcuRecord::new(&id, 1000, 10_000_000, 10_000_000, Severity::Info, "session", "start");
    r1.event = Some("session.startup.started".to_owned());
    r1.op_id = Some("op-root-1".to_owned());
    sink.emit(&r1).expect("emit r1");

    let mut r2 = IcuRecord::new(&id, 1050, 60_000_000, 60_000_000, Severity::Info, "session", "ready");
    r2.event = Some("session.ready".to_owned());
    r2.op_id = Some("op-root-1".to_owned());
    sink.emit(&r2).expect("emit r2");

    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "icu_status", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "icu_events", "arguments": {"op_id": "op-root-1"}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "icu_trace", "arguments": {"op_id": "op-root-1"}}}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "icu_startup", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "icu_metrics", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "icu_violations", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "icu_crashes", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "icu_gaps", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "icu_bundle", "arguments": {"minutes": 5, "tar": false}}}),
        json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "icu_set_filter", "arguments": {"proc_name": "alphonso-comp", "directives": "debug", "ttl_secs": 99999}}}),
        json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "icu_set_filter", "arguments": {"proc_name": "alphonso-comp", "directives": "[invalid[["}}}),
    ];

    let mut input_buf = String::new();
    for req in &requests {
        input_buf.push_str(&serde_json::to_string(req).expect("encode req"));
        input_buf.push('\n');
    }

    let mut server = McpServer::new(McpConfig {
        runtime_dir: rt_dir.clone(),
        state_dir: st_dir.clone(),
        jsonl_path: Some(jsonl_path),
        coverage_path: None,
        home_dir: Some("/home/tester".to_owned()),
    });

    let mut output_bytes = Vec::new();
    server
        .serve_stdio(Cursor::new(input_buf.as_bytes()), &mut output_bytes)
        .expect("serve_stdio");

    let output_str = String::from_utf8(output_bytes).expect("utf8");
    let responses: Vec<Value> = output_str
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("parse resp"))
        .collect();
    assert_eq!(responses.len(), requests.len());

    // initialize
    assert_eq!(
        responses[0]["result"]["protocolVersion"],
        Value::String(MCP_PROTOCOL_VERSION.to_owned())
    );
    // tools/list returns all 10 tools
    let tools = responses[1]["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 10);

    // icu_events returned 2 records
    assert_eq!(responses[3]["result"]["structuredContent"]["count"], 2);
    // icu_trace stitched 2 nodes spanning 50ms
    assert_eq!(responses[4]["result"]["structuredContent"]["total_duration_ms"], 50);
    // icu_startup captured 2 phases
    assert_eq!(
        responses[5]["result"]["structuredContent"]["phases"]
            .as_array()
            .expect("phases")
            .len(),
        2
    );
    // icu_bundle wrote strictly under state_dir
    let bundle_path = responses[10]["result"]["structuredContent"]["bundle_path"]
        .as_str()
        .expect("bundle_path");
    assert!(bundle_path.starts_with(st_dir.to_string_lossy().as_ref()));
    assert!(std::path::Path::new(bundle_path).is_dir());

    // icu_set_filter succeeded and wrote override file
    assert!(responses[11]["error"].is_null());
    assert!(rt_dir.join("filter-alphonso-comp.json").is_file());

    // invalid filter directive rejected cleanly
    assert!(!responses[12]["error"].is_null());

    let _ = fs::remove_dir_all(&dir);
}
