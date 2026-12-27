//! Strictly local stdio JSON-RPC 2.0 MCP server (`2025-06-18`) and shared query engine
//! for both `alphonso-icu mcp` and `alphonso-icu <subcommand>` CLI commands.

use std::error::Error;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::bundle::{create_diagnostic_bundle, list_crash_bundles};
use crate::error::{IcuError, IcuErrorKind, IcuResult};
use crate::gaps::GapsReport;
use crate::query::{
    EventFilter, build_op_tree, build_startup_waterfall, filter_records,
    load_records_from_journalctl, load_records_from_jsonl,
};
use crate::record::{IcuRecord, Severity};
use crate::redact::{
    RedactPolicy, hash_edid_bytes, hash_username, load_existing_salt, redact_field, redact_text,
};
use crate::reflect::{CoverageReport, rank_backlog};
use crate::snapshot_writer::{load_runtime_snapshots, write_filter_override};

/// MCP protocol version advertised by `alphonso-icu mcp`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Configuration directing the MCP server / CLI to local runtime/state/JSONL directories.
#[derive(Debug, Clone)]
pub struct McpConfig {
    /// Directory containing runtime process snapshots (`$XDG_RUNTIME_DIR/alphonso/icu`).
    pub runtime_dir: PathBuf,
    /// Directory containing persistent state (`$XDG_STATE_HOME/alphonso/icu`).
    pub state_dir: PathBuf,
    /// Optional explicit JSONL event log file (used in offline analysis and CI tests).
    pub jsonl_path: Option<PathBuf>,
    /// Optional path to `data/icu/coverage.json` for `icu_gaps`.
    pub coverage_path: Option<PathBuf>,
    /// Optional `$HOME` prefix for redaction.
    pub home_dir: Option<String>,
}

/// Incoming JSON-RPC 2.0 request frame.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// Protocol version (`"2.0"`).
    pub jsonrpc: Option<String>,
    /// Optional request identifier (`None` for notifications).
    pub id: Option<Value>,
    /// Method name (`"initialize"`, `"tools/list"`, `"tools/call"`).
    pub method: String,
    /// Optional method parameters.
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: &'static str,
    /// Echoed request identifier.
    pub id: Value,
    /// Success payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Standard JSON-RPC or application error code.
    pub code: i64,
    /// Human-readable error message.
    pub message: String,
}

impl JsonRpcResponse {
    /// Builds a success JSON-RPC response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error JSON-RPC response.
    #[must_use]
    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Local stdio MCP server providing redacted observability introspection.
#[derive(Debug, Clone)]
pub struct McpServer {
    config: McpConfig,
    policy: RedactPolicy,
}

impl McpServer {
    /// Creates a new [`McpServer`] reading strictly local telemetry artifacts without mutating disk.
    #[must_use]
    pub fn new(config: McpConfig) -> Self {
        let salt = load_existing_salt(&config.state_dir);
        let policy = RedactPolicy {
            salt,
            home_dir: config.home_dir.clone(),
        };
        Self { config, policy }
    }

    /// Processes a single JSON-RPC line and returns an optional serialized JSON response.
    #[must_use]
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let safe_msg = redact_text(&format!("parse error: {err}"), &self.policy);
                let resp = JsonRpcResponse::err(Value::Null, -32700, safe_msg);
                return serde_json::to_string(&resp).ok();
            }
        };
        let resp = self.handle_request(req)?;
        serde_json::to_string(&resp).ok()
    }

    /// Dispatches one parsed [`JsonRpcRequest`].
    #[must_use]
    pub fn handle_request(&mut self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        if req.method.starts_with("notifications/") {
            return None;
        }
        let id = req.id?;
        if let Some(ref version) = req.jsonrpc
            && version != "2.0"
        {
            return Some(JsonRpcResponse::err(
                id,
                -32600,
                format!("unsupported jsonrpc version: {version}"),
            ));
        }
        match req.method.as_str() {
            "initialize" => Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "alphonso-icu",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )),
            "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
            "tools/list" => Some(JsonRpcResponse::ok(
                id,
                json!({ "tools": tool_definitions() }),
            )),
            "resources/list" => Some(JsonRpcResponse::ok(id, json!({ "resources": [] }))),
            "resources/templates/list" => {
                Some(JsonRpcResponse::ok(id, json!({ "resourceTemplates": [] })))
            }
            "prompts/list" => Some(JsonRpcResponse::ok(id, json!({ "prompts": [] }))),
            "tools/call" => Some(self.handle_tools_call(id, req.params)),
            other => Some(JsonRpcResponse::err(
                id,
                -32601,
                redact_text(&format!("method not found: {other}"), &self.policy),
            )),
        }
    }

    /// Serves newline-delimited JSON-RPC messages over `reader` and `writer` until EOF.
    ///
    /// # Errors
    ///
    /// Returns [`IcuError`] on I/O failure.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> IcuResult<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if let Some(resp) = self.handle_line(&line) {
                writer.write_all(resp.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    fn handle_tools_call(&mut self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params) = params else {
            return JsonRpcResponse::err(id, -32602, "missing params for tools/call");
        };
        if !params.is_object() {
            return JsonRpcResponse::err(id, -32602, "tools/call params must be a JSON object");
        }
        let Some(name) = params
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return JsonRpcResponse::err(id, -32602, "missing tool name");
        };
        let args = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return JsonRpcResponse::err(
                    id,
                    -32602,
                    "tools/call 'arguments' must be a JSON object",
                );
            }
        };
        match self.execute_tool(name, &args) {
            Ok(payload) => JsonRpcResponse::ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_default() }],
                    "structuredContent": payload,
                    "isError": false
                }),
            ),
            Err(err) => JsonRpcResponse::err(
                id,
                map_error_code(err.kind()),
                redact_text(&err.to_string(), &self.policy),
            ),
        }
    }

    fn load_events(&self, filter: &EventFilter, minutes: u32) -> IcuResult<Vec<IcuRecord>> {
        let records = if let Some(ref path) = self.config.jsonl_path {
            match load_records_from_jsonl(path) {
                Ok(all) => filter_records(&all, filter),
                Err(err) if is_not_found_error(&err) => Vec::new(),
                Err(err) => return Err(err),
            }
        } else {
            load_records_from_journalctl(filter, minutes)
        };
        Ok(records
            .into_iter()
            .map(|r| redact_record(r, &self.policy))
            .collect())
    }

    /// Executes a named ICU tool directly (shared by MCP `tools/call` and the CLI binary).
    ///
    /// # Errors
    ///
    /// Returns [`IcuError`] on invalid arguments or I/O failure.
    pub fn execute_tool(&mut self, name: &str, args: &Value) -> IcuResult<Value> {
        let raw = match name {
            "icu_status" => {
                let snapshots = load_runtime_snapshots(&self.config.runtime_dir);
                let crashes = list_crash_bundles(&self.config.state_dir);
                let procs: Vec<Value> = snapshots
                    .iter()
                    .map(|s| {
                        let alive = Path::new(&format!("/proc/{}", s.identity.pid)).exists();
                        json!({
                            "proc_name": s.identity.proc_name,
                            "pid": s.identity.pid,
                            "alive": alive,
                            "version": s.identity.version,
                            "generation": s.identity.generation,
                            "session_id": s.identity.session_id,
                            "health": s.health,
                            "health_reason": s.health_reason,
                            "uptime_ms": s.uptime_ms,
                            "exited_cleanly": s.exited_cleanly,
                            "anomalies": s.anomalies.len(),
                        })
                    })
                    .collect();
                json!({
                    "processes": procs,
                    "crash_bundle_count": crashes.len(),
                })
            }
            "icu_events" => {
                let minutes = arg_u32(args, "minutes", 15);
                let min_level = match arg_str(args, "level") {
                    Some(lvl) => Some(Severity::parse(&lvl).ok_or_else(|| {
                        IcuError::new(
                            IcuErrorKind::Mcp,
                            format!("invalid severity level '{lvl}': expected TRACE, DEBUG, INFO, WARN, or ERROR"),
                        )
                    })?),
                    None => None,
                };
                let filter = EventFilter {
                    session_id: arg_str(args, "session_id"),
                    proc_name: arg_str(args, "proc_name"),
                    min_level,
                    event_prefix: arg_str(args, "event_prefix"),
                    op_id: arg_str(args, "op_id"),
                    since_unix_ms: args.get("since_unix_ms").and_then(Value::as_u64),
                    limit: args
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(200),
                };
                let events = self.load_events(&filter, minutes)?;
                json!({ "count": events.len(), "events": events })
            }
            "icu_trace" => {
                let op_id = arg_str(args, "op_id").ok_or_else(|| {
                    IcuError::new(IcuErrorKind::Mcp, "icu_trace requires 'op_id'")
                })?;
                let all = self.load_events(&EventFilter::default(), arg_u32(args, "minutes", 30))?;
                serde_json::to_value(build_op_tree(&all, &op_id))?
            }
            "icu_startup" => {
                let all = self.load_events(&EventFilter::default(), arg_u32(args, "minutes", 60))?;
                serde_json::to_value(build_startup_waterfall(&all))?
            }
            "icu_metrics" => {
                let proc_filter = arg_str(args, "proc_name");
                let snapshots: Vec<_> = load_runtime_snapshots(&self.config.runtime_dir)
                    .into_iter()
                    .filter(|s| proc_filter.as_deref().is_none_or(|p| s.identity.proc_name == p))
                    .collect();
                json!({ "snapshots": snapshots })
            }
            "icu_violations" => {
                let all = self.load_events(&EventFilter::default(), arg_u32(args, "minutes", 30))?;
                let violations: Vec<IcuRecord> = all
                    .into_iter()
                    .filter(|r| {
                        matches!(
                            r.event.as_deref(),
                            Some(
                                "icu.invariant.violated"
                                    | "icu.bound.warning"
                                    | "icu.bound.exceeded"
                                    | "icu.loop.stalled"
                                    | "icu.anomaly.detected"
                                    | "lock.transition.rejected"
                            )
                        )
                    })
                    .collect();
                let anomalies: Vec<_> = load_runtime_snapshots(&self.config.runtime_dir)
                    .into_iter()
                    .flat_map(|s| s.anomalies)
                    .collect();
                json!({ "violations": violations, "anomalies": anomalies })
            }
            "icu_crashes" => {
                let manifests = list_crash_bundles(&self.config.state_dir);
                if let Some(bundle_id) = arg_str(args, "bundle_id") {
                    if bundle_id.contains('/')
                        || bundle_id.contains('\\')
                        || bundle_id.contains("..")
                    {
                        return Err(IcuError::new(IcuErrorKind::Mcp, "invalid bundle_id"));
                    }
                    let manifest = manifests
                        .into_iter()
                        .find(|m| m.bundle_id == bundle_id)
                        .ok_or_else(|| {
                            IcuError::new(
                                IcuErrorKind::Bundle,
                                format!("crash bundle '{bundle_id}' not found"),
                            )
                        })?;
                    let dir = self.config.state_dir.join("crashes").join(&bundle_id);
                    let state = fs::read_to_string(dir.join("state.json"))
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                    let stderr_tail = fs::read_to_string(dir.join("stderr_tail.json"))
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                    let mut ring_tail: Vec<String> = fs::read_to_string(dir.join("ring.jsonl"))
                        .map(|s| {
                            s.lines()
                                .rev()
                                .take(50)
                                .map(|line| redact_ring_line(line, &self.policy))
                                .collect()
                        })
                        .unwrap_or_default();
                    ring_tail.reverse();
                    json!({
                        "manifest": manifest,
                        "state": state,
                        "ring_tail": ring_tail,
                        "stderr_tail": stderr_tail,
                    })
                } else {
                    json!({ "crashes": manifests })
                }
            }
            "icu_gaps" => {
                let gaps = GapsReport::load(&self.config.state_dir.join("gaps.json"));
                let coverage = self
                    .config
                    .coverage_path
                    .as_ref()
                    .and_then(|p| fs::read_to_string(p).ok())
                    .and_then(|s| serde_json::from_str::<CoverageReport>(&s).ok());
                let anomalies: Vec<_> = load_runtime_snapshots(&self.config.runtime_dir)
                    .into_iter()
                    .flat_map(|s| s.anomalies)
                    .collect();
                let crashes = list_crash_bundles(&self.config.state_dir);
                serde_json::to_value(rank_backlog(
                    coverage.as_ref(),
                    &gaps,
                    &anomalies,
                    &crashes,
                ))?
            }
            "icu_bundle" => {
                let path = create_diagnostic_bundle(
                    &self.config.runtime_dir,
                    &self.config.state_dir,
                    arg_str(args, "session_id").as_deref(),
                    arg_u32(args, "minutes", 15),
                    args.get("tar").and_then(Value::as_bool).unwrap_or(false),
                    &self.policy,
                )?;
                return Ok(json!({ "bundle_path": path.display().to_string() }));
            }
            "icu_set_filter" => {
                let proc_name = arg_str(args, "proc_name").ok_or_else(|| {
                    IcuError::new(IcuErrorKind::Mcp, "icu_set_filter requires 'proc_name'")
                })?;
                let directives = arg_str(args, "directives").ok_or_else(|| {
                    IcuError::new(IcuErrorKind::Mcp, "icu_set_filter requires 'directives'")
                })?;
                let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(900);
                let ov = write_filter_override(
                    &self.config.runtime_dir,
                    &proc_name,
                    &directives,
                    ttl_secs,
                )?;
                serde_json::to_value(ov)?
            }
            other => {
                return Err(IcuError::new(
                    IcuErrorKind::Mcp,
                    format!("unknown MCP tool: '{other}'"),
                ));
            }
        };
        Ok(redact_json_value(raw, &self.policy))
    }
}

/// Returns JSON Schema tool definitions for MCP `tools/list`.
#[must_use]
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "icu_status",
            "description": "Report per-process health (Healthy/Degraded/Failed), liveness, versions, uptime, and crash count.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_events",
            "description": "Query redacted telemetry events filtered by session, process, level, event prefix, or op_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "proc_name": { "type": "string" },
                    "level": { "type": "string", "enum": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"] },
                    "event_prefix": { "type": "string" },
                    "op_id": { "type": "string" },
                    "since_unix_ms": { "type": "integer" },
                    "minutes": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_trace",
            "description": "Stitch cross-process causal operation tree for an op_id using parent_op and natural join keys.",
            "inputSchema": {
                "type": "object",
                "required": ["op_id"],
                "properties": {
                    "op_id": { "type": "string" },
                    "minutes": { "type": "integer" }
                }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_startup",
            "description": "Build login-to-desktop startup waterfall across greeter, session, comp, render, seat, and shell.",
            "inputSchema": {
                "type": "object",
                "properties": { "minutes": { "type": "integer" } }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_metrics",
            "description": "Return latest runtime metric snapshots (counters, gauges, histogram p50/p90/p99/max).",
            "inputSchema": {
                "type": "object",
                "properties": { "proc_name": { "type": "string" } }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_violations",
            "description": "List runtime invariant violations, capacity bound alerts, loop stalls, and local anomalies.",
            "inputSchema": {
                "type": "object",
                "properties": { "minutes": { "type": "integer" } }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_crashes",
            "description": "List crash and child-death bundles or inspect a specific bundle_id.",
            "inputSchema": {
                "type": "object",
                "properties": { "bundle_id": { "type": "string" } }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_gaps",
            "description": "Return ranked self-reflection instrumentation backlog combining static coverage, runtime gaps, anomalies, and crashes.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "icu_bundle",
            "description": "Create a redacted offline diagnostic bundle strictly under $XDG_STATE_HOME/alphonso/icu/bundles/.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "minutes": { "type": "integer" },
                    "tar": { "type": "boolean" }
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
        },
        {
            "name": "icu_set_filter",
            "description": "Temporarily adjust a process's tracing EnvFilter directives with mandatory TTL auto-revert (default 900s, max 3600s).",
            "inputSchema": {
                "type": "object",
                "required": ["proc_name", "directives"],
                "properties": {
                    "proc_name": { "type": "string" },
                    "directives": { "type": "string" },
                    "ttl_secs": { "type": "integer", "minimum": 1, "maximum": 3600 }
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        }
    ])
}

fn is_not_found_error(err: &IcuError) -> bool {
    err.source()
        .and_then(|s| s.downcast_ref::<std::io::Error>())
        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
}

fn redact_record(mut rec: IcuRecord, policy: &RedactPolicy) -> IcuRecord {
    rec.message = redact_text(&rec.message, policy);
    rec.target = redact_text(&rec.target, policy);
    rec.callsite = rec.callsite.map(|cs| redact_text(&cs, policy));
    rec.span_stack = rec
        .span_stack
        .into_iter()
        .map(|s| redact_text(&s, policy))
        .collect();
    rec.fields = rec
        .fields
        .into_iter()
        .map(|(k, v)| {
            let redacted = redact_field(&k, v, policy);
            (k, redacted)
        })
        .collect();
    rec
}

fn redact_ring_line(line: &str, policy: &RedactPolicy) -> String {
    if let Ok(rec) = serde_json::from_str::<IcuRecord>(line) {
        let redacted = redact_record(rec, policy);
        return serde_json::to_string(&redacted).unwrap_or_else(|_| redact_text(line, policy));
    }
    if let Ok(val) = serde_json::from_str::<Value>(line) {
        let redacted = redact_json_value(val, policy);
        return serde_json::to_string(&redacted).unwrap_or_else(|_| redact_text(line, policy));
    }
    redact_text(line, policy)
}

fn redact_json_value(val: Value, policy: &RedactPolicy) -> Value {
    match val {
        Value::String(s) => Value::String(redact_text(&s, policy)),
        Value::Array(arr) => {
            Value::Array(arr.into_iter().map(|v| redact_json_value(v, policy)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if is_secret_json_key(&lower) {
                    out.insert(k, Value::String("<redacted:secret>".to_owned()));
                } else if let Value::String(s) = v {
                    let next = if is_username_json_key(&lower) {
                        hash_username(&s, policy)
                    } else if is_edid_serial_json_key(&lower) {
                        hash_edid_bytes(s.as_bytes(), policy)
                    } else if is_user_content_json_key(&lower) {
                        format!("<redacted:text:{}>", s.len())
                    } else {
                        redact_text(&s, policy)
                    };
                    out.insert(k, Value::String(next));
                } else {
                    out.insert(k, redact_json_value(v, policy));
                }
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn is_secret_json_key(lower: &str) -> bool {
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("pam_message")
        || lower.contains("auth_message")
        || lower.contains("auth_response")
        || lower.contains("cookie")
}

fn is_username_json_key(lower: &str) -> bool {
    matches!(lower, "user" | "username" | "login_user" | "pam_user")
}

fn is_edid_serial_json_key(lower: &str) -> bool {
    lower.contains("edid_serial") || lower == "serial_number"
}

fn is_user_content_json_key(lower: &str) -> bool {
    matches!(
        lower,
        "title"
            | "window_title"
            | "notification_body"
            | "notify_body"
            | "body"
            | "clipboard"
            | "clipboard_text"
            | "query"
            | "search_query"
    )
}

fn arg_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn arg_u32(args: &Value, key: &str, default: u32) -> u32 {
    args.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(default)
}

const fn map_error_code(kind: IcuErrorKind) -> i64 {
    match kind {
        IcuErrorKind::InvalidConfig | IcuErrorKind::FilterReload | IcuErrorKind::Mcp => -32602,
        _ => -32000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_server(dir: &Path) -> McpServer {
        McpServer::new(McpConfig {
            runtime_dir: dir.join("rt"),
            state_dir: dir.join("st"),
            jsonl_path: Some(dir.join("missing-events.jsonl")),
            coverage_path: None,
            home_dir: Some("/home/alice".to_owned()),
        })
    }

    #[test]
    fn notifications_and_optional_discovery_methods_follow_mcp_spec() {
        let dir = std::env::temp_dir().join(format!("alphonso-mcp-unit-{}", std::process::id()));
        let mut server = test_server(&dir);

        // Notifications must produce zero output.
        assert!(
            server
                .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .is_none()
        );
        assert!(
            server
                .handle_line(
                    r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
                )
                .is_none()
        );

        // Optional discovery methods return empty lists rather than -32601.
        let res_line = server
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#)
            .unwrap_or_default();
        let res_val: Value = serde_json::from_str(&res_line).unwrap_or_default();
        assert_eq!(res_val["result"]["resources"], json!([]));

        let tmpl_line = server
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"resources/templates/list"}"#)
            .unwrap_or_default();
        let tmpl_val: Value = serde_json::from_str(&tmpl_line).unwrap_or_default();
        assert_eq!(tmpl_val["result"]["resourceTemplates"], json!([]));

        let pr_line = server
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#)
            .unwrap_or_default();
        let pr_val: Value = serde_json::from_str(&pr_line).unwrap_or_default();
        assert_eq!(pr_val["result"]["prompts"], json!([]));
    }

    #[test]
    fn empty_missing_dirs_and_privacy_redaction_work_cleanly() {
        let dir =
            std::env::temp_dir().join(format!("alphonso-mcp-unit-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut server = test_server(&dir);

        // Query tools succeed cleanly even when runtime_dir, state_dir, and jsonl_path do not exist.
        for (tool, args) in [
            ("icu_status", json!({})),
            ("icu_events", json!({})),
            ("icu_trace", json!({ "op_id": "missing-op" })),
            ("icu_startup", json!({})),
            ("icu_metrics", json!({})),
            ("icu_violations", json!({})),
            ("icu_crashes", json!({})),
            ("icu_gaps", json!({})),
        ] {
            let res = server.execute_tool(tool, &args);
            assert!(res.is_ok(), "tool {tool} failed on empty dirs: {res:?}");
        }

        // Redaction scrubs secrets, usernames, and home paths while preserving Anomaly.summary text.
        let raw = json!({
            "password": "my-secret-password",
            "token": "tok_abc123",
            "username": "alice",
            "note": "read /home/alice/Documents/tax.pdf",
            "summary": "sustained RSS growth 40.0 MiB/hr"
        });
        let redacted = redact_json_value(raw, &server.policy);
        let serialized = serde_json::to_string(&redacted).unwrap_or_default();
        assert!(!serialized.contains("my-secret-password"));
        assert!(!serialized.contains("tok_abc123"));
        assert!(!serialized.contains("/home/alice"));
        assert_eq!(redacted["password"], "<redacted:secret>");
        assert_eq!(redacted["token"], "<redacted:secret>");
        assert!(
            redacted["username"]
                .as_str()
                .is_some_and(|u| u.starts_with("user:"))
        );
        assert_eq!(redacted["summary"], "sustained RSS growth 40.0 MiB/hr");

        let _ = fs::remove_dir_all(&dir);
    }
}
