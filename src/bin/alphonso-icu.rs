//! Binary entrypoint for `/usr/bin/alphonso-icu` (CLI & local stdio MCP server).
//!
//! All query and mutation subcommands delegate directly to [`McpServer::execute_tool`]
//! so CLI output and MCP tool responses share one canonical implementation.

#![forbid(unsafe_code)]
#![deny(missing_docs, missing_debug_implementations)]

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use alphonso_icu::bundle::BundleManifest;
use alphonso_icu::error::{IcuError, IcuErrorKind, IcuResult};
use alphonso_icu::identity::EnvSnapshot;
use alphonso_icu::mcp::{McpConfig, McpServer};
use alphonso_icu::query::load_records_from_jsonl;
use alphonso_icu::reflect::{
    ReflectBacklog, generate_crash_repro_test, generate_fsm_repro_test, render_backlog_markdown,
};
use serde_json::{Map, Value, json};

const USAGE: &str = "\
alphonso-icu - Alphonso Desktop local observability CLI and MCP server

USAGE:
  alphonso-icu [GLOBAL_OPTIONS] <SUBCOMMAND> [ARGS]

GLOBAL OPTIONS:
  --runtime-dir <DIR>       Override ICU runtime snapshot directory
  --state-dir <DIR>         Override ICU persistent state directory
  --jsonl <FILE>            Read events from JSONL file instead of journald
  -h, --help                Show help text
  -V, --version             Show version

SUBCOMMANDS:
  status                    Show health and uptime for active processes
  events [OPTIONS]          Query redacted events (--proc, --level, --event-prefix, --op-id, --limit)
  trace <OP_ID>             Stitch cross-process causal operation tree
  startup                   Show login-to-desktop startup waterfall
  metrics [--proc <NAME>]   Show latest runtime metrics snapshots
  violations                List invariant violations, bound alerts, stalls, and anomalies
  crashes [--show <ID>]     List or inspect crash and child-death bundles
  gaps                      Show ranked runtime + static blind-spot backlog (JSON)
  reflect [OPTIONS]         Generate ranked instrumentation backlog (--coverage <FILE>, --format md|json)
  repro <BUNDLE_DIR>        Generate Rust FSM regression test skeleton from a bundle
  bundle [OPTIONS]          Create redacted offline diagnostic bundle (--minutes N, --tar)
  set-filter <PROC> <DIR>   Set TTL dynamic log filter (--ttl-secs N, default 900, max 3600)
  mcp                       Run local stdio JSON-RPC 2.0 MCP server (2025-06-18)
";

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "alphonso-icu error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli() -> IcuResult<()> {
    let env_snap = EnvSnapshot::from_process_env();
    let mut runtime_dir = env_snap.icu_runtime_dir();
    let mut state_dir = env_snap.icu_state_dir();
    let mut jsonl_path: Option<PathBuf> = None;

    let raw_args: Vec<String> = env::args().skip(1).collect();
    let mut idx = 0_usize;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "-h" | "--help" => return write_stdout(USAGE),
            "-V" | "--version" => {
                return write_stdout(&format!("alphonso-icu {}\n", env!("CARGO_PKG_VERSION")));
            }
            "--runtime-dir" => {
                idx += 1;
                runtime_dir = PathBuf::from(req_arg(&raw_args, idx, "--runtime-dir")?);
            }
            "--state-dir" => {
                idx += 1;
                state_dir = PathBuf::from(req_arg(&raw_args, idx, "--state-dir")?);
            }
            "--jsonl" => {
                idx += 1;
                jsonl_path = Some(PathBuf::from(req_arg(&raw_args, idx, "--jsonl")?));
            }
            _ => break,
        }
        idx += 1;
    }

    let Some(subcmd) = raw_args.get(idx).map(String::as_str) else {
        return write_stdout(USAGE);
    };
    let rest = &raw_args[idx + 1..];

    let default_cov = PathBuf::from("data/icu/coverage.json");
    let mut config = McpConfig {
        runtime_dir,
        state_dir,
        jsonl_path,
        coverage_path: default_cov.exists().then_some(default_cov),
        home_dir: env_snap.home_dir,
    };

    if subcmd == "mcp" {
        parse_mcp_args(rest, &mut config)?;
        let mut server = McpServer::new(config);
        let stdin = io::stdin();
        let stdout = io::stdout();
        return server.serve_stdio(stdin.lock(), stdout.lock());
    }

    if subcmd == "repro" {
        let path_str = rest.first().ok_or_else(|| {
            IcuError::new(
                IcuErrorKind::InvalidConfig,
                "usage: alphonso-icu repro <BUNDLE_DIR>",
            )
        })?;
        let dir = PathBuf::from(path_str);
        let ring_path = if dir.is_dir() {
            dir.join("ring.jsonl")
        } else {
            dir.clone()
        };
        let bundle_id = dir.file_name().and_then(|n| n.to_str()).unwrap_or("bundle");
        let records = if ring_path.exists() {
            load_records_from_jsonl(&ring_path)?
        } else {
            Vec::new()
        };
        let has_fsm_transitions = records.iter().any(|rec| {
            matches!(
                rec.event.as_deref(),
                Some("lock.transition.applied" | "lock.transition.rejected")
            )
        });
        if !has_fsm_transitions && dir.is_dir() {
            let manifest_path = dir.join("manifest.json");
            if let Ok(raw) = std::fs::read_to_string(&manifest_path)
                && let Ok(manifest) = serde_json::from_str::<BundleManifest>(&raw)
            {
                return write_stdout(&generate_crash_repro_test(bundle_id, &manifest));
            }
        }
        if !ring_path.exists() && !dir.is_dir() {
            return Err(IcuError::new(
                IcuErrorKind::Io,
                format!("bundle path or ring file not found: {path_str}"),
            ));
        }
        return write_stdout(&generate_fsm_repro_test(bundle_id, &records));
    }

    if subcmd == "reflect" {
        let mut format_md = true;
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--coverage" => {
                    i += 1;
                    config.coverage_path = Some(PathBuf::from(req_arg(rest, i, "--coverage")?));
                }
                "--format" => {
                    i += 1;
                    if req_arg(rest, i, "--format")? == "json" {
                        format_md = false;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let mut server = McpServer::new(config);
        let val = server.execute_tool("icu_gaps", &json!({}))?;
        if format_md {
            let backlog: ReflectBacklog = serde_json::from_value(val)?;
            return write_stdout(&render_backlog_markdown(&backlog));
        }
        return write_stdout(&format!("{}\n", serde_json::to_string_pretty(&val)?));
    }

    let (tool_name, args_val) = match subcmd {
        "status" => ("icu_status", json!({})),
        "startup" => ("icu_startup", json!({})),
        "violations" => ("icu_violations", json!({})),
        "gaps" => ("icu_gaps", json!({})),
        "metrics" => {
            let mut m = Map::new();
            if rest.first().map(String::as_str) == Some("--proc") {
                m.insert("proc_name".to_owned(), Value::String(req_arg(rest, 1, "--proc")?.to_owned()));
            }
            ("icu_metrics", Value::Object(m))
        }
        "trace" => {
            let op_id = rest.first().ok_or_else(|| {
                IcuError::new(IcuErrorKind::InvalidConfig, "usage: alphonso-icu trace <OP_ID>")
            })?;
            ("icu_trace", json!({ "op_id": op_id }))
        }
        "crashes" => {
            let mut m = Map::new();
            if rest.first().map(String::as_str) == Some("--show") {
                m.insert("bundle_id".to_owned(), Value::String(req_arg(rest, 1, "--show")?.to_owned()));
            }
            ("icu_crashes", Value::Object(m))
        }
        "events" => {
            let mut m = Map::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--proc" => {
                        i += 1;
                        m.insert("proc_name".to_owned(), Value::String(req_arg(rest, i, "--proc")?.to_owned()));
                    }
                    "--event-prefix" => {
                        i += 1;
                        m.insert("event_prefix".to_owned(), Value::String(req_arg(rest, i, "--event-prefix")?.to_owned()));
                    }
                    "--op-id" => {
                        i += 1;
                        m.insert("op_id".to_owned(), Value::String(req_arg(rest, i, "--op-id")?.to_owned()));
                    }
                    "--level" => {
                        i += 1;
                        m.insert("level".to_owned(), Value::String(req_arg(rest, i, "--level")?.to_owned()));
                    }
                    "--limit" => {
                        i += 1;
                        let n: u64 = req_arg(rest, i, "--limit")?.parse().map_err(|_| {
                            IcuError::new(IcuErrorKind::InvalidConfig, "invalid --limit integer")
                        })?;
                        m.insert("limit".to_owned(), json!(n));
                    }
                    "--minutes" => {
                        i += 1;
                        let n: u64 = req_arg(rest, i, "--minutes")?.parse().map_err(|_| {
                            IcuError::new(IcuErrorKind::InvalidConfig, "invalid --minutes integer")
                        })?;
                        m.insert("minutes".to_owned(), json!(n));
                    }
                    other => {
                        return Err(IcuError::new(
                            IcuErrorKind::InvalidConfig,
                            format!("unknown events flag: {other}"),
                        ));
                    }
                }
                i += 1;
            }
            ("icu_events", Value::Object(m))
        }
        "bundle" => {
            let mut m = Map::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--minutes" => {
                        i += 1;
                        let n: u64 = req_arg(rest, i, "--minutes")?.parse().map_err(|_| {
                            IcuError::new(IcuErrorKind::InvalidConfig, "invalid --minutes integer")
                        })?;
                        m.insert("minutes".to_owned(), json!(n));
                    }
                    "--tar" => {
                        m.insert("tar".to_owned(), Value::Bool(true));
                    }
                    _ => {}
                }
                i += 1;
            }
            if let Some(sid) = env_snap.session_id {
                m.insert("session_id".to_owned(), Value::String(sid));
            }
            ("icu_bundle", Value::Object(m))
        }
        "set-filter" => {
            let proc_name = rest.first().ok_or_else(|| {
                IcuError::new(
                    IcuErrorKind::InvalidConfig,
                    "usage: alphonso-icu set-filter <PROC> <DIRECTIVES> [--ttl-secs N]",
                )
            })?;
            let directives = rest.get(1).ok_or_else(|| {
                IcuError::new(
                    IcuErrorKind::InvalidConfig,
                    "usage: alphonso-icu set-filter <PROC> <DIRECTIVES> [--ttl-secs N]",
                )
            })?;
            let mut ttl_secs = 900_u64;
            if rest.get(2).map(String::as_str) == Some("--ttl-secs") {
                ttl_secs = req_arg(rest, 3, "--ttl-secs")?.parse().map_err(|_| {
                    IcuError::new(IcuErrorKind::InvalidConfig, "invalid --ttl-secs integer")
                })?;
            }
            (
                "icu_set_filter",
                json!({ "proc_name": proc_name, "directives": directives, "ttl_secs": ttl_secs }),
            )
        }
        other => {
            return Err(IcuError::new(
                IcuErrorKind::InvalidConfig,
                format!("unknown subcommand: '{other}'"),
            ));
        }
    };

    let mut server = McpServer::new(config);
    let result = server.execute_tool(tool_name, &args_val)?;
    write_stdout(&format!("{}\n", serde_json::to_string_pretty(&result)?))
}

fn parse_mcp_args(args: &[String], config: &mut McpConfig) -> IcuResult<()> {
    let mut i = 0_usize;
    while i < args.len() {
        match args[i].as_str() {
            "--runtime-dir" => {
                i += 1;
                config.runtime_dir = PathBuf::from(req_arg(args, i, "--runtime-dir")?);
            }
            "--state-dir" => {
                i += 1;
                config.state_dir = PathBuf::from(req_arg(args, i, "--state-dir")?);
            }
            "--jsonl" => {
                i += 1;
                config.jsonl_path = Some(PathBuf::from(req_arg(args, i, "--jsonl")?));
            }
            "--coverage" => {
                i += 1;
                config.coverage_path = Some(PathBuf::from(req_arg(args, i, "--coverage")?));
            }
            other => {
                return Err(IcuError::new(
                    IcuErrorKind::InvalidConfig,
                    format!("unknown mcp flag: '{other}'"),
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

fn req_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> IcuResult<&'a str> {
    args.get(idx).map(String::as_str).ok_or_else(|| {
        IcuError::new(
            IcuErrorKind::InvalidConfig,
            format!("missing value after {flag}"),
        )
    })
}

fn write_stdout(text: &str) -> IcuResult<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mcp_args_applies_overrides_and_rejects_unknown_flags() {
        let mut cfg = McpConfig {
            runtime_dir: PathBuf::from("/default/rt"),
            state_dir: PathBuf::from("/default/st"),
            jsonl_path: None,
            coverage_path: None,
            home_dir: None,
        };
        let args: Vec<String> = [
            "--jsonl",
            "/tmp/test.jsonl",
            "--runtime-dir",
            "/tmp/rt",
            "--state-dir",
            "/tmp/st",
            "--coverage",
            "/tmp/cov.json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(parse_mcp_args(&args, &mut cfg).is_ok());
        assert_eq!(cfg.jsonl_path, Some(PathBuf::from("/tmp/test.jsonl")));
        assert_eq!(cfg.runtime_dir, PathBuf::from("/tmp/rt"));
        assert_eq!(cfg.state_dir, PathBuf::from("/tmp/st"));
        assert_eq!(cfg.coverage_path, Some(PathBuf::from("/tmp/cov.json")));

        let bad = vec!["--bogus".to_owned()];
        assert!(parse_mcp_args(&bad, &mut cfg).is_err());
    }
}
