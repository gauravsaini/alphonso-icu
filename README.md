# alphonso-icu

`alphonso-icu` is a standalone, local-first, offline-first Rust observability library, CLI, and stdio MCP server (`2025-06-18`).

It has zero internal workspace dependencies and enforces `#![forbid(unsafe_code)]`. It depends only on `rustix`, `serde`, `serde_json`, `tracing`, and `tracing-subscriber`.

## Key Capabilities

- Redacted `tracing_subscriber` layer with privacy-safe SHA-256 redaction (`RedactPolicy`).
- Pure-Rust systemd journal native wire sink (`journald` socket + `memfd`), JSONL sink, and stderr `fmt` sink.
- Bounded in-memory diagnostic flight ring (`8192` records / `4 MiB` cap) that flushes on fault.
- Fixed-memory metrics registry (`Counter`, `Gauge`, 64-bucket `Histogram`).
- Idle-safe event-loop heartbeat watchdog (`arm`/`beat`/`disarm`).
- Crash and child-death bundles plus exportable offline diagnostic bundles.
- Seven runtime blind-spot gap detectors and Rust FSM regression test codegen (`repro`).
- Local stdio JSON-RPC 2.0 MCP server exposing 10 redacted tools.
- Zero-cost compile-time disable mode (`--no-default-features`).

## Install the CLI and MCP Server

Build and install directly from source:

```bash
cargo install --git https://github.com/gauravsaini/alphonso-icu.git --bin alphonso-icu
```

Or build from a local checkout:

```bash
cargo build --release --bin alphonso-icu
install -Dm0755 target/release/alphonso-icu ~/.local/bin/alphonso-icu
```

Verify installation:

```bash
alphonso-icu --version
alphonso-icu --help
```

## Agent Instructions: Configure MCP

Use this configuration block for any stdio MCP client (Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI, or custom agents).

### Generic `mcpServers` JSON

```json
{
  "mcpServers": {
    "alphonso-icu": {
      "command": "/home/USER/.local/bin/alphonso-icu",
      "args": ["mcp"],
      "env": {
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "XDG_STATE_HOME": "/home/USER/.local/state"
      }
    }
  }
}
```

### Remote Host Over SSH (for Multi-Machine Debugging)

```json
{
  "mcpServers": {
    "alphonso-icu-remote": {
      "command": "ssh",
      "args": [
        "-o", "BatchMode=yes",
        "gsai@100.104.140.2",
        "$HOME/.local/bin/alphonso-icu mcp"
      ]
    }
  }
}
```

### Reading an Offline JSONL Trace File

```json
{
  "mcpServers": {
    "alphonso-icu-jsonl": {
      "command": "alphonso-icu",
      "args": ["--jsonl", "/path/to/events.jsonl", "mcp"]
    }
  }
}
```

### Agent Diagnostic Workflow

1. Call `icu_status` to identify failed, degraded, or restarted processes.
2. Call `icu_crashes` with no arguments to list crash bundles, then call `icu_crashes` with `bundle_id` to inspect a fault.
3. Call `icu_violations` to check invariant violations, capacity bound alerts, loop stalls, and local anomalies.
4. Call `icu_events` filtered by `proc`, `level`, `event_prefix`, or `op_id` to collect targeted evidence.
5. Call `icu_trace` with `op_id` to stitch the cross-process causal operation tree.
6. Call `icu_startup` to inspect the login-to-desktop startup waterfall.
7. Call `icu_metrics` for counters, gauges, and histogram percentiles (`p50`/`p90`/`p99`/`max`).
8. Call `icu_set_filter` with `proc_name`, `directives`, and a TTL (default `900s`, max `3600s`) when higher verbosity is required.
9. Call `icu_gaps` to rank missing instrumentation and blind spots.
10. Call `icu_bundle` to package a redacted offline diagnostic bundle under `$XDG_STATE_HOME/alphonso/icu/bundles/`.

## MCP Tool Reference (10 Tools)

| Tool | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `icu_status` | Per-process health, liveness, versions, uptime, crash count | None |
| `icu_events` | Query redacted telemetry events | `proc`, `level`, `event_prefix`, `op_id`, `limit` |
| `icu_trace` | Stitch cross-process causal tree | `op_id` (required) |
| `icu_startup` | Login-to-desktop startup waterfall | `minutes` |
| `icu_metrics` | Runtime metric snapshots and percentiles | `proc_name` |
| `icu_violations` | Invariant violations, bound alerts, stalls, anomalies | `minutes` |
| `icu_crashes` | List or inspect crash and child-death bundles | `bundle_id` |
| `icu_gaps` | Ranked instrumentation backlog | None |
| `icu_bundle` | Create redacted offline diagnostic bundle | `minutes`, `tar` |
| `icu_set_filter` | Temporary `EnvFilter` override with TTL auto-revert | `proc_name` (required), `directives` (required), `ttl_secs` |

## CLI Reference

```bash
alphonso-icu status
alphonso-icu events --proc cosmic-comp --level error --limit 50
alphonso-icu trace <OP_ID>
alphonso-icu startup
alphonso-icu metrics --proc cosmic-comp
alphonso-icu violations
alphonso-icu crashes
alphonso-icu crashes --show <BUNDLE_ID>
alphonso-icu gaps
alphonso-icu reflect --format md
alphonso-icu repro <BUNDLE_DIR>
alphonso-icu bundle --minutes 15 --tar
alphonso-icu set-filter cosmic-comp "cosmic_comp=debug" --ttl-secs 900
alphonso-icu mcp
```

Global flags: `--runtime-dir <DIR>`, `--state-dir <DIR>`, `--jsonl <FILE>`.

## Embed `alphonso-icu` in Any Rust Process (Including COSMIC)

Add `alphonso-icu` to `Cargo.toml`:

```toml
[dependencies]
alphonso-icu = { git = "https://github.com/gauravsaini/alphonso-icu.git" }
```

To compile with zero runtime overhead when disabled:

```toml
[dependencies]
alphonso-icu = { git = "https://github.com/gauravsaini/alphonso-icu.git", default-features = false }
```

Initialize early in `main()` before spawning worker threads:

```rust
use alphonso_icu::{ProcessSpec, init};

let spec = ProcessSpec::new("cosmic-comp", env!("CARGO_PKG_VERSION"));
let _icu = init(spec);
```

## Environment Variables

- `ALPHONSO_ICU_SESSION_ID`: Shared correlation ID for one desktop or runtime session.
- `ALPHONSO_ICU_GENERATION`: Monotonic restart generation counter (starts at `0`).
- `ALPHONSO_ICU_LOGIN_OP`: Root login operation ID for startup waterfall joins.
- `ALPHONSO_ICU_PARENT_OP`: Parent operation ID propagated across spawned child processes.
- `ALPHONSO_ICU_MODE`: Telemetry operating mode.
- `ALPHONSO_ICU_SINK`: Output sink selector (`journald`, `jsonl`, or `fmt`).
- `ALPHONSO_ICU_STDERR`: Set to `1` to mirror redacted diagnostics to stderr.
- `ALPHONSO_ICU_STRICT`: Enable strict invariant checking.
- `ALPHONSO_LOG`: Default tracing filter directive.

## Verification

```bash
cargo test --all-targets
cargo test --no-default-features --lib
cargo build --release --bin alphonso-icu
```

## License

BSD-3-Clause
