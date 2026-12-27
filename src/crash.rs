//! Thread-local active span tracker and deadlock-free synchronous panic-hook crash bundler.

use std::backtrace::Backtrace;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::panic;
use std::sync::{Arc, Mutex, OnceLock, TryLockError};

use crate::bundle::{CrashReason, write_crash_bundle};
use crate::identity::{boottime_ns, monotonic_ns, realtime_ms};
use crate::record::{IcuRecord, Severity};
use crate::redact::{FieldValue, redact_text};
use crate::sinks::emit_stderr;
use crate::snapshot_writer::IcuCore;

#[derive(Debug, Default)]
struct ActiveSpanContext {
    spans: Vec<(String, Option<String>)>,
}

thread_local! {
    static THREAD_SPANS: RefCell<ActiveSpanContext> = RefCell::new(ActiveSpanContext::default());
    static IN_PANIC: Cell<bool> = const { Cell::new(false) };
}

static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();
static ACTIVE_CRASH_CORE: OnceLock<Mutex<Option<Arc<IcuCore>>>> = OnceLock::new();

/// Pushes an entered span onto the current thread's active span stack.
pub(crate) fn push_active_span(name: String, op_id: Option<String>) {
    THREAD_SPANS.with(|cell| {
        if let Ok(mut ctx) = cell.try_borrow_mut() {
            ctx.spans.push((name, op_id));
        }
    });
}

/// Pops the most recently entered span from the current thread's active span stack.
pub(crate) fn pop_active_span() {
    THREAD_SPANS.with(|cell| {
        if let Ok(mut ctx) = cell.try_borrow_mut() {
            let _ = ctx.spans.pop();
        }
    });
}

/// Returns the active span stack and innermost `op_id` on the current thread.
#[must_use]
pub fn current_thread_context() -> (Vec<String>, Option<String>) {
    THREAD_SPANS.with(|cell| {
        let Ok(ctx) = cell.try_borrow() else {
            return (Vec::new(), None);
        };
        let names = ctx.spans.iter().map(|(n, _)| n.clone()).collect();
        let op_id = ctx.spans.iter().rev().find_map(|(_, op)| op.clone());
        (names, op_id)
    })
}

/// Installs the ICU panic hook once per process (updating the active [`IcuCore`] on re-init).
pub(crate) fn install_panic_hook(core: Arc<IcuCore>) {
    let slot = ACTIVE_CRASH_CORE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(core);
    }

    PANIC_HOOK_INSTALLED.get_or_init(|| {
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            // Re-entrancy guard prevents double-fault / deadlock if a panic occurs inside crash capture.
            let already_panicking = IN_PANIC.with(|flag| {
                if flag.get() {
                    true
                } else {
                    flag.set(true);
                    false
                }
            });
            if already_panicking {
                prev(info);
                return;
            }

            let active_core = ACTIVE_CRASH_CORE
                .get()
                .and_then(|m| match m.try_lock() {
                    Ok(g) => g.clone(),
                    Err(TryLockError::Poisoned(p)) => p.into_inner().clone(),
                    Err(TryLockError::WouldBlock) => None,
                });

            if let Some(core) = active_core {
                handle_panic_with_core(&core, info);
            }

            IN_PANIC.with(|flag| flag.set(false));
            prev(info);
        }));
    });
}

fn handle_panic_with_core(core: &IcuCore, info: &panic::PanicHookInfo<'_>) {
    let raw_payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    let message = redact_text(&raw_payload, &core.policy);
    let location = info
        .location()
        .map(|loc| redact_text(&format!("{}:{}:{}", loc.file(), loc.line(), loc.column()), &core.policy));
    let thread = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_owned();
    let (span_stack, op_id) = current_thread_context();
    let backtrace = redact_text(&Backtrace::force_capture().to_string(), &core.policy);

    // Emit the panic record directly to sinks without re-entering `tracing` / `ring.lock()`.
    let mut rec = IcuRecord::new(
        &core.identity,
        realtime_ms(),
        monotonic_ns(),
        boottime_ns(),
        Severity::Error,
        "alphonso_icu::crash",
        &message,
    );
    rec.event = Some("icu.process.panicked".to_owned());
    rec.op_id.clone_from(&op_id);
    rec.span_stack.clone_from(&span_stack);
    rec.fields.insert(
        "location".to_owned(),
        FieldValue::Str(location.clone().unwrap_or_else(|| "unknown".to_owned())),
    );
    rec.fields
        .insert("thread".to_owned(), FieldValue::Str(thread.clone()));
    if let Some(ref journald) = core.journald {
        journald.try_emit_nonblocking(&rec);
    }
    if let Some(ref jsonl) = core.jsonl {
        jsonl.try_emit_nonblocking(&rec);
    }
    if core.use_fmt_stderr || core.tee_stderr {
        emit_stderr(&rec);
    }

    // Snapshot ring, metrics, and state providers using non-blocking try_lock + poison recovery.
    let ring_records = match core.ring.try_lock() {
        Ok(guard) => guard.snapshot(),
        Err(TryLockError::Poisoned(p)) => p.into_inner().snapshot(),
        Err(TryLockError::WouldBlock) => Vec::new(),
    };
    let metrics_snap = core.registry.try_snapshot();
    let mut state_map = BTreeMap::new();
    match core.state_providers.try_lock() {
        Ok(providers) => {
            for provider in providers.iter() {
                state_map.insert(provider.name().to_owned(), provider.snapshot());
            }
        }
        Err(TryLockError::Poisoned(p)) => {
            for provider in p.into_inner().iter() {
                state_map.insert(provider.name().to_owned(), provider.snapshot());
            }
        }
        Err(TryLockError::WouldBlock) => {}
    }

    let reason = CrashReason::Panic {
        message,
        location,
        thread,
        op_id,
        span_stack,
        backtrace,
    };
    let _ = write_crash_bundle(
        &core.state_dir,
        &core.identity,
        reason,
        &ring_records,
        &metrics_snap,
        &state_map,
        &core.policy,
    );
}
