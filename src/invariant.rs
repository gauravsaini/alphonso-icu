//! Runtime invariant assertions, capacity bound monitors, FSM transitions, and lock timing.
//!
//! Violations never panic in release binaries: they emit structured `icu.invariant.violated`
//! or `icu.bound.{warning,exceeded}` events and increment strict-gate counters.

use std::sync::{LockResult, Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::metrics::Histogram;

/// Pure classification of a capacity bound evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundStatus {
    /// Below warning threshold (`< 80%`).
    Ok,
    /// At or above warning threshold (`>= 80%`, `< 100%`).
    Warning,
    /// At or above configured capacity (`>= 100%`).
    Exceeded,
}

/// Pure bound check evaluating `current` against `capacity`.
#[must_use]
pub const fn evaluate_bound(current: usize, capacity: usize) -> BoundStatus {
    if capacity == 0 || current >= capacity {
        return BoundStatus::Exceeded;
    }
    if current.saturating_mul(5) >= capacity.saturating_mul(4) {
        BoundStatus::Warning
    } else {
        BoundStatus::Ok
    }
}

/// Emits a structured capacity-bound check event when `current` reaches >= 80% of `capacity`.
pub fn report_bound(bound_id: &'static str, current: usize, capacity: usize) -> BoundStatus {
    let status = evaluate_bound(current, capacity);
    match status {
        BoundStatus::Ok => {}
        BoundStatus::Warning => {
            tracing::warn!(
                event = "icu.bound.warning",
                bound_id,
                current = current as u64,
                capacity = capacity as u64,
                "resource bound reached >= 80% capacity"
            );
        }
        BoundStatus::Exceeded => {
            tracing::error!(
                event = "icu.bound.exceeded",
                bound_id,
                current = current as u64,
                capacity = capacity as u64,
                "resource bound reached >= 100% capacity"
            );
        }
    }
    status
}

/// Acquires a [`Mutex`] while timing wait latency in microseconds.
pub fn timed_mutex_lock<'a, T>(
    mutex: &'a Mutex<T>,
    lock_name: &'static str,
    warn_threshold_us: u64,
    hist: Option<&Histogram>,
) -> LockResult<MutexGuard<'a, T>> {
    let started = Instant::now();
    let res = mutex.lock();
    let wait_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    if let Some(h) = hist {
        h.observe(wait_us);
    }
    if wait_us >= warn_threshold_us {
        tracing::warn!(
            event = "icu.lock.contended",
            lock_name,
            wait_us,
            threshold_us = warn_threshold_us,
            "cross-thread mutex wait exceeded contention threshold"
        );
    }
    res
}

/// Checks a runtime invariant without panicking in release.
///
/// Emits `icu.invariant.violated` (ERROR) whenever `$cond` evaluates to `false`.
#[macro_export]
macro_rules! invariant {
    ($cond:expr, $id:expr $(, $($field:tt)+)?) => {
        if !($cond) {
            tracing::error!(
                event = "icu.invariant.violated",
                invariant_id = $id,
                $( $($field)+, )?
                "runtime invariant violated"
            );
        }
    };
}

/// Checks a resource or queue occupancy against its configured capacity.
#[macro_export]
macro_rules! bound {
    ($current:expr, $capacity:expr, $id:expr) => {{
        $crate::invariant::report_bound($id, $current, $capacity)
    }};
}

/// Records an accepted or rejected typed FSM transition for live telemetry and `repro` codegen.
#[macro_export]
macro_rules! transition {
    (machine = $machine:expr, from = ?$from:expr, to = ?$to:expr, on = ?$on:expr) => {
        tracing::info!(
            event = "lock.transition.applied",
            machine = $machine,
            from = ?$from,
            to = ?$to,
            on = ?$on,
            accepted = true,
            "state machine transition applied"
        );
    };
    (rejected, machine = $machine:expr, from = ?$from:expr, on = ?$on:expr) => {
        tracing::warn!(
            event = "lock.transition.rejected",
            machine = $machine,
            from = ?$from,
            to = ?$from,
            on = ?$on,
            accepted = false,
            "state machine transition rejected"
        );
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_bound_thresholds_are_exact() {
        assert_eq!(evaluate_bound(0, 100), BoundStatus::Ok);
        assert_eq!(evaluate_bound(79, 100), BoundStatus::Ok);
        assert_eq!(evaluate_bound(80, 100), BoundStatus::Warning);
        assert_eq!(evaluate_bound(99, 100), BoundStatus::Warning);
        assert_eq!(evaluate_bound(100, 100), BoundStatus::Exceeded);
        assert_eq!(evaluate_bound(1, 0), BoundStatus::Exceeded);
    }
}
