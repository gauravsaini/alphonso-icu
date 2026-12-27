//! Event-loop heartbeat watchdog with idle-safe arm/disarm semantics.
//!
//! Compositors (`alphonso-comp`) and UI runtimes (`alphonso-ui`) disarm their
//! [`Heartbeat`] before parking inside `poll()` and re-arm upon wakeup with an
//! explicit phase name. This gives zero false-positive stalls during idle and zero
//! extra main-thread wakeups (`C4`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::identity::monotonic_ns;
use crate::metrics::Counter;

/// Pure snapshot of a single loop's heartbeat state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeatState {
    /// Logical event loop name (for example `"comp.main_loop"`).
    pub loop_name: String,
    /// Whether the loop is currently executing active work (`false` while parked in `poll()`).
    pub armed: bool,
    /// Monotonic nanosecond timestamp when the current phase started or beat last ticked.
    pub last_beat_ns: u64,
    /// Current phase identifier (`"unknown"` triggers `gap.stall_unattributed`).
    pub phase: String,
}

/// Pure verdict produced by [`evaluate_heartbeat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// Loop is healthy and within its budget.
    Ok,
    /// Loop is legitimately parked waiting for I/O or OS events.
    Disarmed,
    /// Loop has remained inside `phase` longer than `budget_ms`.
    Stalled {
        /// Name of the stalled event loop.
        loop_name: String,
        /// Active phase when stalled.
        phase: String,
        /// Elapsed milliseconds since last beat.
        elapsed_ms: u64,
        /// Configured stall budget in milliseconds.
        budget_ms: u64,
    },
}

/// Pure stall-evaluation function over explicit timestamps and budget.
#[must_use]
pub fn evaluate_heartbeat(state: &BeatState, now_ns: u64, budget_ns: u64) -> Verdict {
    if !state.armed {
        return Verdict::Disarmed;
    }
    let elapsed_ns = now_ns.saturating_sub(state.last_beat_ns);
    if elapsed_ns > budget_ns {
        Verdict::Stalled {
            loop_name: state.loop_name.clone(),
            phase: state.phase.clone(),
            elapsed_ms: elapsed_ns / 1_000_000,
            budget_ms: budget_ns / 1_000_000,
        }
    } else {
        Verdict::Ok
    }
}

#[derive(Debug)]
struct SharedHeartbeat {
    loop_name: &'static str,
    budget_ns: u64,
    armed: AtomicBool,
    last_beat_ns: AtomicU64,
    reported_for_beat_ns: AtomicU64,
    phase: Mutex<&'static str>,
}

/// Handle held by an event loop to mark phases and arm/disarm stall monitoring.
#[derive(Debug, Clone)]
pub struct Heartbeat {
    inner: Arc<SharedHeartbeat>,
}

impl Heartbeat {
    /// Creates a lightweight unmonitored heartbeat handle (spawns zero threads).
    #[must_use]
    pub fn unmonitored(loop_name: &'static str, budget: Duration) -> Self {
        let budget_ns = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX);
        Self {
            inner: Arc::new(SharedHeartbeat {
                loop_name,
                budget_ns,
                armed: AtomicBool::new(false),
                last_beat_ns: AtomicU64::new(monotonic_ns()),
                reported_for_beat_ns: AtomicU64::new(0),
                phase: Mutex::new("unknown"),
            }),
        }
    }

    /// Marks the loop as active in `phase` and refreshes the beat timestamp.
    pub fn arm(&self, phase: &'static str) {
        if let Ok(mut guard) = self.inner.phase.lock() {
            *guard = phase;
        }
        self.inner.last_beat_ns.store(monotonic_ns(), Ordering::Release);
        self.inner.armed.store(true, Ordering::Release);
    }

    /// Updates the current phase and refreshes the beat timestamp while armed.
    pub fn beat(&self, phase: &'static str) {
        self.arm(phase);
    }

    /// Marks the loop as legitimately parked in `poll()` / `select()` so idle time never stalls.
    pub fn disarm(&self) {
        self.inner.armed.store(false, Ordering::Release);
    }

    /// Captures a pure [`BeatState`] snapshot for inspection or testing.
    #[must_use]
    pub fn state(&self) -> BeatState {
        let phase = self
            .inner
            .phase
            .lock()
            .map(|g| *g)
            .unwrap_or("unknown");
        BeatState {
            loop_name: self.inner.loop_name.to_owned(),
            armed: self.inner.armed.load(Ordering::Acquire),
            last_beat_ns: self.inner.last_beat_ns.load(Ordering::Acquire),
            phase: phase.to_owned(),
        }
    }
}

/// Registry + background watchdog thread evaluating all registered [`Heartbeat`]s.
#[derive(Debug)]
pub struct Watchdog {
    beats: Arc<Mutex<Vec<Arc<SharedHeartbeat>>>>,
    shutdown_tx: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Starts a watchdog thread checking registered heartbeats every `check_interval`.
    ///
    /// Uses `mpsc::Receiver::recv_timeout` (no `thread::sleep`) so drop wakes immediately.
    #[must_use]
    pub fn start(check_interval: Duration, stalls_counter: Counter) -> Self {
        let beats: Arc<Mutex<Vec<Arc<SharedHeartbeat>>>> = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>();
        let beats_bg = Arc::clone(&beats);
        let interval = check_interval.max(Duration::from_millis(25));

        let thread = thread::Builder::new()
            .name("alphonso-icu-wd".to_owned())
            .spawn(move || {
                loop {
                    match shutdown_rx.recv_timeout(interval) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            let now = monotonic_ns();
                            let snapshot: Vec<Arc<SharedHeartbeat>> = beats_bg
                                .lock()
                                .map(|g| g.clone())
                                .unwrap_or_default();
                            for item in snapshot {
                                let beat_ts = item.last_beat_ns.load(Ordering::Acquire);
                                let phase = item
                                    .phase
                                    .lock()
                                    .map(|g| *g)
                                    .unwrap_or("unknown");
                                let state = BeatState {
                                    loop_name: item.loop_name.to_owned(),
                                    armed: item.armed.load(Ordering::Acquire),
                                    last_beat_ns: beat_ts,
                                    phase: phase.to_owned(),
                                };
                                if let Verdict::Stalled {
                                    loop_name,
                                    phase,
                                    elapsed_ms,
                                    budget_ms,
                                } = evaluate_heartbeat(&state, now, item.budget_ns)
                                {
                                    let prev = item
                                        .reported_for_beat_ns
                                        .swap(beat_ts, Ordering::AcqRel);
                                    if prev != beat_ts {
                                        stalls_counter.inc();
                                        tracing::warn!(
                                            event = "icu.loop.stalled",
                                            loop_name = %loop_name,
                                            phase = %phase,
                                            elapsed_ms,
                                            budget_ms,
                                            "event loop heartbeat exceeded stall budget"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            })
            .ok();

        Self {
            beats,
            shutdown_tx: Some(shutdown_tx),
            thread,
        }
    }

    /// Registers a new event loop [`Heartbeat`] with the given stall `budget`.
    #[must_use]
    pub fn register(&self, loop_name: &'static str, budget: Duration) -> Heartbeat {
        let budget_ns = u64::try_from(budget.as_nanos()).unwrap_or(u64::MAX);
        let shared = Arc::new(SharedHeartbeat {
            loop_name,
            budget_ns,
            armed: AtomicBool::new(false),
            last_beat_ns: AtomicU64::new(monotonic_ns()),
            reported_for_beat_ns: AtomicU64::new(0),
            phase: Mutex::new("unknown"),
        });
        if let Ok(mut guard) = self.beats.lock() {
            guard.push(Arc::clone(&shared));
        }
        Heartbeat { inner: shared }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disarmed_heartbeat_never_stalls_and_armed_detects_overrun() {
        let mut st = BeatState {
            loop_name: "comp.main_loop".to_owned(),
            armed: false,
            last_beat_ns: 1_000_000,
            phase: "render".to_owned(),
        };
        assert_eq!(evaluate_heartbeat(&st, 999_000_000, 250_000_000), Verdict::Disarmed);

        st.armed = true;
        assert_eq!(evaluate_heartbeat(&st, 100_000_000, 250_000_000), Verdict::Ok);
        assert_eq!(
            evaluate_heartbeat(&st, 401_000_000, 250_000_000),
            Verdict::Stalled {
                loop_name: "comp.main_loop".to_owned(),
                phase: "render".to_owned(),
                elapsed_ms: 400,
                budget_ms: 250,
            }
        );
    }
}
