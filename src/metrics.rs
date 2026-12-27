//! Explicit-handle, fixed-memory metrics registry (`Counter`, `Gauge`, `Histogram`).
//!
//! No global static registries exist: components receive explicit handles from a
//! [`Registry`] at construction time.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

/// Number of fixed log-linear buckets per [`Histogram`] (`~600 bytes` atomic storage).
pub const HISTOGRAM_BUCKETS: usize = 64;

/// Lock-free atomic counter handle.
#[derive(Debug, Clone)]
pub struct Counter {
    inner: Arc<AtomicU64>,
}

impl Counter {
    fn new() -> Self {
        Self {
            inner: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Increments the counter by `1`.
    pub fn inc(&self) {
        self.inner.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the counter by `delta`.
    pub fn inc_by(&self, delta: u64) {
        self.inner.fetch_add(delta, Ordering::Relaxed);
    }

    /// Reads the current counter value.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.inner.load(Ordering::Relaxed)
    }
}

/// Lock-free atomic gauge handle.
#[derive(Debug, Clone)]
pub struct Gauge {
    inner: Arc<AtomicI64>,
}

impl Gauge {
    fn new() -> Self {
        Self {
            inner: Arc::new(AtomicI64::new(0)),
        }
    }

    /// Sets the gauge to `value`.
    pub fn set(&self, value: i64) {
        self.inner.store(value, Ordering::Relaxed);
    }

    /// Adds `delta` (positive or negative) to the gauge.
    pub fn add(&self, delta: i64) {
        self.inner.fetch_add(delta, Ordering::Relaxed);
    }

    /// Reads the current gauge value.
    #[must_use]
    pub fn get(&self) -> i64 {
        self.inner.load(Ordering::Relaxed)
    }
}

/// Lock-free fixed-memory log-linear histogram covering `0` through `> 60_000_000` (60 s in µs).
#[derive(Debug, Clone)]
pub struct Histogram {
    inner: Arc<HistogramInner>,
}

#[derive(Debug)]
struct HistogramInner {
    buckets: [AtomicU64; HISTOGRAM_BUCKETS],
    count: AtomicU64,
    sum: AtomicU64,
    min: AtomicU64,
    max: AtomicU64,
}

impl HistogramInner {
    fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum: AtomicU64::new(0),
            min: AtomicU64::new(u64::MAX),
            max: AtomicU64::new(0),
        }
    }
}

/// Computes the deterministic bucket index `[0, 63]` for an observed unsigned value.
#[must_use]
pub const fn bucket_index(value: u64) -> usize {
    if value == 0 {
        return 0;
    }
    let msb = 63 - value.leading_zeros() as usize;
    if msb >= 31 {
        return HISTOGRAM_BUCKETS - 1;
    }
    let half = if msb == 0 {
        0
    } else {
        ((value >> (msb - 1)) & 1) as usize
    };
    1 + msb * 2 + half
}

/// Returns the inclusive upper bound represented by bucket `idx`.
#[must_use]
pub const fn bucket_upper_bound(idx: usize) -> u64 {
    if idx == 0 {
        return 0;
    }
    if idx >= HISTOGRAM_BUCKETS - 1 {
        return u64::MAX;
    }
    let shifted = idx - 1;
    let msb = shifted / 2;
    let half = shifted % 2;
    if msb == 0 {
        return 1;
    }
    let base = 1_u64 << msb;
    let step = 1_u64 << (msb - 1);
    if half == 0 {
        base + step - 1
    } else {
        (base << 1) - 1
    }
}

impl Histogram {
    fn new() -> Self {
        Self {
            inner: Arc::new(HistogramInner::new()),
        }
    }

    /// Records one unsigned observation (for example latency in microseconds).
    pub fn observe(&self, value: u64) {
        let idx = bucket_index(value);
        self.inner.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.inner.count.fetch_add(1, Ordering::Relaxed);
        self.inner.sum.fetch_add(value, Ordering::Relaxed);
        self.inner.min.fetch_min(value, Ordering::Relaxed);
        self.inner.max.fetch_max(value, Ordering::Relaxed);
    }

    /// Produces a serializable point-in-time snapshot with `p50`, `p90`, `p99`, and `max`.
    #[must_use]
    pub fn snapshot(&self) -> HistogramSnapshot {
        let mut counts = [0_u64; HISTOGRAM_BUCKETS];
        for (dst, src) in counts.iter_mut().zip(self.inner.buckets.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        let count = self.inner.count.load(Ordering::Relaxed);
        let sum = self.inner.sum.load(Ordering::Relaxed);
        let raw_min = self.inner.min.load(Ordering::Relaxed);
        let max = self.inner.max.load(Ordering::Relaxed);
        let min = if count == 0 { 0 } else { raw_min };
        HistogramSnapshot {
            count,
            sum,
            min,
            max,
            p50: percentile_from_buckets(&counts, count, 0.50).min(max),
            p90: percentile_from_buckets(&counts, count, 0.90).min(max),
            p99: percentile_from_buckets(&counts, count, 0.99).min(max),
        }
    }
}

/// Pure percentile estimator over fixed [`HISTOGRAM_BUCKETS`] counts.
#[must_use]
pub fn percentile_from_buckets(
    buckets: &[u64; HISTOGRAM_BUCKETS],
    total: u64,
    quantile: f64,
) -> u64 {
    if total == 0 {
        return 0;
    }
    let clamped = quantile.clamp(0.0, 1.0);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped quantile in [0.0, 1.0] times non-negative total count"
    )]
    let target = ((total as f64) * clamped).ceil().max(1.0) as u64;
    let mut cumulative = 0_u64;
    for (idx, &c) in buckets.iter().enumerate() {
        cumulative = cumulative.saturating_add(c);
        if cumulative >= target {
            return bucket_upper_bound(idx);
        }
    }
    bucket_upper_bound(HISTOGRAM_BUCKETS - 1)
}

/// Serializable summary of a [`Histogram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HistogramSnapshot {
    /// Total observations recorded.
    pub count: u64,
    /// Sum of observed values.
    pub sum: u64,
    /// Minimum observed value (`0` if empty).
    pub min: u64,
    /// Maximum observed value (`0` if empty).
    pub max: u64,
    /// Estimated 50th percentile.
    pub p50: u64,
    /// Estimated 90th percentile.
    pub p90: u64,
    /// Estimated 99th percentile.
    pub p99: u64,
}

/// Serializable snapshot of all metrics in a [`Registry`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Counter name -> current value.
    pub counters: BTreeMap<String, u64>,
    /// Gauge name -> current value.
    pub gauges: BTreeMap<String, i64>,
    /// Histogram name -> percentile summary.
    pub histograms: BTreeMap<String, HistogramSnapshot>,
}

#[derive(Debug, Default)]
struct RegistryInner {
    counters: BTreeMap<String, Counter>,
    gauges: BTreeMap<String, Gauge>,
    histograms: BTreeMap<String, Histogram>,
}

/// Explicit, cloneable handle to a process's local metrics registry.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    inner: Arc<RwLock<RegistryInner>>,
}

impl Registry {
    /// Creates an empty metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn get_or_insert<T: Clone>(
        &self,
        name: &str,
        map: impl Fn(&RegistryInner) -> &BTreeMap<String, T>,
        map_mut: impl Fn(&mut RegistryInner) -> &mut BTreeMap<String, T>,
        make: impl FnOnce() -> T,
    ) -> T {
        if let Ok(guard) = self.inner.read()
            && let Some(existing) = map(&guard).get(name)
        {
            return existing.clone();
        }
        if let Ok(mut guard) = self.inner.write() {
            return map_mut(&mut guard)
                .entry(name.to_owned())
                .or_insert_with(make)
                .clone();
        }
        make()
    }

    /// Registers or retrieves a named [`Counter`].
    #[must_use]
    pub fn counter(&self, name: &str) -> Counter {
        self.get_or_insert(name, |i| &i.counters, |i| &mut i.counters, Counter::new)
    }

    /// Registers or retrieves a named [`Gauge`].
    #[must_use]
    pub fn gauge(&self, name: &str) -> Gauge {
        self.get_or_insert(name, |i| &i.gauges, |i| &mut i.gauges, Gauge::new)
    }

    /// Registers or retrieves a named [`Histogram`].
    #[must_use]
    pub fn histogram(&self, name: &str) -> Histogram {
        self.get_or_insert(name, |i| &i.histograms, |i| &mut i.histograms, Histogram::new)
    }

    /// Captures a point-in-time [`MetricsSnapshot`] across all registered metrics.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut out = MetricsSnapshot::default();
        if let Ok(guard) = self.inner.read() {
            for (k, v) in &guard.counters {
                out.counters.insert(k.clone(), v.get());
            }
            for (k, v) in &guard.gauges {
                out.gauges.insert(k.clone(), v.get());
            }
            for (k, v) in &guard.histograms {
                out.histograms.insert(k.clone(), v.snapshot());
            }
        }
        out
    }

    /// Non-blocking snapshot used from the panic hook (recovers from poison, never blocks).
    #[must_use]
    pub(crate) fn try_snapshot(&self) -> MetricsSnapshot {
        let mut out = MetricsSnapshot::default();
        let guard = match self.inner.try_read() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return out,
        };
        for (k, v) in &guard.counters {
            out.counters.insert(k.clone(), v.get());
        }
        for (k, v) in &guard.gauges {
            out.gauges.insert(k.clone(), v.get());
        }
        for (k, v) in &guard.histograms {
            out.histograms.insert(k.clone(), v.snapshot());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_percentiles_track_distribution_accurately() {
        let reg = Registry::new();
        let h = reg.histogram("comp.frame_render_us");
        for v in 1..=100_u64 {
            h.observe(v * 100);
        }
        let snap = h.snapshot();
        assert_eq!(snap.count, 100);
        assert_eq!(snap.min, 100);
        assert_eq!(snap.max, 10_000);
        assert!(snap.p50 >= 4_000 && snap.p50 <= 8_000, "p50={}", snap.p50);
        assert!(snap.p99 >= 8_000 && snap.p99 <= 10_000, "p99={}", snap.p99);
    }

    #[test]
    fn registry_reuses_handles_by_name() {
        let reg = Registry::new();
        let c1 = reg.counter("icu.events_total");
        let c2 = reg.counter("icu.events_total");
        c1.inc_by(5);
        assert_eq!(c2.get(), 5);
        let g = reg.gauge("proc.threads");
        g.set(4);
        g.add(-1);
        let snap = reg.snapshot();
        assert_eq!(snap.counters.get("icu.events_total"), Some(&5));
        assert_eq!(snap.gauges.get("proc.threads"), Some(&3));
    }
}
