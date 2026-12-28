//! Pure local anomaly detectors: EWMA+MAD per-host baselines, monotonic leak trends,
//! and restart storm windows.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[cfg(feature = "enabled")]
use crate::error::IcuResult;

/// Classification of locally detected anomalies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Metric spiked beyond its local EWMA + MAD baseline.
    BaselineSpike,
    /// Resource metric exhibited sustained monotonic positive slope (potential leak).
    LeakTrend,
    /// Supervised service restarted excessively within a sliding time window.
    RestartStorm,
}

/// Structured anomaly emitted by local pure detectors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Anomaly {
    /// Kind of anomaly detected.
    pub kind: AnomalyKind,
    /// Metric or service identifier.
    pub subject: String,
    /// Observed value triggering the anomaly.
    pub value: f64,
    /// Baseline reference value (EWMA or threshold).
    pub baseline: f64,
    /// Human-readable summary.
    pub summary: String,
}

/// Persistent EWMA + MAD baseline for one metric on the local host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    /// Number of samples incorporated into this baseline.
    pub count: u64,
    /// Exponentially weighted moving average.
    pub ewma: f64,
    /// Exponentially weighted mean absolute deviation (robust scale estimate).
    pub mad: f64,
    /// Last update Unix timestamp in seconds.
    pub updated_unix_s: u64,
}

impl Baseline {
    /// Pure update returning `(updated_baseline, optional_spike_anomaly)`.
    ///
    /// Warms up over the first `warmup_samples` observations before flagging spikes.
    #[must_use]
    pub fn update(
        self,
        metric: &str,
        sample: f64,
        now_unix_s: u64,
        alpha: f64,
        z_threshold: f64,
        warmup_samples: u64,
    ) -> (Self, Option<Anomaly>) {
        if !sample.is_finite() {
            return (self, None);
        }
        let a = alpha.clamp(0.01, 0.5);
        if self.count == 0 {
            return (
                Self {
                    count: 1,
                    ewma: sample,
                    mad: 0.0,
                    updated_unix_s: now_unix_s,
                },
                None,
            );
        }

        let dev = (sample - self.ewma).abs();
        let floor = (self.ewma.abs() * 0.15).max(1.0);
        let scale = self.mad.max(floor);
        let anomaly = if self.count >= warmup_samples && (sample - self.ewma) > z_threshold * scale {
            Some(Anomaly {
                kind: AnomalyKind::BaselineSpike,
                subject: metric.to_owned(),
                value: sample,
                baseline: self.ewma,
                summary: format!(
                    "{metric} spiked to {sample:.2} (ewma={:.2}, mad={:.2})",
                    self.ewma, self.mad
                ),
            })
        } else {
            None
        };

        let next_ewma = self.ewma + a * (sample - self.ewma);
        let next_mad = self.mad + a * (dev - self.mad);
        (
            Self {
                count: self.count.saturating_add(1),
                ewma: next_ewma,
                mad: next_mad,
                updated_unix_s: now_unix_s,
            },
            anomaly,
        )
    }
}

/// Leak trend report computed from time-series `(timestamp_secs, value)` samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeakReport {
    /// Metric exhibiting upward drift (for example `"proc.rss_bytes"` or `"proc.open_fds"`).
    pub metric: String,
    /// Ordinary least-squares growth rate per hour.
    pub slope_per_hour: f64,
    /// Fraction of consecutive sample intervals that were non-decreasing (`0.0..=1.0`).
    pub monotonic_ratio: f64,
    /// Total time span covered in seconds.
    pub span_secs: f64,
    /// Latest observed sample value.
    pub latest_value: f64,
}

/// Pure leak trend detector using OLS slope and monotonicity ratio.
#[must_use]
pub fn leak_trend(
    metric: &str,
    samples: &[(f64, f64)],
    min_span_secs: f64,
    min_slope_per_hour: f64,
    min_monotonic_ratio: f64,
) -> Option<LeakReport> {
    if samples.len() < 4 {
        return None;
    }
    let first_t = samples.first()?.0;
    let last_t = samples.last()?.0;
    let span_secs = last_t - first_t;
    if span_secs < min_span_secs || !span_secs.is_finite() {
        return None;
    }

    let n = samples.len() as f64;
    let mean_t = samples.iter().map(|(t, _)| t - first_t).sum::<f64>() / n;
    let mean_y = samples.iter().map(|(_, y)| *y).sum::<f64>() / n;
    let mut num = 0.0_f64;
    let mut den = 0.0_f64;
    for &(t, y) in samples {
        let dt = (t - first_t) - mean_t;
        num += dt * (y - mean_y);
        den += dt * dt;
    }
    if den <= f64::EPSILON {
        return None;
    }
    let slope_per_sec = num / den;
    let slope_per_hour = slope_per_sec * 3600.0;

    let mut non_decreasing = 0_usize;
    for pair in samples.windows(2) {
        if pair[1].1 >= pair[0].1 {
            non_decreasing += 1;
        }
    }
    let monotonic_ratio = (non_decreasing as f64) / ((samples.len() - 1) as f64);

    if slope_per_hour >= min_slope_per_hour && monotonic_ratio >= min_monotonic_ratio {
        Some(LeakReport {
            metric: metric.to_owned(),
            slope_per_hour,
            monotonic_ratio,
            span_secs,
            latest_value: samples.last().map_or(0.0, |(_, y)| *y),
        })
    } else {
        None
    }
}

/// Returns `true` when the trailing `recovery_span_secs` window shows no sustained leak trend.
#[must_use]
pub fn leak_trend_recovered(
    samples: &[(f64, f64)],
    recovery_span_secs: f64,
    min_slope_per_hour: f64,
    min_monotonic_ratio: f64,
) -> bool {
    if samples.len() < 4 || recovery_span_secs <= 0.0 || !recovery_span_secs.is_finite() {
        return false;
    }
    let Some(&(last_t, _)) = samples.last() else {
        return false;
    };
    let cutoff_t = last_t - recovery_span_secs;
    let start_idx = samples.partition_point(|&(t, _)| t < cutoff_t);
    let window = &samples[start_idx..];
    if window.len() < 4 {
        return false;
    }
    let first_t = window[0].0;
    if (last_t - first_t) < recovery_span_secs * 0.9 {
        return false;
    }
    leak_trend(
        "recovery_check",
        window,
        recovery_span_secs * 0.9,
        min_slope_per_hour,
        min_monotonic_ratio,
    )
    .is_none()
}

/// Pure sliding-window restart storm detector for supervised services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartWindow {
    /// Sliding window length in milliseconds.
    pub window_ms: u64,
    /// Number of restarts within `window_ms` considered a storm.
    pub threshold: usize,
    /// Recent restart timestamps in monotonic milliseconds.
    pub timestamps_ms: VecDeque<u64>,
}

impl RestartWindow {
    /// Creates a new restart storm window.
    #[must_use]
    pub fn new(window_ms: u64, threshold: usize) -> Self {
        Self {
            window_ms: window_ms.max(1000),
            threshold: threshold.max(2),
            timestamps_ms: VecDeque::new(),
        }
    }

    /// Records a restart at `now_ms`, returning `(updated_window, is_storm)`.
    #[must_use]
    pub fn record(mut self, now_ms: u64) -> (Self, bool) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        while let Some(&front) = self.timestamps_ms.front() {
            if front < cutoff {
                let _ = self.timestamps_ms.pop_front();
            } else {
                break;
            }
        }
        self.timestamps_ms.push_back(now_ms);
        let is_storm = self.timestamps_ms.len() >= self.threshold;
        (self, is_storm)
    }

    /// Returns the number of restarts currently inside the window.
    #[must_use]
    pub fn count(&self) -> usize {
        self.timestamps_ms.len()
    }
}

/// Persistent collection of per-host metric baselines (`$XDG_STATE_HOME/alphonso/icu/baselines.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BaselineStore {
    /// Metric key (`"<proc>.<metric>"`) -> [`Baseline`].
    pub baselines: BTreeMap<String, Baseline>,
}

impl BaselineStore {
    /// Loads baselines from `path`, returning an empty store when absent or invalid.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Atomically persists baselines via temp file + rename.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::IcuError`] on filesystem or serialization error.
    #[cfg(feature = "enabled")]
    pub fn save(&self, path: &Path) -> IcuResult<()> {
        crate::sinks::write_json_atomic(path, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_flags_clear_spike_after_warmup() {
        let mut b = Baseline::default();
        for i in 0..15 {
            let (next, anom) = b.update("comp.frame_render_us", 1000.0 + (i % 3) as f64 * 10.0, i, 0.2, 4.0, 10);
            b = next;
            assert!(anom.is_none());
        }
        let (_, spike) = b.update("comp.frame_render_us", 25_000.0, 16, 0.2, 4.0, 10);
        assert!(spike.is_some());
    }

    #[test]
    fn leak_trend_detects_monotonic_growth_and_ignores_flat() {
        let growing: Vec<(f64, f64)> = (0..10)
            .map(|i| (i as f64 * 300.0, 50.0 + i as f64 * 10.0))
            .collect();
        let report = leak_trend("proc.rss_mib", &growing, 1800.0, 50.0, 0.8);
        assert!(report.is_some());

        let flat: Vec<(f64, f64)> = (0..10)
            .map(|i| (i as f64 * 300.0, 50.0 + if i % 2 == 0 { 1.0 } else { -1.0 }))
            .collect();
        assert!(leak_trend("proc.rss_mib", &flat, 1800.0, 50.0, 0.8).is_none());
    }

    #[test]
    fn restart_window_detects_storm_and_prunes_old() {
        let mut win = RestartWindow::new(60_000, 3);
        let (w, storm) = win.record(1_000);
        assert!(!storm);
        let (w, storm) = w.record(10_000);
        assert!(!storm);
        let (w, storm) = w.record(20_000);
        assert!(storm);
        win = w;
        let (_, storm) = win.record(200_000);
        assert!(!storm);
    }

    #[test]
    fn leak_trend_recovers_after_fifteen_minute_plateau() {
        // Simulate 35-minute startup RSS warm-up (222.0 -> 306.0 MiB at 60s intervals)
        let mut samples: Vec<(f64, f64)> = (0..=35)
            .map(|m| (m as f64 * 60.0, 222.0 + (m as f64) * 2.4))
            .collect();
        assert!(leak_trend("proc.rss_mib", &samples, 1800.0, 32.0, 0.85).is_some());
        assert!(!leak_trend_recovered(&samples, 900.0, 32.0, 0.85));

        // Append a 16-minute flat plateau around 306.0 MiB (+/- 0.05 MiB)
        for m in 36..=51 {
            let jitter = if m % 2 == 0 { 0.05 } else { -0.05 };
            samples.push((m as f64 * 60.0, 306.0 + jitter));
        }
        assert!(leak_trend_recovered(&samples, 900.0, 32.0, 0.85));
    }
}
