//! Bounded in-memory diagnostic flight ring (`8192` records / `4 MiB` cap).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::record::IcuRecord;

/// Default maximum record count retained in [`FlightRing`].
pub const DEFAULT_RING_MAX_RECORDS: usize = 8192;
/// Default maximum approximate byte footprint retained in [`FlightRing`] (`4 MiB`).
pub const DEFAULT_RING_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Point-in-time statistics of a [`FlightRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingStats {
    /// Configured maximum record capacity.
    pub max_records: usize,
    /// Configured maximum byte budget.
    pub max_bytes: usize,
    /// Currently retained records.
    pub len: usize,
    /// Approximate currently retained bytes.
    pub bytes: usize,
    /// Total records accepted since creation.
    pub total_pushed: u64,
    /// Total records evicted due to ring wrap-around or byte cap.
    pub total_evicted: u64,
}

/// Bounded FIFO flight recorder retaining the most recent redacted [`IcuRecord`]s.
#[derive(Debug, Clone)]
pub struct FlightRing {
    max_records: usize,
    max_bytes: usize,
    entries: VecDeque<(IcuRecord, usize)>,
    current_bytes: usize,
    total_pushed: u64,
    total_evicted: u64,
}

impl Default for FlightRing {
    fn default() -> Self {
        Self::new(DEFAULT_RING_MAX_RECORDS, DEFAULT_RING_MAX_BYTES)
    }
}

impl FlightRing {
    /// Creates a new flight ring with explicit record and byte caps.
    #[must_use]
    pub fn new(max_records: usize, max_bytes: usize) -> Self {
        let cap = max_records.max(1);
        let bytes = max_bytes.max(1024);
        Self {
            max_records: cap,
            max_bytes: bytes,
            entries: VecDeque::with_capacity(cap.min(1024)),
            current_bytes: 0,
            total_pushed: 0,
            total_evicted: 0,
        }
    }

    /// Pushes one record into the ring, returning the count of evicted oldest records.
    pub fn push(&mut self, record: IcuRecord) -> usize {
        let rec_bytes = record.approx_bytes();
        let mut evicted = 0_usize;

        while self.entries.len() >= self.max_records
            || (self.current_bytes.saturating_add(rec_bytes) > self.max_bytes
                && !self.entries.is_empty())
        {
            if let Some((_, old_bytes)) = self.entries.pop_front() {
                self.current_bytes = self.current_bytes.saturating_sub(old_bytes);
                evicted = evicted.saturating_add(1);
                self.total_evicted = self.total_evicted.saturating_add(1);
            }
        }

        self.entries.push_back((record, rec_bytes));
        self.current_bytes = self.current_bytes.saturating_add(rec_bytes);
        self.total_pushed = self.total_pushed.saturating_add(1);
        evicted
    }

    /// Returns a cloned snapshot of all retained records in chronological order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<IcuRecord> {
        self.entries.iter().map(|(rec, _)| rec.clone()).collect()
    }

    /// Returns ring occupancy and eviction counters.
    #[must_use]
    pub fn stats(&self) -> RingStats {
        RingStats {
            max_records: self.max_records,
            max_bytes: self.max_bytes,
            len: self.entries.len(),
            bytes: self.current_bytes,
            total_pushed: self.total_pushed,
            total_evicted: self.total_evicted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{EnvSnapshot, identity_from};
    use crate::record::Severity;

    fn sample_record(idx: u64, msg_len: usize) -> IcuRecord {
        let id = identity_from(&EnvSnapshot::default(), "test", "0.1.0", 1, "b", "s");
        IcuRecord::new(
            &id,
            idx,
            idx * 1000,
            idx * 1000,
            Severity::Debug,
            "test::mod",
            "x".repeat(msg_len),
        )
    }

    #[test]
    fn enforces_record_count_and_byte_bounds() {
        let mut ring = FlightRing::new(4, 2048);
        for i in 0..10 {
            let _ = ring.push(sample_record(i, 64));
        }
        let stats = ring.stats();
        assert!(stats.len <= 4);
        assert!(stats.bytes <= 2048);
        assert_eq!(stats.total_pushed, 10);
        assert!(stats.total_evicted >= 6);
        assert_eq!(ring.snapshot().last().map(|r| r.ts_unix_ms), Some(9));
    }
}
