//! Pure `/proc` and cgroup v2 parsers plus thin Linux sampling adapters.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Parsed metrics from `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatus {
    /// Resident set size in bytes (`VmRSS`).
    pub rss_bytes: u64,
    /// Number of OS threads (`Threads`).
    pub threads: u64,
    /// Voluntary context switches.
    pub voluntary_ctxt_switches: u64,
    /// Non-voluntary context switches.
    pub nonvoluntary_ctxt_switches: u64,
}

/// Parsed CPU tick counts from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcCpuStat {
    /// User-mode CPU time in clock ticks (typically 10 ms per tick at `HZ=100`).
    pub utime_ticks: u64,
    /// Kernel-mode CPU time in clock ticks.
    pub stime_ticks: u64,
}

/// Parsed I/O byte counters from `/proc/<pid>/io`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcIoStat {
    /// Storage read bytes (`read_bytes`).
    pub read_bytes: u64,
    /// Storage write bytes (`write_bytes`).
    pub write_bytes: u64,
}

/// Parsed cgroup v2 `memory.events` counters for OOM attribution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupMemoryEvents {
    /// Number of times memory reached `memory.high`.
    pub high: u64,
    /// Number of times memory reached `memory.max`.
    pub max: u64,
    /// Number of OOM conditions in the cgroup.
    pub oom: u64,
    /// Number of processes killed by the kernel OOM killer in the cgroup.
    pub oom_kill: u64,
}

/// Combined self-process resource sample.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcSample {
    /// Status metrics (`VmRSS`, threads, context switches).
    pub status: ProcStatus,
    /// CPU tick metrics.
    pub cpu: ProcCpuStat,
    /// I/O read/write byte metrics.
    pub io: ProcIoStat,
    /// Number of open file descriptors in `/proc/self/fd`.
    pub open_fds: u64,
}

/// Pure parser for `/proc/<pid>/status`.
#[must_use]
pub fn parse_proc_status(text: &str) -> ProcStatus {
    let mut out = ProcStatus::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kib) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                out.rss_bytes = kib.saturating_mul(1024);
            }
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                out.threads = v;
            }
        } else if let Some(rest) = line.strip_prefix("voluntary_ctxt_switches:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                out.voluntary_ctxt_switches = v;
            }
        } else if let Some(rest) = line.strip_prefix("nonvoluntary_ctxt_switches:")
            && let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
        {
            out.nonvoluntary_ctxt_switches = v;
        }
    }
    out
}

/// Pure parser for `/proc/<pid>/stat` (handles spaces/parens inside `comm`).
#[must_use]
pub fn parse_proc_stat(text: &str) -> ProcCpuStat {
    let Some(close_idx) = text.rfind(')') else {
        return ProcCpuStat::default();
    };
    let after = &text[close_idx + 1..];
    // Fields after `)` start at field 3 (`state` = index 0):
    // field 14 (`utime`) is index 11; field 15 (`stime`) is index 12.
    let mut fields = after.split_whitespace();
    let utime = fields.nth(11).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let stime = fields.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    ProcCpuStat {
        utime_ticks: utime,
        stime_ticks: stime,
    }
}

/// Pure parser for `/proc/<pid>/io`.
#[must_use]
pub fn parse_proc_io(text: &str) -> ProcIoStat {
    let mut out = ProcIoStat::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("read_bytes:") {
            if let Ok(v) = rest.trim().parse::<u64>() {
                out.read_bytes = v;
            }
        } else if let Some(rest) = line.strip_prefix("write_bytes:")
            && let Ok(v) = rest.trim().parse::<u64>()
        {
            out.write_bytes = v;
        }
    }
    out
}

/// Pure parser for cgroup v2 `memory.events`.
#[must_use]
pub fn parse_cgroup_memory_events(text: &str) -> CgroupMemoryEvents {
    let mut out = CgroupMemoryEvents::default();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "high" => out.high = val,
            "max" => out.max = val,
            "oom" => out.oom = val,
            "oom_kill" => out.oom_kill = val,
            _ => {}
        }
    }
    out
}

/// Pure parser extracting the cgroup v2 relative path from `/proc/<pid>/cgroup`.
#[must_use]
pub fn parse_cgroup_v2_path(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Samples current process resource metrics from `/proc/self`.
#[must_use]
pub fn sample_self_procfs() -> ProcSample {
    let status = fs::read_to_string("/proc/self/status")
        .map(|s| parse_proc_status(&s))
        .unwrap_or_default();
    let cpu = fs::read_to_string("/proc/self/stat")
        .map(|s| parse_proc_stat(&s))
        .unwrap_or_default();
    let io = fs::read_to_string("/proc/self/io")
        .map(|s| parse_proc_io(&s))
        .unwrap_or_default();
    let open_fds = fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count() as u64)
        .unwrap_or(0);
    ProcSample {
        status,
        cpu,
        io,
        open_fds,
    }
}

/// Reads cgroup v2 `memory.events` for `pid` (or current process when `pid == 0`).
#[must_use]
pub fn read_cgroup_memory_events(pid: u32) -> Option<CgroupMemoryEvents> {
    let cgroup_file = if pid == 0 {
        PathBuf::from("/proc/self/cgroup")
    } else {
        PathBuf::from(format!("/proc/{pid}/cgroup"))
    };
    let content = fs::read_to_string(cgroup_file).ok()?;
    let rel = parse_cgroup_v2_path(&content)?;
    let rel_clean = rel.trim_start_matches('/');
    let events_path = PathBuf::from("/sys/fs/cgroup")
        .join(rel_clean)
        .join("memory.events");
    let raw = fs::read_to_string(events_path).ok()?;
    Some(parse_cgroup_memory_events(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_status_stat_io_and_cgroup_events() {
        let status = parse_proc_status(
            "Name:\talphonso-comp\nVmRSS:\t   42100 kB\nThreads:\t6\nvoluntary_ctxt_switches:\t120\nnonvoluntary_ctxt_switches:\t7\n",
        );
        assert_eq!(status.rss_bytes, 42_100 * 1024);
        assert_eq!(status.threads, 6);
        assert_eq!(status.voluntary_ctxt_switches, 120);
        assert_eq!(status.nonvoluntary_ctxt_switches, 7);

        let stat = parse_proc_stat("1234 (alphonso (test)) S 1 1234 1234 0 -1 4194304 10 0 0 0 55 12 0 0 20 0 1 0");
        assert_eq!(stat.utime_ticks, 55);
        assert_eq!(stat.stime_ticks, 12);

        let io = parse_proc_io("rchar: 100\nread_bytes: 4096\nwrite_bytes: 8192\n");
        assert_eq!(io.read_bytes, 4096);
        assert_eq!(io.write_bytes, 8192);

        let cg = parse_cgroup_memory_events("low 0\nhigh 3\nmax 1\noom 1\noom_kill 1\n");
        assert_eq!(cg.oom_kill, 1);
        assert_eq!(cg.high, 3);
    }
}
