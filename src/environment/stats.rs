//! Container resource statistics types and Docker stats parsing helpers.

use bollard::container::{CPUStats, MemoryStats, MemoryStatsStats, Stats as DockerStats};
use serde::{Deserialize, Serialize};

/// Resource usage snapshot for a running server instance.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    /// Memory consumed in bytes (excluding inactive file cache, matching `docker stats`).
    pub memory_bytes: u64,
    /// Memory limit in bytes reported by Docker.
    pub memory_limit_bytes: u64,
    /// Absolute CPU usage percentage across host cores.
    pub cpu_absolute: f64,
    /// Network RX/TX byte totals.
    pub network: NetworkStats,
    /// Container uptime in milliseconds.
    pub uptime: i64,
}

/// Network receive/transmit byte counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Computes container memory usage matching Docker CLI's `stats` calculation:
/// `usage - total_inactive_file` (cgroup v1) or `usage - inactive_file` (cgroup v2).
pub fn calculate_docker_memory(stats: &MemoryStats) -> u64 {
    let usage = stats.usage.unwrap_or(0);
    if let Some(ref extra) = stats.stats {
        match extra {
            MemoryStatsStats::V1(v1) => {
                if v1.total_inactive_file < usage {
                    return usage - v1.total_inactive_file;
                }
                if v1.inactive_file < usage {
                    return usage - v1.inactive_file;
                }
            }
            MemoryStatsStats::V2(v2) => {
                if v2.inactive_file < usage {
                    return usage - v2.inactive_file;
                }
            }
        }
    }
    usage
}

/// Computes container memory usage directly from a flexible JSON `memory_stats` object,
/// matching Go's `map[string]uint64` lookup even when kernels omit or add extra cgroup fields.
pub fn calculate_docker_memory_from_json(memory_stats: &serde_json::Value) -> u64 {
    let usage = memory_stats
        .get("usage")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if let Some(map) = memory_stats.get("stats").and_then(|v| v.as_object()) {
        if let Some(v) = map.get("total_inactive_file").and_then(|v| v.as_u64()) {
            if v < usage {
                return usage - v;
            }
        }
        if let Some(v) = map.get("inactive_file").and_then(|v| v.as_u64()) {
            if v < usage {
                return usage - v;
            }
        }
    }
    usage
}

/// Computes the uptime delta in milliseconds between Docker stats `read` and `preread`
/// RFC3339 timestamps, ignoring Go/Docker zero timestamps (`year <= 1`).
pub fn stats_uptime_delta_ms(read: &str, preread: &str) -> Option<i64> {
    use chrono::{DateTime, Datelike, Utc};
    let preread_ts = DateTime::parse_from_rfc3339(preread).ok()?;
    if preread_ts.year() <= 1 {
        return None;
    }
    let read_ts = DateTime::parse_from_rfc3339(read).ok()?;
    let delta = read_ts
        .with_timezone(&Utc)
        .signed_duration_since(preread_ts.with_timezone(&Utc))
        .num_milliseconds();
    Some(delta.max(0))
}

/// Computes absolute CPU usage percentage matching Docker CLI's `stats` calculation,
/// rounded to 3 decimal places.
pub fn calculate_docker_absolute_cpu(prev: &CPUStats, curr: &CPUStats) -> f64 {
    let curr_total = curr.cpu_usage.total_usage as f64;
    let prev_total = prev.cpu_usage.total_usage as f64;
    let cpu_delta = curr_total - prev_total;

    let curr_sys = curr.system_cpu_usage.unwrap_or(0) as f64;
    let prev_sys = prev.system_cpu_usage.unwrap_or(0) as f64;
    let system_delta = curr_sys - prev_sys;

    let mut cpus = curr.online_cpus.unwrap_or(0) as f64;
    if cpus == 0.0 {
        if let Some(ref percpu) = curr.cpu_usage.percpu_usage {
            cpus = percpu.len() as f64;
        }
    }

    let mut percent = 0.0;
    if system_delta > 0.0 && cpu_delta > 0.0 {
        percent = (cpu_delta / system_delta) * 100.0;
        if cpus > 0.0 {
            percent *= cpus;
        }
    }

    (percent * 1000.0).round() / 1000.0
}

/// Converts a raw `bollard::container::Stats` payload into `Stats`.
pub fn parse_container_stats(raw: &DockerStats, uptime_ms: i64) -> Stats {
    let mut network = NetworkStats::default();
    if let Some(ref networks) = raw.networks {
        for nw in networks.values() {
            network.rx_bytes = network.rx_bytes.saturating_add(nw.rx_bytes);
            network.tx_bytes = network.tx_bytes.saturating_add(nw.tx_bytes);
        }
    }

    Stats {
        memory_bytes: calculate_docker_memory(&raw.memory_stats),
        memory_limit_bytes: raw.memory_stats.limit.unwrap_or(0),
        cpu_absolute: calculate_docker_absolute_cpu(&raw.precpu_stats, &raw.cpu_stats),
        network,
        uptime: uptime_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_memory_stats(usage: Option<u64>, limit: Option<u64>, stats: Option<serde_json::Value>) -> MemoryStats {
        let mut obj = serde_json::json!({});
        if let Some(u) = usage {
            obj["usage"] = serde_json::json!(u);
        }
        if let Some(l) = limit {
            obj["limit"] = serde_json::json!(l);
        }
        if let Some(s) = stats {
            obj["stats"] = s;
        }
        serde_json::from_value(obj).expect("valid MemoryStats")
    }

    fn make_cpu_stats(total_usage: u64, system_cpu_usage: u64, online_cpus: u64, percpu: Option<Vec<u64>>) -> CPUStats {
        let mut cpu_usage = serde_json::json!({
            "total_usage": total_usage,
            "usage_in_kernelmode": 0,
            "usage_in_usermode": 0,
        });
        if let Some(p) = percpu {
            cpu_usage["percpu_usage"] = serde_json::json!(p);
        }
        serde_json::from_value(serde_json::json!({
            "cpu_usage": cpu_usage,
            "system_cpu_usage": system_cpu_usage,
            "online_cpus": online_cpus,
            "throttling_data": {
                "periods": 0,
                "throttled_periods": 0,
                "throttled_time": 0
            }
        }))
        .expect("valid CPUStats")
    }

    #[test]
    fn memory_subtracts_total_inactive_file_cgroup_v1() {
        let ms = make_memory_stats(
            Some(1000),
            None,
            Some(serde_json::json!({
                "cache": 0, "dirty": 0, "mapped_file": 0, "total_inactive_file": 200,
                "pgpgout": 0, "rss": 0, "total_active_anon": 0, "total_pgmajfault": 0,
                "total_pgpgin": 0, "total_unevictable": 0, "total_writeback": 0,
                "total_dirty": 0, "total_mapped_file": 0, "total_pgpgout": 0,
                "total_rss": 0, "total_active_file": 0, "total_cache": 0,
                "total_inactive_anon": 0, "active_file": 0, "inactive_file": 100,
                "pgmajfault": 0, "pgpgin": 0, "rss_huge": 0, "total_rss_huge": 0,
                "unevictable": 0, "writeback": 0, "active_anon": 0, "inactive_anon": 0,
                "pgfault": 0, "total_pgfault": 0, "hierarchical_memory_limit": 0,
                "shmem": 0, "total_shmem": 0
            })),
        );
        assert_eq!(calculate_docker_memory(&ms), 800);
    }

    #[test]
    fn memory_subtracts_inactive_file_cgroup_v2() {
        let ms = make_memory_stats(
            Some(1000),
            None,
            Some(serde_json::json!({
                "inactive_file": 250,
                "anon": 0, "file": 0, "kernel_stack": 0, "slab": 0, "sock": 0, "shmem": 0,
                "file_mapped": 0, "file_dirty": 0, "file_writeback": 0, "anon_thp": 0,
                "inactive_anon": 0, "active_anon": 0, "active_file": 0, "unevictable": 0,
                "slab_reclaimable": 0, "slab_unreclaimable": 0, "pgfault": 0, "pgmajfault": 0,
                "workingset_refault": 0, "workingset_activate": 0, "workingset_nodereclaim": 0,
                "pgrefill": 0, "pgscan": 0, "pgsteal": 0, "pgactivate": 0, "pgdeactivate": 0,
                "pglazyfree": 0, "pglazyfreed": 0, "thp_fault_alloc": 0, "thp_collapse_alloc": 0
            })),
        );
        assert_eq!(calculate_docker_memory(&ms), 750);
    }

    #[test]
    fn memory_returns_usage_when_inactive_exceeds_or_missing() {
        let ms = make_memory_stats(
            Some(1000),
            None,
            Some(serde_json::json!({
                "inactive_file": 1500,
                "anon": 0, "file": 0, "kernel_stack": 0, "slab": 0, "sock": 0, "shmem": 0,
                "file_mapped": 0, "file_dirty": 0, "file_writeback": 0, "anon_thp": 0,
                "inactive_anon": 0, "active_anon": 0, "active_file": 0, "unevictable": 0,
                "slab_reclaimable": 0, "slab_unreclaimable": 0, "pgfault": 0, "pgmajfault": 0,
                "workingset_refault": 0, "workingset_activate": 0, "workingset_nodereclaim": 0,
                "pgrefill": 0, "pgscan": 0, "pgsteal": 0, "pgactivate": 0, "pgdeactivate": 0,
                "pglazyfree": 0, "pglazyfreed": 0, "thp_fault_alloc": 0, "thp_collapse_alloc": 0
            })),
        );
        assert_eq!(calculate_docker_memory(&ms), 1000);
        assert_eq!(calculate_docker_memory(&make_memory_stats(None, None, None)), 0);
    }

    #[test]
    fn cpu_absolute_calculates_and_rounds_to_three_decimals() {
        let prev = make_cpu_stats(1_000_000, 10_000_000, 4, None);
        let curr = make_cpu_stats(2_500_000, 20_000_000, 4, None);
        // cpu_delta = 1.5M, sys_delta = 10M => 15% * 4 = 60.0%
        assert_eq!(calculate_docker_absolute_cpu(&prev, &curr), 60.0);
    }

    #[test]
    fn cpu_absolute_falls_back_to_percpu_and_handles_zero_deltas() {
        let prev = make_cpu_stats(100, 1000, 0, None);
        let curr = make_cpu_stats(200, 2000, 0, Some(vec![100, 100]));
        // 100 / 1000 * 100 * 2 = 20.0
        assert_eq!(calculate_docker_absolute_cpu(&prev, &curr), 20.0);
        assert_eq!(calculate_docker_absolute_cpu(&curr, &curr), 0.0);
    }

    #[test]
    fn parse_container_stats_aggregates_networks() {
        let raw: DockerStats = serde_json::from_value(serde_json::json!({
            "read": "2026-01-01T00:00:01Z",
            "preread": "2026-01-01T00:00:00Z",
            "pids_stats": { "current": 1 },
            "blkio_stats": {
                "io_service_bytes_recursive": [],
                "io_serviced_recursive": [],
                "io_queue_recursive": [],
                "io_service_time_recursive": [],
                "io_wait_time_recursive": [],
                "io_merged_recursive": [],
                "io_time_recursive": [],
                "sectors_recursive": []
            },
            "num_procs": 0,
            "storage_stats": {},
            "cpu_stats": {
                "cpu_usage": { "total_usage": 200, "usage_in_kernelmode": 0, "usage_in_usermode": 0 },
                "system_cpu_usage": 2000,
                "online_cpus": 2,
                "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
            },
            "precpu_stats": {
                "cpu_usage": { "total_usage": 100, "usage_in_kernelmode": 0, "usage_in_usermode": 0 },
                "system_cpu_usage": 1000,
                "online_cpus": 2,
                "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
            },
            "memory_stats": { "usage": 4096, "limit": 8192 },
            "name": "/test",
            "id": "test-id",
            "networks": {
                "eth0": { "rx_bytes": 100, "rx_packets": 1, "rx_errors": 0, "rx_dropped": 0, "tx_bytes": 200, "tx_packets": 1, "tx_errors": 0, "tx_dropped": 0 },
                "eth1": { "rx_bytes": 50, "rx_packets": 1, "rx_errors": 0, "rx_dropped": 0, "tx_bytes": 25, "tx_packets": 1, "tx_errors": 0, "tx_dropped": 0 }
            }
        }))
        .expect("valid DockerStats");

        let parsed = parse_container_stats(&raw, 12345);
        assert_eq!(parsed.memory_bytes, 4096);
        assert_eq!(parsed.memory_limit_bytes, 8192);
        assert_eq!(parsed.cpu_absolute, 20.0);
        assert_eq!(parsed.network.rx_bytes, 150);
        assert_eq!(parsed.network.tx_bytes, 225);
        assert_eq!(parsed.uptime, 12345);
    }

    #[test]
    fn memory_from_json_handles_sparse_cgroup_fields() {
        let sparse_v2 = serde_json::json!({
            "usage": 4096,
            "stats": { "inactive_file": 1024 }
        });
        assert_eq!(calculate_docker_memory_from_json(&sparse_v2), 3072);

        let sparse_v1 = serde_json::json!({
            "usage": 4096,
            "stats": { "total_inactive_file": 500, "inactive_file": 100 }
        });
        assert_eq!(calculate_docker_memory_from_json(&sparse_v1), 3596);

        let overflow = serde_json::json!({
            "usage": 4096,
            "stats": { "total_inactive_file": 9999, "inactive_file": 256 }
        });
        assert_eq!(calculate_docker_memory_from_json(&overflow), 3840);
    }

    #[test]
    fn stats_uptime_delta_handles_frame_one_and_zero_preread() {
        assert_eq!(
            stats_uptime_delta_ms("2026-01-01T00:00:02.500Z", "2026-01-01T00:00:01.000Z"),
            Some(1500)
        );
        assert_eq!(
            stats_uptime_delta_ms("2026-01-01T00:00:02Z", "0001-01-01T00:00:00Z"),
            None
        );
        assert_eq!(stats_uptime_delta_ms("2026-01-01T00:00:02Z", ""), None);
    }
}
