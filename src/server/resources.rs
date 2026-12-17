//! Server resource usage tracking (matching Go `server/resources.go`).

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::environment::ProcessState;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentStats {
    pub memory_bytes: u64,
    pub memory_limit_bytes: u64,
    pub cpu_absolute: f64,
    pub network: NetworkStats,
    pub uptime: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceUsageSnapshot {
    #[serde(flatten)]
    pub stats: EnvironmentStats,
    pub state: ProcessState,
    pub disk_bytes: i64,
}

#[derive(Debug)]
pub struct ResourceUsage {
    inner: Mutex<ResourceUsageSnapshot>,
}

impl ResourceUsage {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ResourceUsageSnapshot {
                stats: EnvironmentStats::default(),
                state: ProcessState::Offline,
                disk_bytes: 0,
            }),
        }
    }

    pub fn update_stats(&self, stats: EnvironmentStats) {
        self.inner.lock().expect("resource lock poisoned").stats = stats;
    }

    pub fn set_state(&self, state: ProcessState) {
        self.inner.lock().expect("resource lock poisoned").state = state;
    }

    /// Atomically transitions state from `expected` to `new_state`, returning `true` if updated.
    pub fn set_state_if(&self, expected: ProcessState, new_state: ProcessState) -> bool {
        let mut guard = self.inner.lock().expect("resource lock poisoned");
        if guard.state != expected {
            return false;
        }
        guard.state = new_state;
        true
    }

    pub fn state(&self) -> ProcessState {
        self.inner.lock().expect("resource lock poisoned").state
    }

    pub fn set_disk_bytes(&self, disk_bytes: i64) {
        self.inner.lock().expect("resource lock poisoned").disk_bytes = disk_bytes;
    }

    pub fn reset(&self) {
        let mut guard = self.inner.lock().expect("resource lock poisoned");
        guard.stats.memory_bytes = 0;
        guard.stats.cpu_absolute = 0.0;
        guard.stats.uptime = 0;
        guard.stats.network = NetworkStats::default();
    }

    pub fn snapshot(&self, disk_bytes: i64) -> ResourceUsageSnapshot {
        let mut guard = self.inner.lock().expect("resource lock poisoned");
        guard.disk_bytes = disk_bytes;
        guard.clone()
    }
}

impl Default for ResourceUsage {
    fn default() -> Self {
        Self::new()
    }
}
