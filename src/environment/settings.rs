//! Environment build limits, mounts, and runtime Docker configuration types.

use std::collections::{BTreeMap, HashMap};

use bollard::secret::Resources;
use serde::{Deserialize, Serialize};

/// A filesystem mount passed to the container runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    /// Whether this is the server's default root data mount (`/home/container`).
    #[serde(skip)]
    pub default: bool,
    /// Target path inside the container.
    pub target: String,
    /// Source path on the host.
    pub source: String,
    /// Whether the mount is read-only.
    #[serde(default)]
    pub read_only: bool,
}

/// Memory overhead configuration matching Pterodactyl's `docker.overhead` config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverheadConfig {
    #[serde(default)]
    pub override_limits: bool,
    #[serde(default = "default_multiplier")]
    pub default_multiplier: f64,
    #[serde(default)]
    pub multipliers: BTreeMap<i64, f64>,
}

fn default_multiplier() -> f64 {
    1.05
}

impl Default for OverheadConfig {
    fn default() -> Self {
        Self {
            override_limits: false,
            default_multiplier: 1.05,
            multipliers: BTreeMap::new(),
        }
    }
}

impl OverheadConfig {
    /// Returns the memory overhead multiplier for a given memory limit in MiB.
    pub fn get_multiplier(&self, memory_limit: i64) -> f64 {
        if !self.override_limits {
            if memory_limit <= 2048 {
                return 1.15;
            } else if memory_limit <= 4096 {
                return 1.10;
            }
            return 1.05;
        }

        for (&limit, &mult) in &self.multipliers {
            if memory_limit <= limit {
                return mult;
            }
        }

        self.default_multiplier
    }
}

/// Docker network configuration used by allocations and container creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerNetworkConfig {
    pub interface: String,
    pub dns: Vec<String>,
    pub name: String,
    pub ispn: bool,
    pub driver: String,
    pub mode: String,
    pub is_internal: bool,
    pub enable_icc: bool,
    pub network_mtu: i64,
    pub v4_subnet: String,
    pub v4_gateway: String,
    pub v6_subnet: String,
    pub v6_gateway: String,
}

impl Default for DockerNetworkConfig {
    fn default() -> Self {
        Self {
            interface: "172.18.0.1".to_string(),
            dns: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
            name: "pterodactyl_nw".to_string(),
            ispn: false,
            driver: "bridge".to_string(),
            mode: "pterodactyl_nw".to_string(),
            is_internal: false,
            enable_icc: true,
            network_mtu: 1500,
            v4_subnet: "172.18.0.0/16".to_string(),
            v4_gateway: "172.18.0.1".to_string(),
            v6_subnet: "fdba:17c8:6c94::/64".to_string(),
            v6_gateway: "fdba:17c8:6c94::1011".to_string(),
        }
    }
}

/// Docker log driver configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerLogConfig {
    pub log_type: String,
    pub config: HashMap<String, String>,
}

impl Default for DockerLogConfig {
    fn default() -> Self {
        let mut config = HashMap::new();
        config.insert("max-size".to_string(), "5m".to_string());
        config.insert("max-file".to_string(), "1".to_string());
        config.insert("compress".to_string(), "false".to_string());
        config.insert("mode".to_string(), "non-blocking".to_string());
        Self {
            log_type: "local".to_string(),
            config,
        }
    }
}

/// Runtime Docker settings needed by `DockerEnvironment` and `Limits`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DockerRuntimeConfig {
    pub socket: Option<String>,
    pub domainname: String,
    pub tmpfs_size: u64,
    pub container_pid_limit: i64,
    pub cpu_period: i64,
    pub cpu_shares: i64,
    pub cpu_burst_enabled: bool,
    pub cpu_burst_percent: u64,
    pub userns_mode: String,
    pub uid: u32,
    pub gid: u32,
    pub rootless_enabled: bool,
    pub rootless_container_uid: u32,
    pub rootless_container_gid: u32,
    pub network: DockerNetworkConfig,
    pub overhead: OverheadConfig,
    pub log_config: DockerLogConfig,
    /// Registry credentials keyed by registry host/path -> base64-encoded Docker AuthConfig JSON.
    pub registry_auth: HashMap<String, String>,
}

impl Default for DockerRuntimeConfig {
    fn default() -> Self {
        Self {
            socket: None,
            domainname: String::new(),
            tmpfs_size: 100,
            container_pid_limit: 512,
            cpu_period: 100_000,
            cpu_shares: 0,
            cpu_burst_enabled: true,
            cpu_burst_percent: 100,
            userns_mode: String::new(),
            uid: 988,
            gid: 988,
            rootless_enabled: false,
            rootless_container_uid: 0,
            rootless_container_gid: 0,
            network: DockerNetworkConfig::default(),
            overhead: OverheadConfig::default(),
            log_config: DockerLogConfig::default(),
            registry_auth: HashMap::new(),
        }
    }
}

impl DockerRuntimeConfig {
    /// Returns the configured CFS period clamped to the range the Linux kernel accepts.
    pub fn cpu_period_microseconds(&self) -> i64 {
        self.cpu_period.clamp(1_000, 1_000_000)
    }

    /// Returns the `uid:gid` string for container execution.
    pub fn container_user(&self) -> String {
        if self.rootless_enabled {
            format!(
                "{}:{}",
                self.rootless_container_uid, self.rootless_container_gid
            )
        } else {
            format!("{}:{}", self.uid, self.gid)
        }
    }
}

impl From<&crate::config::Configuration> for DockerRuntimeConfig {
    fn from(cfg: &crate::config::Configuration) -> Self {
        let mut registry_auth = HashMap::new();
        for (reg, creds) in &cfg.docker.registries {
            if let Ok(b64) = creds.base64() {
                registry_auth.insert(reg.clone(), b64);
            }
        }

        let multipliers = cfg
            .docker
            .overhead
            .multipliers
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();

        Self {
            socket: (!cfg.docker.socket.trim().is_empty()).then(|| cfg.docker.socket.clone()),
            domainname: cfg.docker.domainname.clone(),
            tmpfs_size: cfg.docker.tmpfs_size,
            container_pid_limit: cfg.docker.container_pid_limit,
            cpu_period: cfg.docker.cpu_period,
            cpu_shares: cfg.docker.cpu_shares,
            cpu_burst_enabled: cfg.docker.cpu_burst.enabled,
            cpu_burst_percent: cfg.docker.cpu_burst.percent.max(0) as u64,
            userns_mode: cfg.docker.userns_mode.clone(),
            uid: cfg.system.user.uid,
            gid: cfg.system.user.gid,
            rootless_enabled: cfg.system.user.rootless.enabled,
            rootless_container_uid: cfg.system.user.rootless.container_uid,
            rootless_container_gid: cfg.system.user.rootless.container_gid,
            network: DockerNetworkConfig {
                interface: cfg.docker.network.interface.clone(),
                dns: cfg.docker.network.dns.clone(),
                name: cfg.docker.network.name.clone(),
                ispn: cfg.docker.network.ispn,
                driver: cfg.docker.network.driver.clone(),
                mode: cfg.docker.network.network_mode.clone(),
                is_internal: cfg.docker.network.is_internal,
                enable_icc: cfg.docker.network.enable_icc,
                network_mtu: cfg.docker.network.network_mtu,
                v4_subnet: cfg.docker.network.interfaces.v4.subnet.clone(),
                v4_gateway: cfg.docker.network.interfaces.v4.gateway.clone(),
                v6_subnet: cfg.docker.network.interfaces.v6.subnet.clone(),
                v6_gateway: cfg.docker.network.interfaces.v6.gateway.clone(),
            },
            overhead: OverheadConfig {
                override_limits: cfg.docker.overhead.r#override,
                default_multiplier: cfg.docker.overhead.default_multiplier,
                multipliers,
            },
            log_config: DockerLogConfig {
                log_type: cfg.docker.log_config.r#type.clone(),
                config: cfg.docker.log_config.config.clone(),
            },
            registry_auth,
        }
    }
}

/// Resource limits for a server container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Total memory in MiB.
    pub memory_limit: i64,
    /// Additional swap space in MiB (`-1` for unlimited).
    pub swap: i64,
    /// Relative block IO weight (10..=1000).
    pub io_weight: u16,
    /// CPU percentage limit relative to host (e.g. `200` = 2 cores, `0` = unlimited).
    pub cpu_limit: i64,
    /// Disk space limit in MB.
    pub disk_space: i64,
    /// CPU pinning (`cpuset_cpus`).
    #[serde(default)]
    pub threads: String,
    /// Whether the OOM killer is disabled for this container.
    #[serde(default)]
    pub oom_disabled: bool,
}

impl Limits {
    /// Converts CPU limit to Docker's legacy quota format (`-1` when unlimited).
    pub fn converted_cpu_limit(&self) -> i64 {
        if self.cpu_limit == 0 {
            -1
        } else {
            self.cpu_limit * 1000
        }
    }

    /// Returns the memory overhead multiplier for the current memory limit.
    pub fn memory_overhead_multiplier(&self, overhead: &OverheadConfig) -> f64 {
        overhead.get_multiplier(self.memory_limit)
    }

    /// Returns the hard memory limit in bytes including overhead.
    pub fn bounded_memory_limit(&self, overhead: &OverheadConfig) -> i64 {
        let mult = self.memory_overhead_multiplier(overhead);
        ((self.memory_limit as f64) * mult * 1024.0 * 1024.0).round() as i64
    }

    /// Returns total swap in bytes (memory + swap) for Docker, or `-1` if unlimited.
    pub fn converted_swap(&self, overhead: &OverheadConfig) -> i64 {
        if self.swap < 0 {
            -1
        } else {
            (self.swap * 1024 * 1024) + self.bounded_memory_limit(overhead)
        }
    }

    /// Converts these limits into Bollard's `Resources` struct.
    pub fn as_container_resources(&self, cfg: &DockerRuntimeConfig) -> Resources {
        let mut res = Resources {
            memory: Some(self.bounded_memory_limit(&cfg.overhead)),
            memory_reservation: Some(self.memory_limit * 1024 * 1024),
            memory_swap: Some(self.converted_swap(&cfg.overhead)),
            oom_kill_disable: Some(self.oom_disabled),
            pids_limit: Some(cfg.container_pid_limit),
            ..Default::default()
        };

        if blkio_weight_supported() {
            res.blkio_weight = Some(self.io_weight);
        }

        if self.cpu_limit > 0 {
            let period = cfg.cpu_period_microseconds();
            res.cpu_quota = Some(self.cpu_limit * period / 100);
            res.cpu_period = Some(period);
            res.cpu_shares = Some(cfg.cpu_shares);
        }

        if !self.threads.is_empty() {
            res.cpuset_cpus = Some(self.threads.clone());
        }

        res
    }
}

/// Checks whether the host's cgroup hierarchy supports `blkio_weight`.
fn blkio_weight_supported() -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
    #[cfg(target_os = "linux")]
    {
        if std::fs::metadata("/sys/fs/cgroup/cgroup.controllers").is_err() {
            return true;
        }
        std::fs::metadata("/sys/fs/cgroup/system.slice/io.weight").is_ok()
            || std::fs::metadata("/sys/fs/cgroup/io.weight").is_ok()
    }
}

/// Environment variables map that safely stringifies non-string JSON values from the Panel.
pub type Variables = HashMap<String, serde_json::Value>;

/// Helper to extract a variable value as a `String`, matching Go's `Variables.Get`.
pub fn get_variable_string(vars: &Variables, key: &str) -> String {
    match vars.get(key) {
        Some(val) => format_variable_value(key, val),
        None => String::new(),
    }
}

/// Formats a single JSON environment variable value to match Go's `Variables.Get`:
/// integers format as decimal, floats format with `%f` (6 decimals), booleans as `true`/`false`,
/// null/arrays/objects as `""`.
pub fn format_variable_value(key: &str, val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                format!("{f:.6}")
            } else {
                n.to_string()
            }
        }
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => String::new(),
        other => {
            tracing::warn!(key = %key, value = ?other, "failed to marshal environment variable into string");
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overhead_default_tiers_and_override() {
        let oh = OverheadConfig::default();
        assert_eq!(oh.get_multiplier(1024), 1.15);
        assert_eq!(oh.get_multiplier(2048), 1.15);
        assert_eq!(oh.get_multiplier(3072), 1.10);
        assert_eq!(oh.get_multiplier(4096), 1.10);
        assert_eq!(oh.get_multiplier(8192), 1.05);

        let mut multipliers = BTreeMap::new();
        multipliers.insert(1024, 1.25);
        multipliers.insert(4096, 1.12);
        let custom = OverheadConfig {
            override_limits: true,
            default_multiplier: 1.02,
            multipliers,
        };
        assert_eq!(custom.get_multiplier(512), 1.25);
        assert_eq!(custom.get_multiplier(2048), 1.12);
        assert_eq!(custom.get_multiplier(8192), 1.02);
    }

    #[test]
    fn limits_conversions_and_container_resources() {
        let limits = Limits {
            memory_limit: 2048,
            swap: 512,
            io_weight: 500,
            cpu_limit: 200,
            disk_space: 10240,
            threads: "0-1".to_string(),
            oom_disabled: true,
        };
        let cfg = DockerRuntimeConfig::default();

        assert_eq!(limits.converted_cpu_limit(), 200_000);
        assert_eq!(
            limits.bounded_memory_limit(&cfg.overhead),
            (2048.0_f64 * 1.15 * 1024.0 * 1024.0).round() as i64
        );
        assert_eq!(
            limits.converted_swap(&cfg.overhead),
            (512 * 1024 * 1024) + limits.bounded_memory_limit(&cfg.overhead)
        );

        let res = limits.as_container_resources(&cfg);
        assert_eq!(res.cpu_quota, Some(200_000));
        assert_eq!(res.cpu_period, Some(100_000));
        assert_eq!(res.cpu_shares, Some(0));
        assert_eq!(res.cpuset_cpus.as_deref(), Some("0-1"));
        assert_eq!(res.oom_kill_disable, Some(true));
        assert_eq!(res.pids_limit, Some(512));

        let unlimited = Limits {
            cpu_limit: 0,
            swap: -1,
            ..Default::default()
        };
        assert_eq!(unlimited.converted_cpu_limit(), -1);
        assert_eq!(unlimited.converted_swap(&cfg.overhead), -1);
        let unlimited_res = unlimited.as_container_resources(&cfg);
        assert_eq!(unlimited_res.cpu_quota, None);
        assert_eq!(unlimited_res.cpu_period, None);
        assert_eq!(unlimited_res.cpuset_cpus, None);
    }

    #[test]
    fn variable_stringification_handles_panel_types() {
        let mut vars = Variables::new();
        vars.insert("STR".to_string(), serde_json::json!("hello"));
        vars.insert("INT".to_string(), serde_json::json!(25565));
        vars.insert("FLOAT".to_string(), serde_json::json!(1.5));
        vars.insert("BOOL".to_string(), serde_json::json!(true));
        vars.insert("NULL".to_string(), serde_json::Value::Null);
        vars.insert("OBJ".to_string(), serde_json::json!({"a": 1}));
        vars.insert("ARR".to_string(), serde_json::json!([1, 2]));

        assert_eq!(get_variable_string(&vars, "STR"), "hello");
        assert_eq!(get_variable_string(&vars, "INT"), "25565");
        assert_eq!(get_variable_string(&vars, "FLOAT"), "1.500000");
        assert_eq!(get_variable_string(&vars, "BOOL"), "true");
        assert_eq!(get_variable_string(&vars, "NULL"), "");
        assert_eq!(get_variable_string(&vars, "OBJ"), "");
        assert_eq!(get_variable_string(&vars, "ARR"), "");
        assert_eq!(get_variable_string(&vars, "MISSING"), "");
    }
}
