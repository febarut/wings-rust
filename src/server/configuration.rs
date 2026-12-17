//! Server configuration and process configuration structs (matching Go `configuration.go`).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EggConfiguration {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub file_denylist: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigurationMeta {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllocationMapping {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Allocations {
    #[serde(default)]
    pub force_outgoing_ip: bool,
    #[serde(default, rename = "default")]
    pub default_mapping: AllocationMapping,
    #[serde(default)]
    pub mappings: HashMap<String, Vec<u16>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerLimits {
    #[serde(default)]
    pub memory_limit: i64,
    #[serde(default)]
    pub swap: i64,
    #[serde(default)]
    pub io_weight: u16,
    #[serde(default)]
    pub cpu_limit: i64,
    #[serde(default)]
    pub disk_space: i64,
    #[serde(default, deserialize_with = "deserialize_threads")]
    pub threads: String,
    #[serde(default)]
    pub oom_disabled: bool,
}

fn deserialize_threads<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Mount {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerConfig {
    #[serde(default)]
    pub image: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfiguration {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub meta: ConfigurationMeta,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub invocation: String,
    #[serde(default)]
    pub skip_egg_scripts: bool,
    #[serde(default)]
    pub environment: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub labels: Option<HashMap<String, String>>,
    #[serde(default)]
    pub allocations: Allocations,
    #[serde(default)]
    pub build: ServerLimits,
    #[serde(default = "default_crash_detection")]
    pub crash_detection_enabled: bool,
    #[serde(skip)]
    pub crash_detection_override: Option<bool>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub egg: EggConfiguration,
    #[serde(default)]
    pub container: ContainerConfig,
}

fn default_crash_detection() -> bool {
    true
}

impl Default for ServerConfiguration {
    fn default() -> Self {
        Self {
            uuid: String::new(),
            meta: ConfigurationMeta::default(),
            suspended: false,
            invocation: String::new(),
            skip_egg_scripts: false,
            environment: HashMap::new(),
            labels: None,
            allocations: Allocations::default(),
            build: ServerLimits::default(),
            crash_detection_enabled: true,
            crash_detection_override: None,
            mounts: Vec::new(),
            egg: EggConfiguration::default(),
            container: ContainerConfig::default(),
        }
    }
}

impl ServerConfiguration {
    /// Deserializes a `ServerConfiguration` from Panel JSON, seeding `crash_detection_enabled`
    /// from `global_crash_detection_enabled` when the field is absent (matching Go `server/server.go:228-233`).
    pub fn from_json_with_crash_default(
        value: serde_json::Value,
        global_crash_detection_enabled: bool,
    ) -> Result<Self, serde_json::Error> {
        let explicit = value
            .as_object()
            .and_then(|obj| obj.get("crash_detection_enabled"))
            .and_then(|v| v.as_bool());
        let mut cfg: Self = serde_json::from_value(value)?;
        cfg.crash_detection_override = explicit;
        cfg.crash_detection_enabled = explicit.unwrap_or(global_crash_detection_enabled);
        Ok(cfg)
    }

    /// Returns the disk space limit in bytes (`build.disk_space` MiB * 1024 * 1024).
    pub fn disk_space_bytes(&self) -> i64 {
        self.build.disk_space.saturating_mul(1024 * 1024)
    }

    pub fn memory_limit(&self) -> i64 {
        self.build.memory_limit
    }

    /// Builds the environment variable list (`KEY=VALUE`) for the server container.
    pub fn environment_variables(&self, timezone: &str) -> Vec<String> {
        let mut out = vec![
            format!("TZ={timezone}"),
            format!("STARTUP={}", self.invocation),
            format!("SERVER_MEMORY={}", self.build.memory_limit),
            format!("SERVER_IP={}", self.allocations.default_mapping.ip),
            format!("SERVER_PORT={}", self.allocations.default_mapping.port),
        ];

        for (k, v) in &self.environment {
            let upper = k.to_uppercase();
            let prefix = format!("{upper}=");
            if out.iter().any(|existing| existing.starts_with(&prefix)) {
                continue;
            }
            let val_str = crate::environment::format_variable_value(k, v);
            out.push(format!("{upper}={val_str}"));
        }

        out
    }
}

fn deserialize_done_matchers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<crate::panel::OutputLineMatcher>, D::Error> {
    let items = Option::<Vec<Option<crate::panel::OutputLineMatcher>>>::deserialize(d)?;
    Ok(items.unwrap_or_default().into_iter().flatten().collect())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupConfiguration {
    #[serde(default, deserialize_with = "deserialize_done_matchers")]
    pub done: Vec<crate::panel::OutputLineMatcher>,
    #[serde(default)]
    pub user_interaction: Vec<String>,
    #[serde(default)]
    pub strip_ansi: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StopConfiguration {
    #[serde(default, rename = "type")]
    pub stop_type: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessConfiguration {
    #[serde(default)]
    pub startup: StartupConfiguration,
    #[serde(default)]
    pub stop: StopConfiguration,
    #[serde(default)]
    pub configs: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationResponse {
    pub settings: ServerConfiguration,
    pub process_configuration: Option<ProcessConfiguration>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_configuration_filters_null_done_matchers() {
        let json = serde_json::json!({
            "done": ["Server started", null, "regex:Done \\(", null],
            "user_interaction": [],
            "strip_ansi": true
        });
        let cfg: StartupConfiguration = serde_json::from_value(json).expect("valid startup cfg");
        assert_eq!(cfg.done.len(), 2);
        assert_eq!(cfg.done[0].as_str(), "Server started");
        assert_eq!(cfg.done[1].as_str(), "regex:Done \\(");

        let null_done: StartupConfiguration =
            serde_json::from_value(serde_json::json!({ "done": null })).expect("null done");
        assert!(null_done.done.is_empty());
    }

    #[test]
    fn environment_variables_format_floats_and_ignore_non_primitives() {
        let mut cfg = ServerConfiguration::default();
        cfg.environment
            .insert("float_var".to_string(), serde_json::json!(2.25));
        cfg.environment
            .insert("int_var".to_string(), serde_json::json!(42));
        cfg.environment
            .insert("bool_var".to_string(), serde_json::json!(true));
        cfg.environment
            .insert("obj_var".to_string(), serde_json::json!({"nested": 1}));
        cfg.environment
            .insert("arr_var".to_string(), serde_json::json!([1, 2]));
        cfg.environment
            .insert("null_var".to_string(), serde_json::Value::Null);

        let envs = cfg.environment_variables("UTC");
        assert!(envs.contains(&"FLOAT_VAR=2.250000".to_string()));
        assert!(envs.contains(&"INT_VAR=42".to_string()));
        assert!(envs.contains(&"BOOL_VAR=true".to_string()));
        assert!(envs.contains(&"OBJ_VAR=".to_string()));
        assert!(envs.contains(&"ARR_VAR=".to_string()));
        assert!(envs.contains(&"NULL_VAR=".to_string()));
    }

    #[test]
    fn from_json_with_crash_default_seeds_from_global_when_absent() {
        let absent = serde_json::json!({ "uuid": "abc" });
        let cfg_off = ServerConfiguration::from_json_with_crash_default(absent.clone(), false).unwrap();
        assert!(!cfg_off.crash_detection_enabled);
        assert_eq!(cfg_off.crash_detection_override, None);

        let explicit_true = serde_json::json!({ "uuid": "abc", "crash_detection_enabled": true });
        let cfg_override = ServerConfiguration::from_json_with_crash_default(explicit_true, false).unwrap();
        assert!(cfg_override.crash_detection_enabled);
        assert_eq!(cfg_override.crash_detection_override, Some(true));
    }
}
