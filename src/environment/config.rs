//! Thread-safe environment configuration container.

use std::collections::HashMap;
use std::sync::RwLock;

use super::allocations::Allocations;
use super::settings::{Limits, Mount};

/// Settings snapshot for an environment.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub mounts: Vec<Mount>,
    pub allocations: Allocations,
    pub limits: Limits,
    pub labels: HashMap<String, String>,
}

/// Thread-safe configuration shared between the server and its container environment.
#[derive(Debug, Default)]
pub struct EnvironmentConfiguration {
    inner: RwLock<InnerConfig>,
}

#[derive(Debug, Default)]
struct InnerConfig {
    environment_variables: Vec<String>,
    settings: Settings,
}

impl EnvironmentConfiguration {
    /// Creates a new `EnvironmentConfiguration` with the given settings and environment variables.
    pub fn new(settings: Settings, environment_variables: Vec<String>) -> Self {
        Self {
            inner: RwLock::new(InnerConfig {
                environment_variables,
                settings,
            }),
        }
    }

    /// Replaces the current settings snapshot.
    pub fn set_settings(&self, settings: Settings) {
        let mut guard = self.inner.write().expect("config lock poisoned");
        guard.settings = settings;
    }

    /// Replaces the environment variables list.
    pub fn set_environment_variables(&self, env_vars: Vec<String>) {
        let mut guard = self.inner.write().expect("config lock poisoned");
        guard.environment_variables = env_vars;
    }

    /// Returns a clone of the current resource limits.
    pub fn limits(&self) -> Limits {
        let guard = self.inner.read().expect("config lock poisoned");
        guard.settings.limits.clone()
    }

    /// Returns a clone of the current allocations.
    pub fn allocations(&self) -> Allocations {
        let guard = self.inner.read().expect("config lock poisoned");
        guard.settings.allocations.clone()
    }

    /// Returns a clone of the configured mounts.
    pub fn mounts(&self) -> Vec<Mount> {
        let guard = self.inner.read().expect("config lock poisoned");
        guard.settings.mounts.clone()
    }

    /// Returns a clone of the container labels.
    pub fn labels(&self) -> HashMap<String, String> {
        let guard = self.inner.read().expect("config lock poisoned");
        guard.settings.labels.clone()
    }

    /// Returns a clone of the environment variables (`KEY=VALUE`).
    pub fn environment_variables(&self) -> Vec<String> {
        let guard = self.inner.read().expect("config lock poisoned");
        guard.environment_variables.clone()
    }
}
