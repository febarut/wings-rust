//! Container runtime abstraction and Docker environment implementation.

pub mod allocations;
pub mod config;
pub mod docker;
pub mod settings;
pub mod stats;

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::system::WingsError;

pub use allocations::{Allocations, DefaultMapping};
pub use config::{EnvironmentConfiguration, Settings};
pub use docker::{
    DockerEnvironment, DockerMetadata, apply_cpu_burst, clear_cpu_burst, cpu_burst_microseconds,
    set_cpu_burst,
};
pub use settings::{
    DockerLogConfig, DockerNetworkConfig, DockerRuntimeConfig, Limits, Mount, OverheadConfig,
    Variables, format_variable_value, get_variable_string,
};
pub use stats::{NetworkStats, Stats};

/// Lifecycle state of a server process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum ProcessState {
    Offline = 0,
    Starting = 1,
    Running = 2,
    Stopping = 3,
}

impl Default for ProcessState {
    fn default() -> Self {
        Self::Offline
    }
}

impl ProcessState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Offline,
            1 => Self::Starting,
            2 => Self::Running,
            3 => Self::Stopping,
            _ => Self::Offline,
        }
    }
}

impl fmt::Display for ProcessState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProcessState {
    type Err = WingsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "offline" => Ok(Self::Offline),
            "starting" => Ok(Self::Starting),
            "running" => Ok(Self::Running),
            "stopping" => Ok(Self::Stopping),
            other => Err(WingsError::Environment(format!(
                "invalid process state: {other}"
            ))),
        }
    }
}

/// Events emitted by a `ProcessEnvironment`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EnvironmentEvent {
    StateChange(ProcessState),
    Resources(Stats),
    DockerImagePullStarted,
    DockerImagePullStatus(String),
    DockerImagePullCompleted,
}

/// Broadcast event bus for environment lifecycle, stats, and image pull events.
#[derive(Clone, Debug)]
pub struct EnvironmentEventBus {
    tx: broadcast::Sender<EnvironmentEvent>,
}

impl Default for EnvironmentEventBus {
    fn default() -> Self {
        Self::new(128)
    }
}

impl EnvironmentEventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }

    pub fn publish(&self, event: EnvironmentEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EnvironmentEvent> {
        self.tx.subscribe()
    }
}

/// Callback invoked for each console output line from the container.
pub type LogCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// How a server process should be stopped gracefully.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum ProcessStopConfiguration {
    Command(String),
    Signal(String),
    #[default]
    #[serde(other)]
    None,
}

/// Abstract process environment interface implemented by container/process drivers.
#[async_trait]
pub trait ProcessEnvironment: Send + Sync {
    /// Returns the name of the environment driver (e.g. `"docker"`).
    fn env_type(&self) -> &str;

    /// Returns the environment configuration.
    fn config(&self) -> &EnvironmentConfiguration;

    fn update_metadata(&self, metadata: DockerMetadata);

    /// Returns the event bus for subscribing to state, resource, and pull events.
    fn events(&self) -> &EnvironmentEventBus;

    /// Determines whether the underlying container/instance exists.
    async fn exists(&self) -> Result<bool, WingsError>;

    /// Determines whether the server process is currently running.
    async fn is_running(&self) -> Result<bool, WingsError>;

    /// Performs an in-place update of container resource limits without stopping it.
    async fn in_situ_update(&self) -> Result<(), WingsError>;

    /// Runs pre-start setup (recreating container if needed).
    async fn on_before_start(&self) -> Result<(), WingsError>;

    /// Starts the server environment and attaches to its console.
    async fn start(&self) -> Result<(), WingsError>;

    /// Requests a graceful stop of the server process.
    async fn stop(&self) -> Result<(), WingsError>;

    /// Waits up to `duration` for the process to stop, optionally terminating it with SIGKILL.
    async fn wait_for_stop(&self, duration: Duration, terminate: bool) -> Result<(), WingsError>;

    /// Forcefully terminates the running process with the given signal.
    async fn terminate(&self, signal: &str) -> Result<(), WingsError>;

    /// Destroys the container/environment.
    async fn destroy(&self) -> Result<(), WingsError>;

    /// Returns `(exit_code, oom_killed)` for the container.
    async fn exit_state(&self) -> Result<(u32, bool), WingsError>;

    /// Creates the container/environment if it does not already exist.
    async fn create(&self) -> Result<(), WingsError>;

    /// Attaches to the container's stdin/stdout/stderr and begins log & stats streaming.
    async fn attach(&self) -> Result<(), WingsError>;

    /// Sends a command line to the running process's stdin.
    async fn send_command(&self, cmd: &str) -> Result<(), WingsError>;

    /// Reads the trailing `lines` from the container log.
    async fn read_log(&self, lines: usize) -> Result<Vec<String>, WingsError>;

    /// Returns the current tracked process state.
    fn state(&self) -> ProcessState;

    /// Updates the tracked process state and emits a `StateChange` event if it changed.
    fn set_state(&self, state: ProcessState);

    /// Atomically transitions from `expected` to `new_state`, emitting `StateChange` only on success.
    fn set_state_if(&self, expected: ProcessState, new_state: ProcessState) -> bool {
        if self.state() == expected {
            self.set_state(new_state);
            true
        } else {
            false
        }
    }

    /// Returns the container uptime in milliseconds (`0` if not running).
    async fn uptime(&self) -> Result<i64, WingsError>;

    /// Registers the callback invoked with each line of console output.
    fn set_log_callback(&self, cb: Option<LogCallback>);
}
