//! Server instance lifecycle, power orchestration, crash recovery, and ServerManager.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::RwLock as AsyncRwLock;
use tokio_util::sync::CancellationToken;

use crate::environment::ProcessState;
use crate::events::{EventBus, ServerEvent};
use crate::server::configuration::{ProcessConfiguration, ServerConfiguration};
use crate::server::console::{
    format_daemon_console_output, format_daemon_console_output_from_config, strip_ansi,
    ConsoleRingBuffer, ConsoleThrottle,
};
use crate::server::crash::{CrashDecision, CrashDetectionConfig, CrashHandler, ExitState};
use crate::server::errors::ServerError;
use crate::server::filesystem::Filesystem;
use crate::server::power::{PowerAction, PowerLock};
use crate::server::resources::{EnvironmentStats, ResourceUsage, ResourceUsageSnapshot};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type BeforeStartHook = Arc<dyn Fn() -> BoxFuture<'static, Result<(), ServerError>> + Send + Sync>;
pub type WsCanceller = Arc<dyn Fn(&str) + Send + Sync>;

/// Minimal trait abstracting container runtime operations for `Server` power & crash lifecycle.
/// Allows both `DockerEnvironment` and unit-test mocks to drive `Server`.
pub trait ServerEnvironment: Send + Sync {
    fn start(&self) -> BoxFuture<'_, Result<(), ServerError>>;
    fn stop(&self, wait: Duration, terminate_on_timeout: bool) -> BoxFuture<'_, Result<(), ServerError>>;
    fn terminate(&self) -> BoxFuture<'_, Result<(), ServerError>>;
}

/// Represents a managed game server instance.
pub struct Server {
    cfg: RwLock<ServerConfiguration>,
    proc_cfg: RwLock<Option<ProcessConfiguration>>,
    fs: Arc<Filesystem>,
    events: EventBus,
    console_buffer: ConsoleRingBuffer,
    throttler: OnceLock<ConsoleThrottle>,
    crasher: CrashHandler,
    resources: ResourceUsage,
    power_lock: PowerLock,

    state_mu: Mutex<()>,
    installing: AtomicBool,
    transferring: AtomicBool,
    restoring: AtomicBool,
    cleaned_up: AtomicBool,
    ctx_token: CancellationToken,
    sftp_cancel: RwLock<CancellationToken>,
    ws_canceller: RwLock<Option<WsCanceller>>,
    before_start_hook: RwLock<Option<BeforeStartHook>>,
}

impl Server {
    pub fn new(
        mut cfg: ServerConfiguration,
        data_root: impl AsRef<Path>,
        events: EventBus,
    ) -> Result<Self, ServerError> {
        // Seed crash_detection_enabled from global config when not explicitly overridden by Panel.
        if cfg.crash_detection_override.is_none() {
            if let Some(global) = crate::config::get_global() {
                cfg.crash_detection_enabled = global.system.crash_detection.enabled;
            }
        }

        let disk_bytes = cfg.disk_space_bytes();
        let denylist = cfg.egg.file_denylist.clone();
        let fs = Filesystem::new(data_root, disk_bytes, &denylist)?;

        let ring_clone = ConsoleRingBuffer::default();

        Ok(Self {
            cfg: RwLock::new(cfg),
            proc_cfg: RwLock::new(None),
            fs: Arc::new(fs),
            events,
            console_buffer: ring_clone,
            throttler: OnceLock::new(),
            crasher: CrashHandler::new(),
            resources: ResourceUsage::new(),
            power_lock: PowerLock::new(),
            state_mu: Mutex::new(()),
            installing: AtomicBool::new(false),
            transferring: AtomicBool::new(false),
            restoring: AtomicBool::new(false),
            cleaned_up: AtomicBool::new(false),
            ctx_token: CancellationToken::new(),
            sftp_cancel: RwLock::new(CancellationToken::new()),
            ws_canceller: RwLock::new(None),
            before_start_hook: RwLock::new(None),
        })
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.ctx_token.clone()
    }

    pub fn set_ws_canceller(&self, f: WsCanceller) {
        *self.ws_canceller.write().expect("ws_canceller lock poisoned") = Some(f);
    }

    pub fn cancel_ws_sessions(&self) {
        let cb = self
            .ws_canceller
            .read()
            .expect("ws_canceller lock poisoned")
            .clone();
        if let Some(f) = cb {
            f(&self.id());
        }
    }

    pub fn set_before_start_hook(&self, hook: BeforeStartHook) {
        *self
            .before_start_hook
            .write()
            .expect("before_start_hook lock poisoned") = Some(hook);
    }

    fn before_start_hook(&self) -> Option<BeforeStartHook> {
        self.before_start_hook
            .read()
            .expect("before_start_hook lock poisoned")
            .clone()
    }

    pub fn id(&self) -> String {
        self.cfg.read().expect("cfg lock poisoned").uuid.clone()
    }

    pub fn config_snapshot(&self) -> ServerConfiguration {
        self.cfg.read().expect("cfg lock poisoned").clone()
    }

    pub fn update_config(&self, mut cfg: ServerConfiguration, proc_cfg: Option<ProcessConfiguration>) {
        if cfg.crash_detection_override.is_none() {
            if let Some(global) = crate::config::get_global() {
                cfg.crash_detection_enabled = global.system.crash_detection.enabled;
            }
        }
        let suspended = cfg.suspended;
        self.fs.set_disk_limit(cfg.disk_space_bytes());
        self.fs.set_denylist(&cfg.egg.file_denylist);
        *self.cfg.write().expect("cfg lock poisoned") = cfg;
        if let Some(pc) = proc_cfg {
            *self.proc_cfg.write().expect("proc_cfg lock poisoned") = Some(pc);
        }
        if suspended {
            self.cancel_ws_sessions();
            self.cancel_sftp_sessions();
        }
    }

    pub fn set_suspended(&self, suspended: bool) {
        self.cfg.write().expect("cfg lock poisoned").suspended = suspended;
        if suspended {
            self.cancel_ws_sessions();
            self.cancel_sftp_sessions();
        }
    }

    pub fn process_configuration(&self) -> Option<ProcessConfiguration> {
        self.proc_cfg.read().expect("proc_cfg lock poisoned").clone()
    }

    pub fn set_process_configuration(&self, proc_cfg: ProcessConfiguration) {
        *self.proc_cfg.write().expect("proc_cfg lock poisoned") = Some(proc_cfg);
    }

    pub fn filesystem(&self) -> &Arc<Filesystem> {
        &self.fs
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn console_buffer(&self) -> &ConsoleRingBuffer {
        &self.console_buffer
    }

    pub fn throttler(&self) -> &ConsoleThrottle {
        self.throttler.get_or_init(|| {
            let throttles = crate::config::get_global()
                .map(|cfg| cfg.throttles)
                .unwrap_or_default();
            let throttler = ConsoleThrottle::new(
                if throttles.enabled { throttles.lines } else { 0 },
                Duration::from_millis(throttles.line_reset_interval),
            );
            let events_clone = self.events.clone();
            let ring_for_strike = self.console_buffer.clone();
            throttler.set_strike(move || {
                let msg = format_daemon_console_output_from_config(
                    "Server is outputting console data too quickly -- throttling...",
                );
                ring_for_strike.push_line(&msg);
                events_clone.publish_console(msg);
            });
            throttler
        })
    }

    pub fn crash_handler(&self) -> &CrashHandler {
        &self.crasher
    }

    pub fn state(&self) -> ProcessState {
        self.resources.state()
    }

    pub fn set_state(&self, state: ProcessState) {
        let prev = self.resources.state();
        if prev != state {
            if state == ProcessState::Starting {
                self.throttler().reset();
            }
            self.resources.set_state(state);
            let state_str = state.as_str().to_string();
            self.events.publish(ServerEvent::Status(state_str));
            if state == ProcessState::Offline {
                self.resources.reset();
                let snap = self.proc_usage();
                if let Ok(json) = serde_json::to_string(&snap) {
                    self.events.publish(ServerEvent::Stats(json));
                }
            }
        }
    }

    /// Atomically transitions tracked server state from `expected` to `state`,
    /// emitting `Status` (and zeroed `Stats` when transitioning to `Offline`) on success.
    pub fn set_state_if(&self, expected: ProcessState, state: ProcessState) -> bool {
        if expected == state {
            return self.state() == state;
        }
        if !self.resources.set_state_if(expected, state) {
            return false;
        }
        if state == ProcessState::Starting {
            self.throttler().reset();
        }
        self.events
            .publish(ServerEvent::Status(state.as_str().to_string()));
        if state == ProcessState::Offline {
            self.resources.reset();
            let snap = self.proc_usage();
            if let Ok(json) = serde_json::to_string(&snap) {
                self.events.publish(ServerEvent::Stats(json));
            }
        }
        true
    }

    pub fn update_stats(&self, stats: EnvironmentStats) {
        self.resources.update_stats(stats);
        let snap = self.proc_usage();
        if let Ok(json) = serde_json::to_string(&snap) {
            self.events.publish(ServerEvent::Stats(json));
        }
    }

    pub fn proc_usage(&self) -> ResourceUsageSnapshot {
        self.resources.snapshot(self.fs.cached_usage())
    }

    pub fn is_suspended(&self) -> bool {
        self.cfg.read().expect("cfg lock poisoned").suspended
    }

    pub fn is_installing(&self) -> bool {
        self.installing.load(Ordering::Acquire)
    }

    pub fn is_transferring(&self) -> bool {
        self.transferring.load(Ordering::Acquire)
    }

    pub fn is_restoring(&self) -> bool {
        self.restoring.load(Ordering::Acquire)
    }

    pub fn executing_power_action(&self) -> bool {
        self.power_lock.is_locked()
    }

    pub fn is_in_protected_state(&self) -> bool {
        self.is_installing() || self.is_transferring() || self.is_restoring()
    }

    pub fn protected_state_error(&self) -> ServerError {
        if self.is_restoring() {
            ServerError::IsRestoring
        } else if self.is_transferring() {
            ServerError::IsTransferring
        } else {
            ServerError::IsInstalling
        }
    }

    pub fn sftp_cancellation_token(&self) -> CancellationToken {
        self.sftp_cancel.read().expect("sftp_cancel lock poisoned").clone()
    }

    fn cancel_sftp_sessions(&self) {
        let mut guard = self.sftp_cancel.write().expect("sftp_cancel lock poisoned");
        guard.cancel();
        *guard = CancellationToken::new();
    }

    pub fn set_installing(&self, state: bool) {
        let _g = self.state_mu.lock().expect("state_mu poisoned");
        self.installing.store(state, Ordering::Release);
        if state {
            self.cancel_sftp_sessions();
        }
    }

    pub fn start_installing(&self) -> bool {
        let _g = self.state_mu.lock().expect("state_mu poisoned");
        if self.is_in_protected_state() {
            return false;
        }
        self.installing.store(true, Ordering::Release);
        self.cancel_sftp_sessions();
        true
    }

    pub fn start_transferring(&self) -> bool {
        let _guard = self.state_mu.lock().expect("state_mu poisoned");
        if self.is_in_protected_state() { return false; }
        self.transferring.store(true, Ordering::Release);
        self.cancel_sftp_sessions();
        true
    }

    pub fn set_transferring(&self, state: bool) {
        let _g = self.state_mu.lock().expect("state_mu poisoned");
        self.transferring.store(state, Ordering::Release);
        if state {
            self.cancel_sftp_sessions();
        }
    }

    pub fn start_restoring(&self) -> bool {
        let _guard = self.state_mu.lock().expect("state_mu poisoned");
        if self.is_in_protected_state() { return false; }
        self.restoring.store(true, Ordering::Release);
        self.cancel_sftp_sessions();
        true
    }

    pub fn set_restoring(&self, state: bool) {
        let _g = self.state_mu.lock().expect("state_mu poisoned");
        self.restoring.store(state, Ordering::Release);
        if state {
            self.cancel_sftp_sessions();
        }
    }

    pub fn publish_daemon_console_output(&self, app_name: &str, msg: &str) {
        let formatted = if app_name.is_empty() {
            format_daemon_console_output_from_config(msg)
        } else {
            format_daemon_console_output(app_name, msg)
        };
        self.console_buffer.push_line(&formatted);
        self.events.publish_console(formatted);
    }

    /// Publishes a daemon console line using the globally configured `app_name`.
    pub fn publish_daemon_output(&self, msg: &str) {
        let formatted = format_daemon_console_output_from_config(msg);
        self.console_buffer.push_line(&formatted);
        self.events.publish_console(formatted);
    }

    /// Processes raw console output from the server container:
    /// 1. Detects startup completion lines while `Starting` (even if throttled) using atomic CAS.
    /// 2. Appends to the console ring-buffer.
    /// 3. Publishes to dedicated `LogSink` on `EventBus` unless throttled.
    pub fn on_console_output(&self, data: &[u8]) {
        let state = self.state();
        if state == ProcessState::Starting {
            let proc_cfg = self.proc_cfg.read().expect("proc_cfg lock poisoned").clone();
            if let Some(pc) = proc_cfg {
                let raw_text = String::from_utf8_lossy(data);
                let check_text = if pc.startup.strip_ansi {
                    strip_ansi(&raw_text)
                } else {
                    raw_text.into_owned()
                };
                for matcher in &pc.startup.done {
                    if !matcher.as_str().is_empty() && matcher.matches(&check_text) {
                        self.set_state_if(ProcessState::Starting, ProcessState::Running);
                        break;
                    }
                }
            }
        }

        let line = String::from_utf8_lossy(data).to_string();
        self.console_buffer.push_chunk(data);

        if self.throttler().allow_bytes(data.len()) {
            self.events.publish_console(line);
        }
    }

    /// Executes a power action under the exclusive `PowerLock` (matching Go `power.go`),
    /// running the registered `before_start_hook` (if any) inside the lock before starting.
    pub async fn handle_power_action(
        &self,
        action: PowerAction,
        wait_secs: Option<u64>,
        env: &dyn ServerEnvironment,
    ) -> Result<(), ServerError> {
        let hook = self.before_start_hook();
        self.handle_power_action_with_env_and_preflight(
            action,
            wait_secs.unwrap_or(0),
            env,
            move || async move {
                if let Some(h) = hook {
                    h().await
                } else {
                    Ok(())
                }
            },
        )
        .await
    }

    /// Acquires `PowerLock` FIRST, stops the container on `Restart` FIRST, and then runs
    /// `on_before_start` INSIDE the exclusive lock before starting.
    pub async fn handle_power_action_with_preflight<F, Fut>(
        &self,
        action: PowerAction,
        wait_seconds: u64,
        env: &dyn ServerEnvironment,
        on_before_start: F,
    ) -> Result<(), ServerError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), ServerError>>,
    {
        self.handle_power_action_with_env_and_preflight(action, wait_seconds, env, on_before_start)
            .await
    }

    async fn handle_power_action_with_env_and_preflight<F, Fut>(
        &self,
        action: PowerAction,
        wait_seconds: u64,
        env: &dyn ServerEnvironment,
        on_before_start: F,
    ) -> Result<(), ServerError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), ServerError>>,
    {
        if self.is_in_protected_state() {
            return Err(self.protected_state_error());
        }

        let _guard = if action != PowerAction::Kill {
            if wait_seconds > 0 {
                Some(
                    self.power_lock
                        .try_acquire_timeout(Duration::from_secs(wait_seconds))
                        .await?,
                )
            } else {
                Some(self.power_lock.try_acquire_immediate()?)
            }
        } else {
            match self.power_lock.try_acquire_immediate() {
                Ok(g) => Some(g),
                Err(ServerError::LockerDestroyed) => return Err(ServerError::LockerDestroyed),
                Err(_) => None,
            }
        };

        match action {
            PowerAction::Start => {
                if self.state() != ProcessState::Offline {
                    return Err(ServerError::IsRunning);
                }
                on_before_start().await?;
                self.preflight_before_start()?;
                self.set_state(ProcessState::Starting);
                if let Err(err) = env.start().await {
                    if self.state() != ProcessState::Offline {
                        self.set_state(ProcessState::Stopping);
                        self.set_state(ProcessState::Offline);
                    }
                    return Err(err);
                }
                Ok(())
            }
            PowerAction::Stop => {
                if self.state() != ProcessState::Offline {
                    self.set_state(ProcessState::Stopping);
                }
                let res = env.stop(Duration::from_secs(600), true).await;
                if res.is_ok() {
                    self.set_state(ProcessState::Offline);
                }
                res
            }
            PowerAction::Restart => {
                if self.state() != ProcessState::Offline {
                    self.set_state(ProcessState::Stopping);
                }
                // Always invoke env.stop even if tracked state is Offline (matching Go power.go:141-158).
                env.stop(Duration::from_secs(600), true).await?;
                self.set_state(ProcessState::Offline);

                on_before_start().await?;
                self.preflight_before_start()?;
                self.set_state(ProcessState::Starting);
                if let Err(err) = env.start().await {
                    if self.state() != ProcessState::Offline {
                        self.set_state(ProcessState::Stopping);
                        self.set_state(ProcessState::Offline);
                    }
                    return Err(err);
                }
                Ok(())
            }
            PowerAction::Kill => {
                if self.state() != ProcessState::Offline {
                    self.set_state(ProcessState::Stopping);
                }
                let res = env.terminate().await;
                if res.is_ok() {
                    self.set_state(ProcessState::Offline);
                }
                res
            }
        }
    }

    fn preflight_before_start(&self) -> Result<(), ServerError> {
        if self.is_suspended() {
            return Err(ServerError::Suspended);
        }
        let disk_limit = self.config_snapshot().disk_space_bytes();
        if disk_limit <= 0 {
            // Trigger background disk usage warmup even for unlimited-disk servers (matching Go power.go:191-192).
            let fs = Arc::clone(&self.fs);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = fs.disk_usage(true);
                });
            } else {
                let _ = self.fs.disk_usage(true);
            }
        } else {
            self.fs.has_space_err(false)?;
        }
        Ok(())
    }

    /// Evaluates a suspected crash and automatically restarts the server if appropriate
    /// (invoking the registered `before_start_hook` inside `PowerLock`).
    pub async fn handle_crash(
        &self,
        exit_state: ExitState,
        global_cfg: CrashDetectionConfig,
        env: &dyn ServerEnvironment,
    ) -> Result<CrashDecision, ServerError> {
        let scfg = self.config_snapshot();
        let effective_enabled = scfg.crash_detection_override.unwrap_or(scfg.crash_detection_enabled);
        let decision = self.crasher.evaluate_with_override(
            self.state(),
            scfg.crash_detection_override.or(Some(scfg.crash_detection_enabled)),
            exit_state,
            global_cfg,
            Instant::now(),
        );

        match decision {
            CrashDecision::DisabledOrNotOffline => {
                if !effective_enabled {
                    self.publish_daemon_output(
                        "Aborting automatic restart, crash detection is disabled for this instance.",
                    );
                }
                Ok(decision)
            }
            CrashDecision::CleanExitIgnored => Ok(decision),
            CrashDecision::TooFrequent { timeout_secs } => {
                self.publish_daemon_output(
                    "---------- Detected server process in a crashed state! ----------",
                );
                self.publish_daemon_output(&format!("Exit code: {}", exit_state.exit_code));
                self.publish_daemon_output(&format!("Out of memory: {}", exit_state.oom_killed));
                self.publish_daemon_output(&format!(
                    "Aborting automatic restart, last crash occurred less than {timeout_secs} seconds ago."
                ));
                Err(ServerError::CrashTooFrequent)
            }
            CrashDecision::Restart => {
                self.publish_daemon_output(
                    "---------- Detected server process in a crashed state! ----------",
                );
                self.publish_daemon_output(&format!("Exit code: {}", exit_state.exit_code));
                self.publish_daemon_output(&format!("Out of memory: {}", exit_state.oom_killed));
                self.handle_power_action(PowerAction::Start, None, env).await?;
                Ok(CrashDecision::Restart)
            }
        }
    }

    /// Idempotently cancels server contexts, WebSocket & SFTP sessions, and destroys `PowerLock`.
    pub fn cleanup_for_destroy(&self) {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return;
        }
        self.ctx_token.cancel();
        self.power_lock.destroy();
        self.cancel_ws_sessions();
        self.cancel_sftp_sessions();
        self.events.publish(ServerEvent::Deleted(self.id()));
    }
}

#[derive(Debug, Clone)]
pub struct ServerRecord {
    pub uuid: String,
    pub state: ProcessState,
}

/// Thread-safe registry of managed game servers (matching Go `server/manager.go`).
#[derive(Clone)]
pub struct ServerManager {
    servers: Arc<AsyncRwLock<HashMap<String, Arc<Server>>>>,
    events: EventBus,
}

impl ServerManager {
    pub fn new(events: EventBus) -> Self {
        Self {
            servers: Arc::new(AsyncRwLock::new(HashMap::new())),
            events,
        }
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub async fn count(&self) -> usize {
        self.servers.read().await.len()
    }

    pub async fn len(&self) -> usize {
        self.count().await
    }

    pub async fn is_empty(&self) -> bool {
        self.count().await == 0
    }

    pub async fn keys(&self) -> Vec<String> {
        self.servers.read().await.keys().cloned().collect()
    }

    pub async fn all(&self) -> Vec<Arc<Server>> {
        self.servers.read().await.values().cloned().collect()
    }

    pub async fn add(&self, server: Arc<Server>) {
        let id = server.id();
        self.servers.write().await.insert(id, server);
    }

    pub async fn add_if_missing(&self, server: Arc<Server>) -> bool {
        let id = server.id();
        let mut guard = self.servers.write().await;
        if guard.contains_key(&id) {
            return false;
        }
        guard.insert(id, server);
        true
    }

    pub async fn get(&self, uuid: &str) -> Option<Arc<Server>> {
        self.servers.read().await.get(uuid).cloned()
    }

    pub async fn remove(&self, uuid: &str) -> Option<Arc<Server>> {
        let removed = self.servers.write().await.remove(uuid);
        if let Some(ref srv) = removed {
            srv.cleanup_for_destroy();
        }
        removed
    }

    pub async fn filter<F>(&self, mut pred: F) -> Vec<Arc<Server>>
    where
        F: FnMut(&Server) -> bool,
    {
        self.servers
            .read()
            .await
            .values()
            .filter(|s| pred(s))
            .cloned()
            .collect()
    }

    /// Persists current server states as compact JSON atomically with `0o600` permissions on Unix.
    pub async fn persist_states(&self, path: impl AsRef<Path>) -> Result<(), ServerError> {
        let mut states: HashMap<String, ProcessState> = HashMap::new();
        for (id, srv) in self.servers.read().await.iter() {
            states.insert(id.clone(), srv.state());
        }
        let data = serde_json::to_vec(&states)
            .map_err(|e| ServerError::Other(e.to_string()))?;
        let target = path.as_ref();
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|e| ServerError::Other(e.to_string()))?;

        let tmp_name = format!(
            ".{}.{}.tmp",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("states.json"),
            uuid::Uuid::new_v4().simple()
        );
        let tmp_path = parent.join(tmp_name);

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| ServerError::Other(e.to_string()))?;
            file.write_all(&data)
                .and_then(|_| file.sync_all())
                .map_err(|e| ServerError::Other(e.to_string()))?;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp_path, &data).map_err(|e| ServerError::Other(e.to_string()))?;
        }

        if let Err(err) = std::fs::rename(&tmp_path, target) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ServerError::Other(err.to_string()));
        }
        Ok(())
    }

    /// Reads persisted server states from `path`, filtered to currently tracked servers.
    pub async fn read_states(&self, path: impl AsRef<Path>) -> Result<HashMap<String, ProcessState>, ServerError> {
        let p: PathBuf = path.as_ref().to_path_buf();
        if !p.exists() {
            return Ok(HashMap::new());
        }
        let raw = std::fs::read_to_string(&p).map_err(|e| ServerError::Other(e.to_string()))?;
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        let parsed: HashMap<String, ProcessState> =
            serde_json::from_str(&raw).map_err(|e| ServerError::Other(e.to_string()))?;
        let guard = self.servers.read().await;
        Ok(parsed
            .into_iter()
            .filter(|(id, _)| guard.contains_key(id))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::configuration::StartupConfiguration;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;
    use uuid::Uuid;

    struct MockEnv {
        starts: AtomicUsize,
        stops: AtomicUsize,
        kills: AtomicUsize,
    }

    impl MockEnv {
        fn new() -> Self {
            Self {
                starts: AtomicUsize::new(0),
                stops: AtomicUsize::new(0),
                kills: AtomicUsize::new(0),
            }
        }
    }

    impl ServerEnvironment for MockEnv {
        fn start(&self) -> BoxFuture<'_, Result<(), ServerError>> {
            Box::pin(async {
                self.starts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn stop(&self, _wait: Duration, _terminate_on_timeout: bool) -> BoxFuture<'_, Result<(), ServerError>> {
            Box::pin(async {
                self.stops.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn terminate(&self) -> BoxFuture<'_, Result<(), ServerError>> {
            Box::pin(async {
                self.kills.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    fn make_server(tmp: &TempDir, bus: EventBus) -> Arc<Server> {
        let mut cfg = ServerConfiguration::default();
        cfg.uuid = Uuid::new_v4().hyphenated().to_string();
        let srv = Server::new(cfg, tmp.path().join(&Uuid::new_v4().to_string()), bus).unwrap();
        Arc::new(srv)
    }

    #[tokio::test]
    async fn server_lifecycle_startup_detection_and_power_actions() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(32);
        let srv = make_server(&tmp, bus);
        let env = MockEnv::new();

        srv.set_process_configuration(ProcessConfiguration {
            startup: StartupConfiguration {
                done: vec![crate::panel::OutputLineMatcher::new(r"regex:Done \(")],
                user_interaction: vec![],
                strip_ansi: true,
            },
            ..Default::default()
        });

        srv.handle_power_action(PowerAction::Start, None, &env).await.unwrap();
        assert_eq!(srv.state(), ProcessState::Starting);
        assert_eq!(env.starts.load(Ordering::SeqCst), 1);

        // Simulate ANSI-colored startup line
        srv.on_console_output(b"\x1b[32m[Server thread/INFO]: Done (1.5s)! For help, type \"help\"\n");
        assert_eq!(srv.state(), ProcessState::Running);
        assert!(!srv.console_buffer().is_empty());

        // Stop & restart
        srv.handle_power_action(PowerAction::Stop, None, &env).await.unwrap();
        assert_eq!(srv.state(), ProcessState::Offline);
        assert_eq!(env.stops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn crash_handler_restarts_once_then_blocks_too_frequent() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(32);
        let srv = make_server(&tmp, bus);
        let env = MockEnv::new();
        let global_cfg = CrashDetectionConfig {
            enabled: true,
            timeout_secs: 60,
            detect_clean_exit_as_crash: false,
        };

        let d1 = srv
            .handle_crash(ExitState { exit_code: 1, oom_killed: false }, global_cfg, &env)
            .await
            .unwrap();
        assert_eq!(d1, CrashDecision::Restart);
        assert_eq!(env.starts.load(Ordering::SeqCst), 1);

        // Simulate server crashed again immediately
        srv.set_state(ProcessState::Offline);
        let err = srv
            .handle_crash(ExitState { exit_code: 1, oom_killed: false }, global_cfg, &env)
            .await
            .unwrap_err();
        assert!(matches!(err, ServerError::CrashTooFrequent));
    }

    #[tokio::test]
    async fn protected_state_cancels_sftp_and_blocks_power_actions() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(16);
        let srv = make_server(&tmp, bus);
        let env = MockEnv::new();

        let token = srv.sftp_cancellation_token();
        assert!(!token.is_cancelled());
        srv.set_installing(true);
        assert!(token.is_cancelled());

        let err = srv.handle_power_action(PowerAction::Start, None, &env).await.unwrap_err();
        assert!(matches!(err, ServerError::IsInstalling));
    }

    #[tokio::test]
    async fn server_manager_crud_and_state_persistence() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(16);
        let mgr = ServerManager::new(bus.clone());

        let s1 = make_server(&tmp, bus.clone());
        let s2 = make_server(&tmp, bus.clone());
        s1.set_state(ProcessState::Running);

        assert!(mgr.add_if_missing(Arc::clone(&s1)).await);
        assert!(!mgr.add_if_missing(Arc::clone(&s1)).await);
        mgr.add(Arc::clone(&s2)).await;
        assert_eq!(mgr.len().await, 2);

        let states_path = tmp.path().join("states.json");
        mgr.persist_states(&states_path).await.unwrap();

        let loaded = mgr.read_states(&states_path).await.unwrap();
        assert_eq!(loaded.get(&s1.id()), Some(&ProcessState::Running));
        assert_eq!(loaded.get(&s2.id()), Some(&ProcessState::Offline));

        mgr.remove(&s2.id()).await;
        assert_eq!(mgr.len().await, 1);
    }

    #[tokio::test]
    async fn offline_transition_publishes_zeroed_stats_and_stop_on_offline_skips_stopping() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(32);
        let mut rx = bus.subscribe_lifecycle();
        let srv = make_server(&tmp, bus);
        let env = MockEnv::new();

        // Stop while already Offline must NOT emit Stopping.
        srv.handle_power_action(PowerAction::Stop, None, &env).await.unwrap();
        assert!(rx.try_recv().is_err());

        // Populate stats while running, then transition Offline -> zeroed Stats event published.
        srv.set_state(ProcessState::Running);
        srv.update_stats(EnvironmentStats {
            memory_bytes: 1024,
            memory_limit_bytes: 2048,
            cpu_absolute: 45.0,
            uptime: 5000,
            ..Default::default()
        });
        while rx.try_recv().is_ok() {}

        srv.set_state(ProcessState::Offline);
        let ev1 = rx.recv().await.unwrap();
        let ev2 = rx.recv().await.unwrap();
        assert!(matches!(ev1, ServerEvent::Status(s) if s == "offline"));
        match ev2 {
            ServerEvent::Stats(json) => {
                let v: serde_json::Value = serde_json::from_str(&json).unwrap();
                assert_eq!(v["memory_bytes"], 0);
                assert_eq!(v["cpu_absolute"], 0.0);
                assert_eq!(v["uptime"], 0);
                assert_eq!(v["state"], "offline");
            }
            other => panic!("expected zeroed Stats event, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn restart_runs_stop_before_preflight_inside_power_lock_and_crash_runs_hook() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(32);
        let srv = make_server(&tmp, bus);

        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        struct OrderEnv(Arc<Mutex<Vec<&'static str>>>);
        impl ServerEnvironment for OrderEnv {
            fn start(&self) -> BoxFuture<'_, Result<(), ServerError>> {
                self.0.lock().unwrap().push("start");
                Box::pin(async { Ok(()) })
            }
            fn stop(&self, _: Duration, _: bool) -> BoxFuture<'_, Result<(), ServerError>> {
                self.0.lock().unwrap().push("stop");
                Box::pin(async { Ok(()) })
            }
            fn terminate(&self) -> BoxFuture<'_, Result<(), ServerError>> {
                self.0.lock().unwrap().push("terminate");
                Box::pin(async { Ok(()) })
            }
        }

        let env = OrderEnv(Arc::clone(&order));
        let hook_order = Arc::clone(&order);
        let srv_weak = Arc::downgrade(&srv);
        srv.set_before_start_hook(Arc::new(move || {
            let o = Arc::clone(&hook_order);
            let w = srv_weak.clone();
            Box::pin(async move {
                // Verify preflight executes WHILE power_lock is held.
                assert!(w.upgrade().unwrap().executing_power_action());
                o.lock().unwrap().push("preflight");
                Ok(())
            })
        }));

        // Restart even from Offline calls stop -> preflight -> start.
        srv.handle_power_action(PowerAction::Restart, None, &env)
            .await
            .unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["stop", "preflight", "start"]);

        // Crash auto-restart also invokes the registered before_start_hook inside power_lock.
        order.lock().unwrap().clear();
        srv.set_state(ProcessState::Offline);
        let global_cfg = CrashDetectionConfig {
            enabled: true,
            timeout_secs: 60,
            detect_clean_exit_as_crash: false,
        };
        let dec = srv
            .handle_crash(
                ExitState {
                    exit_code: 1,
                    oom_killed: false,
                },
                global_cfg,
                &env,
            )
            .await
            .unwrap();
        assert_eq!(dec, CrashDecision::Restart);
        assert_eq!(*order.lock().unwrap(), vec!["preflight", "start"]);
    }

    #[tokio::test]
    async fn suspend_and_cleanup_cancel_ws_sftp_and_ctx_idempotently() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(16);
        let mut life_rx = bus.subscribe_lifecycle();
        let srv = make_server(&tmp, bus);

        let ws_cancels = Arc::new(AtomicUsize::new(0));
        let ws_c2 = Arc::clone(&ws_cancels);
        srv.set_ws_canceller(Arc::new(move |_id| {
            ws_c2.fetch_add(1, Ordering::SeqCst);
        }));

        let sftp_tok = srv.sftp_cancellation_token();
        srv.set_suspended(true);
        assert!(sftp_tok.is_cancelled());
        assert_eq!(ws_cancels.load(Ordering::SeqCst), 1);

        let ctx_tok = srv.cancel_token();
        assert!(!ctx_tok.is_cancelled());
        srv.cleanup_for_destroy();
        srv.cleanup_for_destroy(); // idempotent second call
        assert!(ctx_tok.is_cancelled());
        assert_eq!(ws_cancels.load(Ordering::SeqCst), 2);

        // Deleted emitted exactly once
        assert!(matches!(life_rx.try_recv(), Ok(ServerEvent::Deleted(_))));
        assert!(life_rx.try_recv().is_err());
    }
}
