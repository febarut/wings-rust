//! Production `ServerBackend` implementation wired to `ServerManager`, `Filesystem`,
//! `DockerEnvironment`, `PanelClient`, and `Database`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::config::Configuration;
use crate::database::{Database, MAX_STORED_ACTIVITY_PER_SERVER, NewActivity};
use crate::environment::EnvironmentEvent;
use crate::environment::config::Settings as EnvConfigSettings;
use crate::environment::{
    Allocations as EnvAllocations, DockerEnvironment, DockerMetadata, DockerRuntimeConfig,
    EnvironmentConfiguration, Limits as EnvLimits, Mount as EnvMount, ProcessEnvironment,
    ProcessState, ProcessStopConfiguration,
};
use crate::events::{EventBus, ServerEvent};
use crate::panel::{
    BackupPart as PanelBackupPart, BackupRequest as PanelBackupRequest, InstallStatusRequest,
    PanelClient,
};
use crate::parser::{ConfigurationFile, TemplatableConfig};
use crate::server::backup::{self, BackupOptions, LocalBackup, RestoreOptions, S3Backup};
use crate::server::configuration::{ProcessConfiguration, ServerConfiguration};
use crate::server::crash::{CrashDetectionConfig, ExitState};
use crate::server::errors::{FilesystemError, FilesystemErrorCode, ServerError};
use crate::server::filesystem::{self, CompressOptions, FileStat};
use crate::server::installer::{Installer, InstallerConfig, InstallerOptions};
use crate::server::resources::{EnvironmentStats, NetworkStats as ResourceNetwork};
use crate::server::transfer::{self, Transfer, TransferManager};
use crate::server::{
    BoxFuture, PowerAction as ServerPowerAction, Server, ServerEnvironment, ServerManager,
};
use crate::system;

use super::downloader::{self, DownloadError};
use super::state::{
    BackendError, ChmodFileEntry, CreateServerRequest, FileReadContent, FileStatResponse,
    NetworkStats, PowerAction, RenameFileEntry, ServerApiResponse, ServerBackend,
    ServerUtilization, SftpCanceller, SystemDetailsV2, SystemInfoV1, SystemInfoV2,
    WebsocketRegistry,
};

const ACTIVITY_PRUNE_CHECK_INTERVAL: u64 = 256;
const S3_RESTORE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const S3_RESTORE_MAX_REDIRECTS: usize = 10;

/// Cleans lexical `.` and `..` components from a path without touching the filesystem
/// (matching Go `filepath.Clean`).
fn lexical_clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        if path.is_absolute() {
            PathBuf::from(std::path::MAIN_SEPARATOR_STR)
        } else {
            PathBuf::from(".")
        }
    } else {
        out
    }
}

/// Resolves symlinks for `path`; if `path` does not exist, resolves the deepest existing
/// ancestor and joins the missing tail (matching Go `server/mounts.go:resolveMountPath`).
fn resolve_mount_path(path: &Path, container_uid: u32) -> Option<PathBuf> {
    let cleaned = lexical_clean_path(path);
    if !cleaned.is_absolute() {
        return None;
    }

    let resolved = match cleaned.canonicalize() {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut existing = cleaned.clone();
            let mut missing_parts: Vec<std::ffi::OsString> = Vec::new();
            loop {
                let name = existing.file_name()?.to_os_string();
                missing_parts.push(name);
                existing = existing.parent()?.to_path_buf();
                match existing.canonicalize() {
                    Ok(mut base) => {
                        for part in missing_parts.into_iter().rev() {
                            base.push(part);
                        }
                        break base;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return None,
                }
            }
        }
        Err(_) => return None,
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        for candidate in [cleaned.as_path(), resolved.as_path()] {
            for parent in candidate.ancestors().skip(1) {
                match parent.symlink_metadata() {
                    Ok(meta) if meta.is_dir() => {
                        if container_uid != euid && meta.uid() == container_uid {
                            return None;
                        }
                        if meta.mode() & 0o022 != 0 {
                            return None;
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = container_uid;

    Some(resolved)
}

fn clean_container_target_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn is_allowed_mount_source(source: &Path, allowed: &Path) -> bool {
    source == allowed || source.starts_with(allowed)
}

fn server_mounts(
    server: &Server,
    scfg: &ServerConfiguration,
    cfg: &Configuration,
) -> std::io::Result<Vec<EnvMount>> {
    let system = &cfg.system;
    let mut mounts = vec![EnvMount {
        default: true,
        target: "/home/container".into(),
        source: server.filesystem().path().to_string_lossy().into_owned(),
        read_only: false,
    }];
    if system.passwd.enable {
        for name in ["group", "passwd"] {
            mounts.push(EnvMount {
                default: false,
                read_only: true,
                target: format!("/etc/{name}"),
                source: system
                    .passwd
                    .directory
                    .join(name)
                    .to_string_lossy()
                    .into_owned(),
            });
        }
    }
    if system.machine_id.enable {
        let id = uuid::Uuid::parse_str(&scfg.uuid).map_err(std::io::Error::other)?;
        if let Some(parent) = system.machine_id.directory.to_str()
            && !parent.is_empty()
        {
            let _ = std::fs::create_dir_all(&system.machine_id.directory);
        }
        let path = system.machine_id.directory.join(id.to_string());
        let content = format!("{}\n", id.simple());
        if std::fs::read_to_string(&path).ok().as_ref() != Some(&content) {
            std::fs::write(&path, &content)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
            }
        }
        mounts.push(EnvMount {
            default: false,
            read_only: true,
            target: "/etc/machine-id".into(),
            source: path.to_string_lossy().into_owned(),
        });
    }

    if scfg.mounts.is_empty() {
        return Ok(mounts);
    }

    let mut allowed_roots: Vec<PathBuf> = Vec::new();
    for raw_allowed in &cfg.allowed_mounts {
        let cleaned_allowed = lexical_clean_path(Path::new(raw_allowed));
        if let Some(resolved) = resolve_mount_path(&cleaned_allowed, system.user.uid) {
            // Only allow filesystem root if it was explicitly configured as root.
            if resolved.parent().is_none() && cleaned_allowed.parent().is_some() {
                tracing::warn!(
                    allowed_mount = %raw_allowed,
                    "ignoring allowed mount point, it resolves to the root directory"
                );
                continue;
            }
            allowed_roots.push(resolved);
        } else {
            tracing::warn!(allowed_mount = %raw_allowed, "ignoring allowed mount point");
        }
    }

    for mount in &scfg.mounts {
        let cleaned_source = lexical_clean_path(Path::new(&mount.source));
        let target_str = clean_container_target_path(&mount.target);

        let resolved_opt = resolve_mount_path(&cleaned_source, system.user.uid);
        let permitted = resolved_opt.filter(|src| {
            allowed_roots
                .iter()
                .any(|allowed| is_allowed_mount_source(src, allowed))
        });

        if let Some(resolved) = permitted {
            mounts.push(EnvMount {
                default: false,
                target: target_str,
                source: resolved.to_string_lossy().into_owned(),
                read_only: mount.read_only,
            });
        } else {
            tracing::warn!(
                server = %server.id(),
                source_path = %cleaned_source.display(),
                target_path = %target_str,
                "skipping custom server mount"
            );
            server.publish_daemon_console_output(
                &cfg.app_name,
                &format!(
                    "Skipped the mount for {target_str}, ask an administrator to check the Wings logs."
                ),
            );
        }
    }
    Ok(mounts)
}

fn is_docker_not_found(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("no such container") || lower.contains("404") || lower.contains("not found")
}

struct ProcessEnvAdapter(Arc<dyn ProcessEnvironment>);

impl ServerEnvironment for ProcessEnvAdapter {
    fn start(&self) -> BoxFuture<'_, Result<(), ServerError>> {
        let env = Arc::clone(&self.0);
        Box::pin(async move {
            env.start()
                .await
                .map_err(|e| ServerError::Other(e.to_string()))
        })
    }

    fn stop(
        &self,
        wait: Duration,
        terminate_on_timeout: bool,
    ) -> BoxFuture<'_, Result<(), ServerError>> {
        let env = Arc::clone(&self.0);
        Box::pin(async move {
            env.wait_for_stop(wait, terminate_on_timeout)
                .await
                .map_err(|e| ServerError::Other(e.to_string()))
        })
    }

    fn terminate(&self) -> BoxFuture<'_, Result<(), ServerError>> {
        let env = Arc::clone(&self.0);
        Box::pin(async move {
            env.terminate("SIGKILL")
                .await
                .map_err(|e| ServerError::Other(e.to_string()))
        })
    }
}

struct PendingIncomingTransfer {
    cfg: ServerConfiguration,
    process: Option<ProcessConfiguration>,
    staging: tempfile::TempDir,
    target: PathBuf,
    cancel: CancellationToken,
}

/// Production `ServerBackend` backed by `ServerManager`, `PanelClient`, `DockerEnvironment`, and `Database`.
pub struct WingsServerBackend {
    manager: Arc<ServerManager>,
    config: Arc<RwLock<Configuration>>,
    panel: PanelClient,
    db: Option<Arc<Database>>,
    s3_http: reqwest::Client,
    transfer_http: reqwest::Client,
    outgoing_transfers: Arc<TransferManager>,
    pending_incoming: RwLock<HashMap<String, PendingIncomingTransfer>>,
    environments: Arc<RwLock<HashMap<String, Arc<dyn ProcessEnvironment>>>>,
    ws_registry: Arc<std::sync::RwLock<Option<WebsocketRegistry>>>,
    sftp_canceller: Arc<std::sync::RwLock<Option<Arc<dyn SftpCanceller>>>>,
    activity_inserts: Mutex<HashMap<String, Arc<AtomicU64>>>,
}

impl WingsServerBackend {
    pub fn new(
        manager: Arc<ServerManager>,
        config: Arc<RwLock<Configuration>>,
        panel: PanelClient,
        db: Option<Arc<Database>>,
    ) -> Self {
        Self {
            manager,
            config,
            panel,
            db,
            s3_http: backup::build_s3_http_client(),
            transfer_http: transfer::build_transfer_http_client(),
            outgoing_transfers: Arc::new(TransferManager::new()),
            pending_incoming: RwLock::new(HashMap::new()),
            environments: Arc::new(RwLock::new(HashMap::new())),
            ws_registry: Arc::new(std::sync::RwLock::new(None)),
            sftp_canceller: Arc::new(std::sync::RwLock::new(None)),
            activity_inserts: Mutex::new(HashMap::new()),
        }
    }

    /// Attaches the router's `WebsocketRegistry` so server suspension and deletion
    /// disconnect open WebSockets immediately.
    pub fn set_ws_registry(&self, registry: WebsocketRegistry) {
        *self.ws_registry.write().expect("ws_registry lock poisoned") = Some(registry);
    }

    /// Attaches the SFTP canceller so server suspension and deletion disconnect active SFTP sessions.
    pub fn set_sftp_canceller(&self, canceller: Arc<dyn SftpCanceller>) {
        *self
            .sftp_canceller
            .write()
            .expect("sftp_canceller lock poisoned") = Some(canceller);
    }

    pub fn manager(&self) -> &Arc<ServerManager> {
        &self.manager
    }

    pub fn database(&self) -> Option<&Arc<Database>> {
        self.db.as_ref()
    }

    fn ws_registry(&self) -> Option<WebsocketRegistry> {
        self.ws_registry
            .read()
            .expect("ws_registry lock poisoned")
            .clone()
    }

    fn sftp_canceller(&self) -> Option<Arc<dyn SftpCanceller>> {
        self.sftp_canceller
            .read()
            .expect("sftp_canceller lock poisoned")
            .clone()
    }

    fn wire_server_hooks(&self, server: &Arc<Server>) {
        // Wire live WS cancellation hook onto the Server so set_suspended(true) / cleanup_for_destroy()
        // disconnects all WebSockets even if set_ws_registry() was called after server creation.
        let ws_cell = Arc::clone(&self.ws_registry);
        server.set_ws_canceller(Arc::new(move |sid: &str| {
            if let Some(ws) = ws_cell.read().ok().and_then(|g| g.clone()) {
                ws.cancel_all(sid);
            }
        }));

        // Wire pre-boot hook (sync -> suspension -> disk -> egg configs -> chown -> env refresh)
        // so both handle_power_action AND handle_crash auto-restart execute it INSIDE PowerLock.
        let panel = self.panel.clone();
        let config = Arc::clone(&self.config);
        let manager = Arc::clone(&self.manager);
        let environments = Arc::clone(&self.environments);
        let sftp_cell = Arc::clone(&self.sftp_canceller);
        let ws_cell = Arc::clone(&self.ws_registry);
        let server_weak = Arc::downgrade(server);
        let sid = server.id();
        server.set_before_start_hook(Arc::new(move || {
            let panel = panel.clone();
            let config = Arc::clone(&config);
            let manager = Arc::clone(&manager);
            let environments = Arc::clone(&environments);
            let sftp_cell = Arc::clone(&sftp_cell);
            let ws_cell = Arc::clone(&ws_cell);
            let server_weak = server_weak.clone();
            let sid = sid.clone();
            Box::pin(async move {
                let Some(s) = server_weak.upgrade() else {
                    return Err(ServerError::Other("server no longer exists".to_string()));
                };
                let ws_reg = ws_cell.read().ok().and_then(|g| g.clone());
                let sftp = sftp_cell.read().ok().and_then(|g| g.clone());
                Self::run_preflight_on_before_start(
                    &s,
                    &sid,
                    &panel,
                    &config,
                    &manager,
                    ws_reg.as_ref(),
                    sftp.as_ref(),
                )
                .await?;
                Self::refresh_cached_env(&s, &config, &environments).await;
                Ok(())
            })
        }));
    }

    async fn build_env_inputs(
        server: &Server,
        config: &Arc<RwLock<Configuration>>,
    ) -> Result<(EnvConfigSettings, Vec<String>, DockerMetadata, Configuration), BackendError> {
        let scfg = server.config_snapshot();
        let cfg = config.read().await.clone();
        let proc_cfg = server.process_configuration();

        let mappings = scfg
            .allocations
            .mappings
            .iter()
            .map(|(k, ports)| (k.clone(), ports.iter().map(|&p| p as i32).collect()))
            .collect();
        let mounts = server_mounts(server, &scfg, &cfg)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let env_settings = EnvConfigSettings {
            limits: EnvLimits {
                memory_limit: scfg.build.memory_limit,
                swap: scfg.build.swap,
                io_weight: scfg.build.io_weight,
                cpu_limit: scfg.build.cpu_limit,
                threads: scfg.build.threads.clone(),
                oom_disabled: scfg.build.oom_disabled,
                disk_space: scfg.build.disk_space,
            },
            allocations: EnvAllocations {
                force_outgoing_ip: scfg.allocations.force_outgoing_ip,
                default_mapping: crate::environment::DefaultMapping {
                    ip: scfg.allocations.default_mapping.ip.clone(),
                    port: scfg.allocations.default_mapping.port,
                },
                mappings,
            },
            mounts,
            labels: scfg.labels.clone().unwrap_or_default(),
        };
        let env_vars = scfg.environment_variables(&cfg.system.timezone);

        let stop_cfg = match proc_cfg.as_ref().map(|p| p.stop.stop_type.as_str()) {
            Some("command") => ProcessStopConfiguration::Command(
                proc_cfg
                    .as_ref()
                    .map(|p| p.stop.value.clone())
                    .unwrap_or_default(),
            ),
            Some("signal") => ProcessStopConfiguration::Signal(
                proc_cfg
                    .as_ref()
                    .map(|p| p.stop.value.clone())
                    .unwrap_or_default(),
            ),
            _ => ProcessStopConfiguration::None,
        };
        let meta = DockerMetadata {
            image: scfg.container.image.clone(),
            stop: stop_cfg,
        };
        Ok((env_settings, env_vars, meta, cfg))
    }

    async fn refresh_cached_env(
        server: &Server,
        config: &Arc<RwLock<Configuration>>,
        environments: &Arc<RwLock<HashMap<String, Arc<dyn ProcessEnvironment>>>>,
    ) {
        let id = server.id();
        let existing = environments.read().await.get(&id).cloned();
        let Some(env) = existing else {
            return;
        };
        if let Ok((env_settings, env_vars, meta, _)) = Self::build_env_inputs(server, config).await {
            env.config().set_settings(env_settings);
            env.config().set_environment_variables(env_vars);
            env.update_metadata(meta);
        }
    }

    async fn run_preflight_on_before_start(
        server: &Arc<Server>,
        uuid: &str,
        panel: &PanelClient,
        config: &Arc<RwLock<Configuration>>,
        _manager: &Arc<ServerManager>,
        ws_registry: Option<&WebsocketRegistry>,
        sftp_canceller: Option<&Arc<dyn SftpCanceller>>,
    ) -> Result<(), ServerError> {
        tracing::info!(server = %uuid, "syncing server configuration with panel");
        let raw = panel
            .get_server_configuration(uuid)
            .await
            .map_err(|e| ServerError::Panel(format!("unable to sync server data from Panel instance: {e}")))?;
        let (scfg, process) = Self::parse_server_strict(uuid, raw)
            .map_err(|e| ServerError::Other(e.to_string()))?;
        server.update_config(scfg, process);

        if server.is_suspended() {
            if let Some(ws) = ws_registry {
                ws.cancel_all(uuid);
            }
            if let Some(sftp) = sftp_canceller {
                sftp.cancel_server(uuid).await;
            }
            return Err(ServerError::Suspended);
        }

        let app_name = config.read().await.app_name.clone();
        let disk_limit = server.config_snapshot().disk_space_bytes();
        if disk_limit <= 0 {
            let fs = Arc::clone(server.filesystem());
            tokio::task::spawn_blocking(move || {
                let _ = fs.has_space_available(true);
            });
        } else {
            server.publish_daemon_console_output(
                &app_name,
                "Checking server disk space usage, this could take a few seconds...",
            );
            let fs = Arc::clone(server.filesystem());
            tokio::task::spawn_blocking(move || fs.has_space_err(false))
                .await
                .map_err(|e| ServerError::Other(e.to_string()))??;
        }

        server.publish_daemon_console_output(&app_name, "Updating process configuration files...");
        Self::apply_process_configs_with_cfg(server, config).await;

        let cfg_snapshot = config.read().await.clone();
        if cfg_snapshot.system.check_permissions_on_boot && !cfg_snapshot.system.user.rootless.enabled {
            server.publish_daemon_console_output(
                &app_name,
                "Ensuring file permissions are set correctly, this could take a few seconds...",
            );
            let fs = Arc::clone(server.filesystem());
            let (uid, gid) = (cfg_snapshot.system.user.uid, cfg_snapshot.system.user.gid);
            tokio::task::spawn_blocking(move || {
                if uid > 0 || gid > 0 {
                    fs.set_owner(uid, gid);
                }
                fs.chown_all()
            })
            .await
            .map_err(|e| ServerError::Other(e.to_string()))?
            .map_err(ServerError::Filesystem)?;
        }

        Ok(())
    }

    fn listen(&self, server: &Arc<Server>, env: &Arc<dyn ProcessEnvironment>) {
        self.wire_server_hooks(server);

        let weak = Arc::downgrade(server);
        let runtime = Arc::downgrade(env);
        env.set_log_callback(Some(Arc::new(move |line| {
            if let Some(s) = weak.upgrade() {
                s.on_console_output(line);
                if s.state() == ProcessState::Running
                    && let Some(e) = runtime.upgrade()
                {
                    let _ = e.set_state_if(ProcessState::Starting, ProcessState::Running);
                }
            }
        })));

        let mut rx = env.events().subscribe();
        let weak = Arc::downgrade(server);
        let runtime = Arc::downgrade(env);
        let config = Arc::clone(&self.config);
        let cancel = server.cancel_token();
        tokio::spawn(async move {
            let disk_limit_triggered = Arc::new(AtomicBool::new(false));
            loop {
                let event = tokio::select! {
                    _ = cancel.cancelled() => break,
                    ev = rx.recv() => match ev {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    },
                };
                let (Some(s), Some(env)) = (weak.upgrade(), runtime.upgrade()) else {
                    break;
                };
                match event {
                    EnvironmentEvent::StateChange(state) => {
                        // Track transitions faithfully without dropping intermediate Stopping -> Offline
                        // transitions (fixing false crash triggers when container exits immediately after stop).
                        if state == ProcessState::Starting {
                            disk_limit_triggered.store(false, Ordering::Release);
                            s.throttler().reset();
                        }
                        let previous = s.state();
                        s.set_state(state);
                        if state == ProcessState::Offline
                            && matches!(previous, ProcessState::Running | ProcessState::Starting)
                        {
                            let s_crash = Arc::clone(&s);
                            let env_crash = Arc::clone(&env);
                            let cfg_crash = Arc::clone(&config);
                            tokio::spawn(async move {
                                let (app_name, policy) = {
                                    let guard = cfg_crash.read().await;
                                    let cd = &guard.system.crash_detection;
                                    (
                                        guard.app_name.clone(),
                                        CrashDetectionConfig {
                                            enabled: cd.enabled,
                                            timeout_secs: cd.timeout,
                                            detect_clean_exit_as_crash: cd.detect_clean_exit_as_crash,
                                        },
                                    )
                                };
                                match env_crash.exit_state().await {
                                    Ok((code, oom_killed)) => {
                                        let exit = ExitState {
                                            exit_code: code as i32,
                                            oom_killed,
                                        };
                                        if let Err(err) = s_crash
                                            .handle_crash(exit, policy, &ProcessEnvAdapter(env_crash))
                                            .await
                                        {
                                            if matches!(err, ServerError::CrashTooFrequent) {
                                                tracing::info!(
                                                    server = %s_crash.id(),
                                                    "did not restart server after crash; occurred too soon after the last"
                                                );
                                            } else {
                                                s_crash.publish_daemon_console_output(
                                                    &app_name,
                                                    "Server crash was detected but an error occurred while handling it.",
                                                );
                                                tracing::error!(
                                                    server = %s_crash.id(),
                                                    %err,
                                                    "failed to handle server crash"
                                                );
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        s_crash.publish_daemon_console_output(
                                            &app_name,
                                            "Server crash was detected but an error occurred while handling it.",
                                        );
                                        tracing::error!(
                                            server = %s_crash.id(),
                                            %err,
                                            "failed to read container exit state for crash handler"
                                        );
                                    }
                                }
                            });
                        }
                    }
                    EnvironmentEvent::Resources(stats) => {
                        let fs = s.filesystem().clone();
                        let available = tokio::task::spawn_blocking(move || fs.has_space_available(true))
                            .await
                            .unwrap_or(true);
                        s.update_stats(EnvironmentStats {
                            memory_bytes: stats.memory_bytes,
                            memory_limit_bytes: stats.memory_limit_bytes,
                            cpu_absolute: stats.cpu_absolute,
                            uptime: stats.uptime.max(0) as u64,
                            network: ResourceNetwork {
                                rx_bytes: stats.network.rx_bytes,
                                tx_bytes: stats.network.tx_bytes,
                            },
                        });
                        if !available
                            && matches!(s.state(), ProcessState::Running | ProcessState::Starting)
                            && !disk_limit_triggered.swap(true, Ordering::AcqRel)
                        {
                            let app_name = config.read().await.app_name.clone();
                            s.publish_daemon_console_output(
                                &app_name,
                                "Server is exceeding the assigned disk space limit, stopping process now.",
                            );
                            let s_stop = Arc::clone(&s);
                            let env_stop = Arc::clone(&env);
                            tokio::spawn(async move {
                                if let Err(err) =
                                    env_stop.wait_for_stop(Duration::from_secs(60), true).await
                                {
                                    tracing::error!(server = %s_stop.id(), %err, "disk limit stop failed");
                                }
                            });
                        }
                    }
                    EnvironmentEvent::DockerImagePullStarted => {
                        let app_name = config.read().await.app_name.clone();
                        s.publish_daemon_console_output(
                            &app_name,
                            "Pulling Docker container image, this could take a few minutes to complete...",
                        );
                    }
                    EnvironmentEvent::DockerImagePullCompleted => {
                        let app_name = config.read().await.app_name.clone();
                        s.publish_daemon_console_output(
                            &app_name,
                            "Finished pulling Docker container image",
                        );
                    }
                    EnvironmentEvent::DockerImagePullStatus(line) => {
                        s.events().publish(ServerEvent::InstallOutput(line));
                    }
                }
            }
        });
    }

    pub async fn recover_servers(&self) {
        let path = self.config.read().await.system.states_path();
        let states = self.manager.read_states(path).await.unwrap_or_else(|err| {
            tracing::warn!(%err, "failed to read saved server states");
            HashMap::new()
        });
        for server in self.manager.all().await {
            let saved = states.get(&server.id()).copied();
            self.recover_single_server(server, saved).await;
        }
    }

    /// Recovers a single server container on boot (used by parallel recovery in `cmd/mod.rs`).
    pub async fn recover_single_server(
        &self,
        server: Arc<Server>,
        saved_state: Option<ProcessState>,
    ) {
        let id = server.id();
        let result: Result<(), BackendError> = async {
            let env = self.get_or_create_env(&server).await?;
            let error = |e: crate::system::WingsError| BackendError::Internal(e.to_string());
            if env.exists().await.map_err(error)? && env.is_running().await.map_err(error)? {
                let _ = self.sync_server(&id).await;
                env.set_state(ProcessState::Running);
                if let Err(err) = env.attach().await {
                    env.set_state(ProcessState::Offline);
                    return Err(error(err));
                }
                server.set_state(ProcessState::Running);
            } else if matches!(saved_state, Some(ProcessState::Running | ProcessState::Starting)) {
                self.power_action_inner(&id, PowerAction::Start, 30).await?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = result {
            tracing::warn!(server = %id, %err, "failed to recover container");
        }
    }

    pub async fn register_environment(&self, uuid: &str, env: Arc<dyn ProcessEnvironment>) {
        if let Some(s) = self.manager.get(uuid).await {
            self.listen(&s, &env);
        }
        self.environments
            .write()
            .await
            .insert(uuid.to_string(), env);
    }

    async fn get_or_create_env(
        &self,
        server: &Arc<Server>,
    ) -> Result<Arc<dyn ProcessEnvironment>, BackendError> {
        let id = server.id();
        let (env_settings, env_vars, meta, cfg) =
            Self::build_env_inputs(server, &self.config).await?;

        let mut environments = self.environments.write().await;
        if let Some(env) = environments.get(&id) {
            env.config().set_settings(env_settings);
            env.config().set_environment_variables(env_vars);
            env.update_metadata(meta);
            return Ok(env.clone());
        }
        let env_cfg = EnvironmentConfiguration::new(env_settings, env_vars);
        let runtime = DockerRuntimeConfig::from(&cfg);
        let docker_env = DockerEnvironment::new(&id, meta, env_cfg, runtime)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let arc_env: Arc<dyn ProcessEnvironment> = Arc::new(docker_env);
        self.listen(server, &arc_env);
        environments.insert(id, Arc::clone(&arc_env));
        Ok(arc_env)
    }

    async fn build_ephemeral_docker_env(
        &self,
        server: &Server,
    ) -> Result<Arc<dyn ProcessEnvironment>, BackendError> {
        let id = server.id();
        let (env_settings, env_vars, meta, cfg) =
            Self::build_env_inputs(server, &self.config).await?;
        let env_cfg = EnvironmentConfiguration::new(env_settings, env_vars);
        let runtime = DockerRuntimeConfig::from(&cfg);
        let docker_env = DockerEnvironment::new(&id, meta, env_cfg, runtime)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(Arc::new(docker_env))
    }

    async fn apply_process_configs_with_cfg(server: &Arc<Server>, config: &Arc<RwLock<Configuration>>) {
        let id = server.id();
        let Some(proc_cfg) = server.process_configuration() else {
            return;
        };
        if proc_cfg.configs.is_empty() {
            return;
        }
        let cfg = config.read().await.clone();
        let tcfg = Arc::new(TemplatableConfig::with_docker_interface(
            &cfg.docker.network.interface,
        ));

        let mut handles = Vec::with_capacity(proc_cfg.configs.len());
        for raw_cf in proc_cfg.configs {
            let Ok(mut cf) = serde_json::from_value::<ConfigurationFile>(raw_cf) else {
                continue;
            };
            let fs = Arc::clone(server.filesystem());
            let tcfg = Arc::clone(&tcfg);
            let sid = id.clone();
            handles.push(tokio::task::spawn_blocking(move || {
                let file_name = cf.file_name.clone();
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    cf.parse_and_write_with_fs(&fs, &tcfg)
                }));
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::warn!(
                            server = %sid,
                            file = %file_name,
                            error = %err,
                            "failed to rewrite egg configuration file"
                        );
                    }
                    Err(_) => {
                        tracing::error!(
                            server = %sid,
                            file = %file_name,
                            "recovered from panic while updating configuration file"
                        );
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }
    }

    async fn power_action_inner(
        &self,
        uuid: &str,
        action: PowerAction,
        wait_seconds: u64,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let env = self.get_or_create_env(&s).await?;
        let adapter = ProcessEnvAdapter(Arc::clone(&env));
        let srv_action = match action {
            PowerAction::Start => ServerPowerAction::Start,
            PowerAction::Stop => ServerPowerAction::Stop,
            PowerAction::Restart => ServerPowerAction::Restart,
            PowerAction::Kill => ServerPowerAction::Kill,
        };

        // Run pre-boot logic INSIDE PowerLock (and AFTER Stop on Restart) via handle_power_action_with_preflight.
        s.handle_power_action_with_preflight(srv_action, wait_seconds, &adapter, || async {
            Self::run_preflight_on_before_start(
                &s,
                uuid,
                &self.panel,
                &self.config,
                &self.manager,
                self.ws_registry().as_ref(),
                self.sftp_canceller().as_ref(),
            )
            .await?;
            // Refresh cached environment settings/metadata/env vars with newly synced config.
            let _ = self.get_or_create_env(&s).await;
            Ok(())
        })
        .await
        .map_err(Self::map_server_err)
    }

    fn parse_server_strict(
        uuid: &str,
        raw: crate::panel::ServerConfigurationResponse,
    ) -> Result<(ServerConfiguration, Option<ProcessConfiguration>), BackendError> {
        let global_crash = crate::config::get_global()
            .map(|c| c.system.crash_detection.enabled)
            .unwrap_or(true);
        let mut cfg = ServerConfiguration::from_json_with_crash_default(raw.settings, global_crash)
            .map_err(|e| BackendError::Internal(e.to_string()))?;

        if !cfg.uuid.is_empty() && !cfg.uuid.eq_ignore_ascii_case(uuid) {
            return Err(BackendError::Internal(
                "server: configuration returned by the Panel is for a different server".to_string(),
            ));
        }
        cfg.uuid = uuid.to_owned();

        let process = match raw.process_configuration {
            Some(pc) => {
                let converted: ProcessConfiguration = serde_json::to_value(pc)
                    .and_then(serde_json::from_value)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
                Some(converted)
            }
            None => {
                return Err(BackendError::Internal(
                    "server: configuration returned by the Panel is missing process configuration"
                        .to_string(),
                ));
            }
        };
        Ok((cfg, process))
    }

    async fn run_install(&self, uuid: &str, reinstall: bool) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let skip = s.config_snapshot().skip_egg_scripts;

        if skip {
            let panel = self.panel.clone();
            let id = uuid.to_string();
            let notify_err = Arc::new(Mutex::new(None::<String>));
            let notify_err_hook = Arc::clone(&notify_err);
            Installer::new(Arc::clone(&s), false)
                .execute_with_notify(
                    |_| async { Ok(()) },
                    move |ok| {
                        let panel = panel.clone();
                        let id = id.clone();
                        let notify_err_hook = Arc::clone(&notify_err_hook);
                        async move {
                            if let Err(e) = panel
                                .set_installation_status(
                                    &id,
                                    &InstallStatusRequest {
                                        successful: ok,
                                        reinstall,
                                    },
                                )
                                .await
                            {
                                tracing::warn!(server = %id, error = %e, "failed to notify panel of server install state");
                                *notify_err_hook.lock().unwrap() = Some(e.to_string());
                            }
                        }
                    },
                )
                .await
                .map_err(Self::map_server_err)?;
            if let Some(err) = notify_err.lock().unwrap().take() {
                return Err(BackendError::Internal(err));
            }
            return Ok(());
        }

        // Fetch script inside execute_with_notify so InstallStarted + InstallCompleted +
        // Offline + Panel status notification are always emitted even if script fetch fails
        // (matching Go server/install.go:46-75).
        let panel_fetch = self.panel.clone();
        let panel_notify = self.panel.clone();
        let cfg = self.config.read().await.clone();
        let id_fetch = uuid.to_string();
        let id_notify = uuid.to_string();
        let notify_err = Arc::new(Mutex::new(None::<String>));
        let notify_err_hook = Arc::clone(&notify_err);

        let script_res = panel_fetch.get_installation_script(&id_fetch).await;
        match script_res {
            Ok(script) => {
                let inst_cfg = InstallerConfig {
                    docker_socket: cfg.docker.socket.clone(),
                    tmp_directory: cfg.system.tmp_directory.clone(),
                    log_directory: cfg.system.log_directory.clone(),
                    network_mode: cfg.docker.network.network_mode.clone(),
                    dns: cfg.docker.network.dns.clone(),
                    tmpfs_size_mb: cfg.docker.tmpfs_size as i64,
                    userns_mode: cfg.docker.userns_mode.clone(),
                    timezone: cfg.system.timezone.clone(),
                    registry_auth: cfg
                        .docker
                        .registry_credentials_for_image(&script.container_image)
                        .and_then(|(_, credentials)| credentials.base64().ok()),
                };
                let inst_opts = InstallerOptions::from_config(&cfg, s.cancel_token());
                let installer = Installer::new(Arc::clone(&s), false);
                let res = installer
                    .execute_in_docker_with_options(&script, &inst_cfg, inst_opts, move |ok| {
                        let panel = panel_notify.clone();
                        let id = id_notify.clone();
                        let notify_err_hook = Arc::clone(&notify_err_hook);
                        async move {
                            if let Err(e) = panel
                                .set_installation_status(
                                    &id,
                                    &InstallStatusRequest {
                                        successful: ok,
                                        reinstall,
                                    },
                                )
                                .await
                            {
                                tracing::warn!(server = %id, error = %e, "failed to notify panel of server install state");
                                *notify_err_hook.lock().unwrap() = Some(e.to_string());
                            }
                        }
                    })
                    .await;
                res.map_err(Self::map_server_err)?;
                if let Some(err) = notify_err.lock().unwrap().take() {
                    return Err(BackendError::Internal(err));
                }
                Ok(())
            }
            Err(fetch_err) => {
                let err_msg = fetch_err.to_string();
                let _ = Installer::new(Arc::clone(&s), false)
                    .execute_with_notify(
                        |_| async move { Err(ServerError::Panel(err_msg)) },
                        move |ok| {
                            let panel = panel_notify.clone();
                            let id = id_notify.clone();
                            async move {
                                let _ = panel
                                    .set_installation_status(
                                        &id,
                                        &InstallStatusRequest {
                                            successful: ok,
                                            reinstall,
                                        },
                                    )
                                    .await;
                            }
                        },
                    )
                    .await;
                Err(BackendError::Internal(fetch_err.to_string()))
            }
        }
    }

    async fn get_server_arc(&self, uuid: &str) -> Result<Arc<Server>, BackendError> {
        self.manager.get(uuid).await.ok_or(BackendError::NotFound)
    }

    fn server_to_api_response(s: &Server) -> ServerApiResponse {
        let state = s.state().as_str().to_string();
        let usage = s.proc_usage();
        let cfg = s.config_snapshot();
        ServerApiResponse {
            state: state.clone(),
            is_suspended: s.is_suspended(),
            utilization: ServerUtilization {
                memory_bytes: usage.stats.memory_bytes,
                memory_limit_bytes: usage.stats.memory_limit_bytes,
                cpu_absolute: usage.stats.cpu_absolute,
                network: NetworkStats {
                    rx_bytes: usage.stats.network.rx_bytes,
                    tx_bytes: usage.stats.network.tx_bytes,
                },
                uptime: usage.stats.uptime,
                state,
                disk_bytes: usage.disk_bytes.max(0) as u64,
            },
            configuration: serde_json::to_value(&cfg).unwrap_or_default(),
        }
    }

    fn map_fs_err(err: FilesystemError) -> BackendError {
        if filesystem::is_already_exists_err(&err) {
            return BackendError::AlreadyExists;
        }
        match err.code {
            FilesystemErrorCode::DenylistFile => BackendError::Denylisted,
            FilesystemErrorCode::PathResolution => BackendError::PathTraversal,
            FilesystemErrorCode::NotExist => BackendError::FileNotFound,
            FilesystemErrorCode::IsDirectory => BackendError::IsADirectory,
            FilesystemErrorCode::DiskSpace => BackendError::DiskSpace(err.to_string()),
            FilesystemErrorCode::UnknownArchive => BackendError::UnknownArchive(err.to_string()),
            FilesystemErrorCode::Unknown => {
                let detail = err.detail.as_deref().unwrap_or_default().to_ascii_lowercase();
                if detail.contains("not a directory") || detail.contains("enotdir") {
                    BackendError::NotADirectory
                } else if detail.contains("not a regular file")
                    || detail.contains("fifo")
                    || detail.contains("text file busy")
                    || detail.contains("special file")
                {
                    BackendError::InvalidFileType(err.to_string())
                } else {
                    BackendError::Internal(err.to_string())
                }
            }
        }
    }

    fn map_server_err(err: ServerError) -> BackendError {
        match err {
            ServerError::Suspended => BackendError::Suspended,
            ServerError::IsInstalling
            | ServerError::IsTransferring
            | ServerError::IsRestoring
            | ServerError::PowerLockBusy => BackendError::InProgress,
            ServerError::PowerLockTimeout => BackendError::GatewayTimeout(err.to_string()),
            ServerError::Filesystem(fs) => Self::map_fs_err(fs),
            other => BackendError::Internal(other.to_string()),
        }
    }

    fn stat_to_response(st: FileStat) -> FileStatResponse {
        let created = st
            .created
            .and_then(|s| DateTime::<Utc>::from_timestamp(s, 0))
            .unwrap_or_else(Utc::now);
        let modified = st
            .modified
            .and_then(|s| DateTime::<Utc>::from_timestamp(s, 0))
            .unwrap_or(created);
        FileStatResponse {
            name: st.name,
            created,
            modified,
            mode: st.mode_bits,
            mode_bits: format!("{:o}", st.mode),
            size: st.size,
            directory: !st.is_file,
            file: st.is_file,
            symlink: st.is_symlink,
            mime: st.mimetype,
        }
    }

    fn join_rel(root: &str, child: &str) -> String {
        let r = root.trim_end_matches('/');
        let c = child.trim_start_matches('/');
        if r.is_empty() {
            format!("/{c}")
        } else {
            format!("{r}/{c}")
        }
    }

    fn should_prune_server_activity(&self, uuid: &str) -> bool {
        if uuid.is_empty() {
            return false;
        }
        let counter = {
            let mut guard = self
                .activity_inserts
                .lock()
                .expect("activity_inserts lock poisoned");
            Arc::clone(
                guard
                    .entry(uuid.to_string())
                    .or_insert_with(|| Arc::new(AtomicU64::new(0))),
            )
        };
        counter.fetch_add(1, Ordering::AcqRel).wrapping_add(1) % ACTIVITY_PRUNE_CHECK_INTERVAL == 0
    }

    fn forget_server_activity(&self, uuid: &str) {
        if let Ok(mut guard) = self.activity_inserts.lock() {
            guard.remove(uuid);
        }
    }

    fn delete_server_db_activities(&self, uuid: &str) {
        self.forget_server_activity(uuid);
        if let Some(ref db) = self.db {
            let _ = db.prune_server_activity(uuid, 0);
        }
    }
}

#[async_trait]
impl ServerBackend for WingsServerBackend {
    fn set_panel_credentials(&self, id: &str, token: &str) {
        self.panel.set_credentials(id, token);
    }

    async fn system_info_v1(&self) -> Result<SystemInfoV1, BackendError> {
        let sock = self.config.read().await.docker.socket.clone();
        let info = system::collect_system_information_strict(Some(&sock))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(SystemInfoV1 {
            architecture: info.system.architecture,
            cpu_count: info.system.cpu_threads,
            kernel_version: info.system.kernel_version,
            os: info.system.os_type,
            version: info.version,
        })
    }

    async fn system_info_v2(&self) -> Result<SystemInfoV2, BackendError> {
        self.system_information_strict().await
    }

    async fn system_information_strict(&self) -> Result<SystemInfoV2, BackendError> {
        let sock = self.config.read().await.docker.socket.clone();
        let info = system::collect_system_information_strict(Some(&sock))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(SystemInfoV2 {
            version: info.version,
            docker: serde_json::to_value(&info.docker).unwrap_or_default(),
            system: SystemDetailsV2 {
                architecture: info.system.architecture,
                cpu_threads: info.system.cpu_threads,
                memory_bytes: info.system.memory_bytes,
                kernel_version: info.system.kernel_version,
                os: info.system.os,
                os_type: info.system.os_type,
            },
        })
    }

    async fn server_exists(&self, uuid: &str) -> bool {
        self.manager.get(uuid).await.is_some()
    }

    async fn list_servers(&self) -> Vec<ServerApiResponse> {
        self.manager
            .all()
            .await
            .into_iter()
            .map(|s| Self::server_to_api_response(&s))
            .collect()
    }

    async fn get_server(&self, uuid: &str) -> Result<ServerApiResponse, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        Ok(Self::server_to_api_response(&s))
    }

    async fn create_server(&self, req: CreateServerRequest) -> Result<(), BackendError> {
        if !uuid::Uuid::parse_str(&req.uuid)
            .is_ok_and(|id| id.get_version_num() == 4 && id.to_string().eq_ignore_ascii_case(&req.uuid))
        {
            return Err(BackendError::Unprocessable("invalid server UUID".into()));
        }
        if self.manager.get(&req.uuid).await.is_some() {
            return Err(BackendError::Conflict);
        }
        let raw = self
            .panel
            .get_server_configuration(&req.uuid)
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let (scfg, process) = Self::parse_server_strict(&req.uuid, raw)?;

        let data_dir = self.config.read().await.system.data.join(&req.uuid);
        let server = Server::new(scfg, data_dir, EventBus::new(256))
            .map_err(Self::map_server_err)?;
        if let Some(pc) = process {
            server.set_process_configuration(pc);
        }
        let arc_server = Arc::new(server);
        self.wire_server_hooks(&arc_server);
        if !self.manager.add_if_missing(arc_server).await {
            return Err(BackendError::Conflict);
        }
        Ok(())
    }

    async fn delete_server(&self, uuid: &str) -> Result<(), BackendError> {
        // Match Go `router/router_server.go:198-250`:
        // 1. Suspend server to block new starts
        // 2. If transferring, emit TransferStatus("completed") before Deleted
        // 3. Emit Deleted & cleanup_for_destroy()
        // 4. Cancel SFTP/WS sessions
        // 5. Ensure Docker env exists (even if uncached!) & call env.destroy() (surfacing errors!)
        // 6. Delete server DB activities
        // 7. Remove from ServerManager LAST
        // 8. Remove server files asynchronously
        let server = self.get_server_arc(uuid).await?;
        server.set_suspended(true);

        if server.is_transferring() {
            server
                .events()
                .publish(ServerEvent::TransferStatus("completed".to_string()));
        }
        server.cleanup_for_destroy();

        if let Some(ws) = self.ws_registry() {
            ws.cancel_all(uuid);
        }
        if let Some(sftp) = self.sftp_canceller() {
            sftp.cancel_server(uuid).await;
        }

        let existing_env = self.environments.write().await.remove(uuid);
        let env = match existing_env {
            Some(env) => env,
            None => self.build_ephemeral_docker_env(&server).await?,
        };
        env.destroy()
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;

        self.delete_server_db_activities(uuid);
        self.manager.remove(uuid).await;

        let path = server.filesystem().path().to_path_buf();
        tokio::spawn(async move {
            if let Err(err) = tokio::fs::remove_dir_all(&path).await
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %path.display(), %err, "failed to remove server files during deletion");
            }
        });
        Ok(())
    }

    async fn all_server_ids(&self) -> Vec<String> {
        self.manager.keys().await
    }

    async fn is_suspended(&self, uuid: &str) -> Result<bool, BackendError> {
        Ok(self.get_server_arc(uuid).await?.is_suspended())
    }

    async fn executing_power_action(&self, uuid: &str) -> bool {
        self.get_server_arc(uuid)
            .await
            .is_ok_and(|s| s.executing_power_action())
    }

    async fn can_upload(&self, uuid: &str) -> bool {
        self.get_server_arc(uuid)
            .await
            .is_ok_and(|s| !s.is_suspended() && !s.is_in_protected_state())
    }

    async fn is_running(&self, uuid: &str) -> Result<bool, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        Ok(matches!(
            s.state(),
            ProcessState::Running | ProcessState::Starting
        ))
    }

    async fn is_server_running(&self, uuid: &str) -> Result<bool, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let existing_env = self.environments.read().await.get(uuid).cloned();
        if let Some(env) = existing_env {
            return env
                .is_running()
                .await
                .map_err(|e| BackendError::Internal(e.to_string()));
        }
        Ok(matches!(
            s.state(),
            ProcessState::Running | ProcessState::Starting
        ))
    }

    async fn is_server_attached(&self, uuid: &str) -> bool {
        let existing_env = self.environments.read().await.get(uuid).cloned();
        let Some(env) = existing_env else {
            return false;
        };
        // DockerEnvironment tracks attachment; if state is Running it's attached, otherwise inspect.
        env.state() == ProcessState::Running || env.is_running().await.unwrap_or(false)
    }

    async fn read_logs(&self, uuid: &str, size: usize) -> Result<Vec<String>, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        // Query Docker even when env is not yet cached (matching Go `s.Environment.Readlog`).
        let existing_env = self.environments.read().await.get(uuid).cloned();
        let env = match existing_env {
            Some(e) => Some(e),
            None => self.get_or_create_env(&s).await.ok(),
        };
        if let Some(env) = env {
            match env.read_log(size).await {
                Ok(lines) => return Ok(lines),
                Err(err) => {
                    let cached = s.console_buffer().tail(size);
                    if !cached.is_empty() {
                        return Ok(cached);
                    }
                    return Err(BackendError::Internal(err.to_string()));
                }
            }
        }
        Ok(s.console_buffer().tail(size))
    }

    async fn power_action(
        &self,
        uuid: &str,
        action: PowerAction,
        wait_seconds: u64,
    ) -> Result<(), BackendError> {
        self.power_action_inner(uuid, action, wait_seconds).await
    }

    async fn send_commands(&self, uuid: &str, commands: Vec<String>) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        if !matches!(s.state(), ProcessState::Running | ProcessState::Starting) {
            return Err(BackendError::NotRunning);
        }
        let env = self.get_or_create_env(&s).await?;
        for cmd in commands {
            if let Err(err) = env.send_command(&cmd).await {
                tracing::warn!(server = %uuid, command = %cmd, %err, "failed to send command to server instance");
            }
        }
        Ok(())
    }

    async fn sync_server(&self, uuid: &str) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let raw = self.panel.get_server_configuration(uuid).await.map_err(|e| {
            if e.panel_status_code() == Some(404) {
                BackendError::NotFound
            } else {
                BackendError::Internal(e.to_string())
            }
        })?;
        let (cfg, process) = Self::parse_server_strict(uuid, raw)?;
        s.update_config(cfg, process);

        let is_suspended = s.is_suspended();
        let has_env = self.environments.read().await.contains_key(uuid);
        let env_opt = if has_env {
            Some(self.get_or_create_env(&s).await?)
        } else {
            None
        };

        if is_suspended {
            if let Some(ws) = self.ws_registry() {
                ws.cancel_all(uuid);
            }
            if let Some(sftp) = self.sftp_canceller() {
                sftp.cancel_server(uuid).await;
            }
            if let Some(env) = env_opt
                && env.state() != ProcessState::Offline
            {
                let _ = env.wait_for_stop(Duration::from_secs(60), true).await;
            }
        } else if let Some(env) = env_opt {
            // Run in_situ_update regardless of Running/Starting/Offline (matching Go SyncWithEnvironment).
            if let Err(err) = env.in_situ_update().await
                && !is_docker_not_found(&err.to_string())
            {
                return Err(BackendError::Internal(err.to_string()));
            }
        }
        Ok(())
    }

    async fn provision_server(&self, uuid: &str) -> Result<(), BackendError> {
        let server = self.get_server_arc(uuid).await?;
        let env = self.get_or_create_env(&server).await?;
        env.create()
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        self.install_server(uuid).await
    }

    async fn install_server(&self, uuid: &str) -> Result<(), BackendError> {
        self.run_install(uuid, false).await
    }

    async fn reinstall_server(&self, uuid: &str) -> Result<(), BackendError> {
        let server = self.get_server_arc(uuid).await?;
        if server.is_in_protected_state() {
            return Err(BackendError::InProgress);
        }
        if server.state() != ProcessState::Offline {
            self.get_or_create_env(&server)
                .await?
                .wait_for_stop(Duration::from_secs(10), true)
                .await
                .map_err(|e| BackendError::Internal(e.to_string()))?;
        }
        self.sync_server(uuid).await?;
        self.run_install(uuid, true).await
    }

    async fn event_bus(&self, uuid: &str) -> Result<EventBus, BackendError> {
        Ok(self.get_server_arc(uuid).await?.events().clone())
    }

    async fn get_utilization(&self, uuid: &str) -> Result<ServerUtilization, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        Ok(Self::server_to_api_response(&s).utilization)
    }

    async fn is_ignored(&self, uuid: &str, path: &str) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        s.filesystem()
            .is_ignored(&[path])
            .map_err(Self::map_fs_err)
    }

    async fn check_file_upload_allowed(&self, uuid: &str, path: &str) -> Result<(), BackendError> {
        self.is_ignored(uuid, path).await
    }

    async fn check_disk_space_available(
        &self,
        uuid: &str,
        allow_stale: bool,
    ) -> Result<bool, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        tokio::task::spawn_blocking(move || fs.has_space_available(allow_stale))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))
    }

    async fn record_activity(
        &self,
        uuid: &str,
        user: Option<String>,
        ip: String,
        event: &str,
        metadata: serde_json::Value,
    ) {
        let Some(ref db) = self.db else {
            return;
        };
        let db = Arc::clone(db);
        let activity = NewActivity::new(uuid, event)
            .with_user(user)
            .with_ip(ip)
            .with_metadata(metadata);
        let should_prune = self.should_prune_server_activity(uuid);
        let sid = uuid.to_string();
        let event_name = event.to_string();
        tokio::task::spawn_blocking(move || {
            if let Err(err) = db.insert_activity(&activity) {
                tracing::error!(server = %sid, event = %event_name, %err, "activity: failed to save event");
                return;
            }
            if should_prune {
                let _ = db.prune_server_activity(&sid, MAX_STORED_ACTIVITY_PER_SERVER);
            }
        });
    }

    async fn open_file_read(
        &self,
        uuid: &str,
        path: &str,
    ) -> Result<(tokio::fs::File, FileStatResponse), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = path.to_owned();
        let (std_file, stat) = tokio::task::spawn_blocking(move || fs.open_read(&rel))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
            .map_err(Self::map_fs_err)?;
        Ok((tokio::fs::File::from_std(std_file), Self::stat_to_response(stat)))
    }

    async fn open_file_read_or_bytes(
        &self,
        uuid: &str,
        path: &str,
    ) -> Result<(FileReadContent, FileStatResponse), BackendError> {
        const INLINE_READ_LIMIT: u64 = 256 * 1024;
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let (mut std_file, stat) = fs.open_read(&rel).map_err(Self::map_fs_err)?;
            if stat.size <= INLINE_READ_LIMIT {
                let mut data = Vec::with_capacity(stat.size as usize);
                std::io::Read::by_ref(&mut std_file)
                    .take(stat.size)
                    .read_to_end(&mut data)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
                Ok((FileReadContent::Bytes(data), Self::stat_to_response(stat)))
            } else {
                Ok((
                    FileReadContent::Stream(tokio::fs::File::from_std(std_file)),
                    Self::stat_to_response(stat),
                ))
            }
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn read_file(
        &self,
        uuid: &str,
        path: &str,
    ) -> Result<(Vec<u8>, FileStatResponse), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let (mut file, stat) = fs.open_read(&rel).map_err(Self::map_fs_err)?;
            let mut data = Vec::with_capacity(stat.size.min(4 * 1024 * 1024) as usize);
            file.read_to_end(&mut data)
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            Ok((data, Self::stat_to_response(stat)))
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn list_directory(
        &self,
        uuid: &str,
        dir: &str,
    ) -> Result<Vec<FileStatResponse>, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let dir = dir.to_owned();
        let entries = tokio::task::spawn_blocking(move || fs.list_directory(&dir))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
            .map_err(Self::map_fs_err)?;
        Ok(entries.into_iter().map(Self::stat_to_response).collect())
    }

    async fn rename_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<RenameFileEntry>,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let root = root.to_owned();
        tokio::task::spawn_blocking(move || {
            for f in files {
                let from = Self::join_rel(&root, &f.from);
                let to = Self::join_rel(&root, &f.to);
                fs.is_ignored(&[&from, &to]).map_err(Self::map_fs_err)?;
                fs.rename(&from, &to).map_err(Self::map_fs_err)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn copy_file(&self, uuid: &str, location: &str) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let loc = location.to_owned();
        tokio::task::spawn_blocking(move || {
            fs.copy_file_streaming(&loc).map_err(Self::map_fs_err)?;
            Ok(())
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn write_file(&self, uuid: &str, path: &str, data: Vec<u8>) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = path.to_owned();
        tokio::task::spawn_blocking(move || {
            fs.is_ignored(&[&rel]).map_err(Self::map_fs_err)?;
            fs.write_file(&rel, &data).map_err(Self::map_fs_err)
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn write_file_bytes(
        &self,
        uuid: &str,
        path: &str,
        content_length: u64,
        data: Bytes,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = path.to_owned();
        tokio::task::spawn_blocking(move || -> Result<(), BackendError> {
            fs.is_ignored(&[&rel]).map_err(Self::map_fs_err)?;
            let len_i64 = i64::try_from(content_length)
                .map_err(|_| BackendError::DiskSpace("not enough disk space".into()))?;
            if fs.max_disk() < 0 && content_length > 0 {
                return Err(BackendError::DiskSpace("not enough disk space".into()));
            }
            if fs.max_disk() > 0 {
                let existing_size = fs
                    .lstat_file(&rel)
                    .ok()
                    .filter(|st| st.is_file && !st.is_symlink)
                    .map(|st| st.size as i64)
                    .unwrap_or(0);
                let delta = (len_i64 - existing_size).max(0);
                if delta > 0 && !fs.can_fit(delta) {
                    let _ = fs.disk_usage(false);
                    if !fs.can_fit(delta) {
                        return Err(BackendError::DiskSpace("not enough disk space".into()));
                    }
                }
            }
            let mut qw = fs
                .open_write_quota(&rel, true, 0o644)
                .map_err(Self::map_fs_err)?;
            if let Err(err) = qw.write_all(&data) {
                let exceeded = qw.quota_exceeded();
                drop(qw);
                let _ = fs.delete(&rel);
                return if exceeded {
                    Err(BackendError::DiskSpace(err.to_string()))
                } else {
                    Err(BackendError::Internal(err.to_string()))
                };
            }
            qw.finish_and_reconcile().map_err(Self::map_fs_err)?;
            let _ = fs.chown_path(&rel);
            Ok(())
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn write_file_from_stream(
        &self,
        uuid: &str,
        path: &str,
        content_length: Option<u64>,
        mut stream: BoxStream<'static, Result<Bytes, std::io::Error>>,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = path.to_owned();
        fs.is_ignored(&[&rel]).map_err(Self::map_fs_err)?;

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
        let rel_writer = rel.clone();
        let fs_writer = Arc::clone(&fs);

        let writer_handle = tokio::task::spawn_blocking(move || -> Result<(), BackendError> {
            if let Some(len) = content_length {
                let len_i64 = i64::try_from(len)
                    .map_err(|_| BackendError::DiskSpace("not enough disk space".into()))?;
                if fs_writer.max_disk() < 0 && len > 0 {
                    return Err(BackendError::DiskSpace("not enough disk space".into()));
                }
                if fs_writer.max_disk() > 0 {
                    let existing_size = fs_writer
                        .lstat_file(&rel_writer)
                        .ok()
                        .filter(|st| st.is_file && !st.is_symlink)
                        .map(|st| st.size as i64)
                        .unwrap_or(0);
                    let delta = (len_i64 - existing_size).max(0);
                    if delta > 0 && !fs_writer.can_fit(delta) {
                        let _ = fs_writer.disk_usage(false);
                        if !fs_writer.can_fit(delta) {
                            return Err(BackendError::DiskSpace("not enough disk space".into()));
                        }
                    }
                }
            }
            let mut qw = fs_writer
                .open_write_quota(&rel_writer, true, 0o644)
                .map_err(Self::map_fs_err)?;
            let mut written = 0u64;
            while let Some(item) = rx.blocking_recv() {
                let chunk = match item {
                    Ok(b) => b,
                    Err(err) => {
                        drop(qw);
                        let _ = fs_writer.delete(&rel_writer);
                        return Err(BackendError::Internal(err.to_string()));
                    }
                };
                if let Err(err) = qw.write_all(&chunk) {
                    let exceeded = qw.quota_exceeded();
                    drop(qw);
                    let _ = fs_writer.delete(&rel_writer);
                    return if exceeded {
                        Err(BackendError::DiskSpace(err.to_string()))
                    } else {
                        Err(BackendError::Internal(err.to_string()))
                    };
                }
                written += chunk.len() as u64;
            }
            if let Some(expected) = content_length
                && written != expected
            {
                drop(qw);
                let _ = fs_writer.delete(&rel_writer);
                return Err(BackendError::RequestCanceled);
            }
            qw.finish_and_reconcile().map_err(Self::map_fs_err)?;
            let _ = fs_writer.chown_path(&rel_writer);
            Ok(())
        });

        while let Some(chunk) = stream.next().await {
            if tx.send(chunk).await.is_err() {
                break;
            }
        }
        drop(tx);

        writer_handle
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn pull_stream_to_server(
        &self,
        uuid: &str,
        dir: &str,
        filename: &str,
        content_length: u64,
        cancel: CancellationToken,
        progress: Arc<AtomicU64>,
        resp: reqwest::Response,
    ) -> Result<FileStatResponse, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let rel = Self::join_rel(dir, filename);
        fs.is_ignored(&[&rel]).map_err(Self::map_fs_err)?;

        // Check disk space before opening the destination file (zero OS /tmp usage),
        // accounting for any existing regular file that will be overwritten.
        let fs_check = Arc::clone(&fs);
        let rel_check = rel.clone();
        let len_i64 = i64::try_from(content_length)
            .map_err(|_| BackendError::DiskSpace("not enough disk space".into()))?;
        let has_space = tokio::task::spawn_blocking(move || {
            let _ = fs_check.disk_usage(false);
            if fs_check.max_disk() < 0 && len_i64 > 0 {
                return false;
            }
            let existing_size = fs_check
                .lstat_file(&rel_check)
                .ok()
                .filter(|st| st.is_file && !st.is_symlink)
                .map(|st| st.size as i64)
                .unwrap_or(0);
            let delta = (len_i64 - existing_size).max(0);
            fs_check.can_fit(delta)
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?;
        if !has_space {
            return Err(BackendError::DiskSpace(
                "There is not enough disk space available to perform that action.".into(),
            ));
        }

        let fs_open = Arc::clone(&fs);
        let rel_open = rel.clone();
        let qw = tokio::task::spawn_blocking(move || fs_open.open_write_quota(&rel_open, true, 0o644))
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
            .map_err(Self::map_fs_err)?;

        match downloader::stream_response_to_writer(resp, content_length, cancel, progress, qw).await
        {
            Ok(_written) => {
                let fs_fin = Arc::clone(&fs);
                let rel_fin = rel.clone();
                let stat = tokio::task::spawn_blocking(move || {
                    let _ = fs_fin.chown_path(&rel_fin);
                    fs_fin.stat_file(&rel_fin).map_err(Self::map_fs_err)
                })
                .await
                .map_err(|e| BackendError::Internal(e.to_string()))??;
                Ok(Self::stat_to_response(stat))
            }
            Err(err) => {
                let fs_del = Arc::clone(&fs);
                let rel_del = rel.clone();
                let _ = tokio::task::spawn_blocking(move || fs_del.delete(&rel_del)).await;
                Err(match err {
                    DownloadError::Cancelled => BackendError::RequestCanceled,
                    DownloadError::Io(ioe)
                        if ioe.to_string().to_ascii_lowercase().contains("disk space") =>
                    {
                        BackendError::DiskSpace(ioe.to_string())
                    }
                    other => BackendError::Internal(other.to_string()),
                })
            }
        }
    }

    async fn write_download(
        &self,
        uuid: &str,
        path: &str,
        file: std::fs::File,
        size: u64,
    ) -> Result<FileStatResponse, BackendError> {
        let server = self.get_server_arc(uuid).await?;
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let fs = server.filesystem();
            fs.write_reader(&path, file, size).map_err(Self::map_fs_err)?;
            let stat = fs.stat_file(&path).map_err(Self::map_fs_err)?;
            Ok(Self::stat_to_response(stat))
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn create_directory(
        &self,
        uuid: &str,
        name: &str,
        path: &str,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let name = name.to_owned();
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let combined = Self::join_rel(&path, &name);
            fs.is_ignored(&[&combined]).map_err(Self::map_fs_err)?;
            fs.create_directory(&name, &path).map_err(Self::map_fs_err)
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn delete_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<String>,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let root = root.to_owned();
        tokio::task::spawn_blocking(move || {
            for f in files {
                let rel = Self::join_rel(&root, &f);
                fs.is_ignored(&[&rel]).map_err(Self::map_fs_err)?;
                fs.delete(&rel).map_err(Self::map_fs_err)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn compress_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<String>,
    ) -> Result<FileStatResponse, BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let root = root.to_owned();
        let backups_cfg = self.config.read().await.system.backups.clone();
        let opts = CompressOptions {
            skip_denylisted: true,
            write_limit_bytes_per_sec: if backups_cfg.write_limit > 0 {
                (backups_cfg.write_limit as u64).saturating_mul(1024 * 1024)
            } else {
                0
            },
            compression_level: Some(backups_cfg.compression_level),
        };
        let st = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = files.iter().map(String::as_str).collect();
            fs.compress_files_with_options(&root, &refs, opts)
                .map_err(Self::map_fs_err)
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))??;
        Ok(Self::stat_to_response(st))
    }

    async fn decompress_file(
        &self,
        uuid: &str,
        root: &str,
        file: &str,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let root = root.to_owned();
        let file = file.to_owned();
        tokio::task::spawn_blocking(move || {
            fs.space_available_for_decompression(&root, &file)
                .map_err(Self::map_fs_err)?;
            fs.decompress_file(&root, &file).map_err(Self::map_fs_err)
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn chmod_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<ChmodFileEntry>,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let fs = Arc::clone(s.filesystem());
        let root = root.to_owned();
        tokio::task::spawn_blocking(move || {
            for entry in files {
                let rel = Self::join_rel(&root, &entry.file);
                let mode = u32::from_str_radix(&entry.mode, 8)
                    .map_err(|_| BackendError::BadRequest("Invalid file mode.".to_string()))?;
                fs.chmod_file_nofollow(&rel, mode)
                    .map_err(Self::map_fs_err)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
    }

    async fn create_backup(
        &self,
        uuid: &str,
        adapter: &str,
        backup_uuid: &str,
        ignore: &str,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let sys_cfg = self.config.read().await.system.clone();
        let backup_dir = sys_cfg.backup_directory.clone();
        let opts = BackupOptions {
            write_limit_bytes_per_sec: if sys_cfg.backups.write_limit > 0 {
                (sys_cfg.backups.write_limit as u64).saturating_mul(1024 * 1024)
            } else {
                0
            },
            compression_level: sys_cfg.backups.compression_level.clone(),
            cancel: Some(s.cancel_token()),
        };

        let result = if adapter == "s3" {
            let s3 = S3Backup::new(backup_uuid, ignore, backup_dir.clone());
            s3.generate_with_options(
                Arc::clone(s.filesystem()),
                &self.panel,
                Some(&self.s3_http),
                ignore,
                opts,
            )
            .await
        } else {
            let backup = LocalBackup::new(backup_uuid, ignore, backup_dir.clone());
            let fs = Arc::clone(s.filesystem());
            tokio::task::spawn_blocking(move || {
                backup.generate_with_options(&fs, &backup.ignore, &opts)
            })
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?
        };

        match result {
            Ok(details) => {
                let req = PanelBackupRequest {
                    checksum: details.checksum,
                    checksum_type: details.checksum_type,
                    size: details.size as i64,
                    successful: true,
                    parts: details
                        .parts
                        .into_iter()
                        .map(|p| PanelBackupPart {
                            etag: p.etag,
                            part_number: p.part_number,
                        })
                        .collect(),
                };
                if let Err(e) = self.panel.set_backup_status(backup_uuid, &req).await {
                    if adapter == "wings" {
                        let _ = LocalBackup::new(backup_uuid, "", backup_dir).remove();
                    }
                    return Err(BackendError::Internal(e.to_string()));
                }
                s.events().publish(ServerEvent::BackupCompleted(
                    crate::events::BackupCompletedPayload {
                        uuid: backup_uuid.to_owned(),
                        is_successful: true,
                        checksum: req.checksum,
                        checksum_type: req.checksum_type,
                        file_size: details.size,
                    },
                ));
                Ok(())
            }
            Err(e) => {
                let req = PanelBackupRequest {
                    checksum: String::new(),
                    checksum_type: String::new(),
                    size: 0,
                    successful: false,
                    parts: Vec::new(),
                };
                let _ = self.panel.set_backup_status(backup_uuid, &req).await;
                s.events().publish(ServerEvent::BackupCompleted(
                    crate::events::BackupCompletedPayload {
                        uuid: backup_uuid.to_owned(),
                        is_successful: false,
                        checksum: String::new(),
                        checksum_type: "sha1".into(),
                        file_size: 0,
                    },
                ));
                Err(Self::map_server_err(e))
            }
        }
    }

    async fn restore_backup(
        &self,
        uuid: &str,
        adapter: &str,
        backup_uuid: &str,
        truncate: bool,
        download_url: Option<String>,
    ) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        let system = self.config.read().await.system.clone();

        // Acquire restoring lock BEFORE locating local backup or fetching S3 headers
        // (matching Go router_server_backup.go:123-136).
        if !s.start_restoring() {
            return Err(BackendError::InProgress);
        }

        let setup_res: Result<(backup::RestoreSource, Option<Arc<dyn ProcessEnvironment>>), BackendError> =
            async {
                let source = match adapter {
                    "wings" => {
                        let backup = LocalBackup::new(backup_uuid, "", system.backup_directory.clone());
                        backup.locate().map_err(|e| {
                            if e.to_string().to_ascii_lowercase().contains("not found")
                                || e.to_string().to_ascii_lowercase().contains("cannot find")
                                || !backup.path().exists()
                            {
                                BackendError::FileNotFound
                            } else {
                                Self::map_server_err(e)
                            }
                        })?;
                        backup::RestoreSource::Local(
                            std::fs::File::open(backup.path())
                                .map_err(|_| BackendError::FileNotFound)?,
                        )
                    }
                    "s3" => {
                        let url = download_url
                            .filter(|u| !u.is_empty())
                            .ok_or_else(|| {
                                BackendError::BadRequest(
                                    "The download_url field is required when the backup adapter is set to S3.".into(),
                                )
                            })?;
                        // Enforce 30s response header timeout, SSRF allowlist, max 10 redirects, and strict 200 OK.
                        let response = tokio::time::timeout(
                            S3_RESTORE_HEADER_TIMEOUT,
                            downloader::fetch_with_redirects(
                                &url,
                                &system.backups.restore_host_allowlist,
                                S3_RESTORE_MAX_REDIRECTS,
                            ),
                        )
                        .await
                        .map_err(|_| {
                            BackendError::BadRequest("timed out connecting to backup download URL".into())
                        })?
                        .map_err(|e| BackendError::BadRequest(e.to_string()))?;

                        if response.status() != reqwest::StatusCode::OK {
                            return Err(BackendError::BadRequest(format!(
                                "The provided backup link returned an invalid response status: {}",
                                response.status()
                            )));
                        }
                        let raw_ct = response
                            .headers()
                            .get(reqwest::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let content_type = raw_ct
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        if !matches!(content_type.as_str(), "application/gzip" | "application/x-gzip") {
                            return Err(BackendError::BadRequest(format!(
                                "The provided backup link is not a supported content type. \"{raw_ct}\" is not application/x-gzip."
                            )));
                        }
                        backup::RestoreSource::Remote(response)
                    }
                    _ => return Err(BackendError::BadRequest("invalid backup adapter".into())),
                };

                let env = if s.state() != ProcessState::Offline {
                    Some(self.get_or_create_env(&s).await?)
                } else {
                    None
                };
                Ok((source, env))
            }
            .await;

        let (source, env) = match setup_res {
            Ok(v) => v,
            Err(err) => {
                s.set_restoring(false);
                return Err(err);
            }
        };

        let restore_opts = RestoreOptions {
            write_limit_bytes_per_sec: if system.backups.write_limit > 0 {
                (system.backups.write_limit as u64).saturating_mul(1024 * 1024)
            } else {
                0
            },
            cancel: Some(s.cancel_token()),
            uid: if !system.user.rootless.enabled
                && (system.user.uid > 0 || system.user.gid > 0)
            {
                Some(system.user.uid)
            } else {
                None
            },
            gid: if !system.user.rootless.enabled
                && (system.user.uid > 0 || system.user.gid > 0)
            {
                Some(system.user.gid)
            } else {
                None
            },
            rootless: system.user.rootless.enabled,
        };

        let panel = self.panel.clone();
        let id = backup_uuid.to_string();
        let is_local = adapter == "wings";
        tokio::spawn(async move {
            let result = async {
                if let Some(env) = env {
                    if let Err(e) = env.wait_for_stop(Duration::from_secs(120), false).await
                        && !is_docker_not_found(&e.to_string())
                    {
                        return Err(ServerError::Environment(e.to_string()));
                    }
                }
                source
                    .restore_with_options(
                        Arc::clone(s.filesystem()),
                        truncate,
                        s.events().clone(),
                        restore_opts,
                    )
                    .await
            }
            .await;

            // Notify Panel BEFORE unlocking and emitting WS completion events
            // (matching Go server/backup.go:140-144 + router_server_backup.go:154-157,208-211).
            if let Err(err) = panel.send_restoration_status(&id, result.is_ok()).await {
                tracing::error!(%err, backup = %id, "failed to notify Panel of backup restoration status");
            }
            if let Err(err) = result {
                tracing::error!(%err, backup = %id, "backup restoration failed");
            }
            let done_msg = if is_local {
                "Completed server restoration from local backup."
            } else {
                "Completed server restoration from S3 backup."
            };
            s.events()
                .publish(ServerEvent::DaemonMessage(done_msg.to_string()));
            s.events()
                .publish(ServerEvent::BackupRestoreCompleted(String::new()));
            s.set_restoring(false);
        });
        Ok(())
    }

    async fn delete_backup(&self, backup_uuid: &str) -> Result<(), BackendError> {
        let backup_dir = self.config.read().await.system.backup_directory.clone();
        let backup = LocalBackup::new(backup_uuid, "", backup_dir);
        backup.validate_identifier().map_err(Self::map_server_err)?;
        let path = backup.path();
        if !path.exists() {
            return Err(BackendError::FileNotFound);
        }
        backup.locate().map_err(Self::map_server_err)?;
        std::fs::remove_file(&path).map_err(|e| BackendError::Internal(e.to_string()))
    }

    async fn open_local_backup_read(
        &self,
        _uuid: &str,
        backup_uuid: &str,
    ) -> Result<(tokio::fs::File, u64, String), BackendError> {
        let backup_dir = self.config.read().await.system.backup_directory.clone();
        let backup = LocalBackup::new(backup_uuid, "", backup_dir);
        backup.validate_identifier().map_err(Self::map_server_err)?;
        let path = backup.path();
        if !path.exists() {
            return Err(BackendError::FileNotFound);
        }
        let meta = backup.locate().map_err(Self::map_server_err)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{backup_uuid}.tar.gz"));
        let file = tokio::fs::File::open(&path)
            .await
            .map_err(|_| BackendError::FileNotFound)?;
        Ok((file, meta.len(), name))
    }

    async fn read_local_backup(&self, backup_uuid: &str) -> Result<(Vec<u8>, String), BackendError> {
        let backup_dir = self.config.read().await.system.backup_directory.clone();
        let backup = LocalBackup::new(backup_uuid, "", backup_dir);
        backup.validate_identifier().map_err(Self::map_server_err)?;
        let path = backup.path();
        if !path.exists() {
            return Err(BackendError::FileNotFound);
        }
        backup.locate().map_err(Self::map_server_err)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{backup_uuid}.tar.gz"));
        let bytes = std::fs::read(&path).map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok((bytes, name))
    }

    async fn start_transfer(&self, uuid: &str, url: &str, token: &str) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        if url.is_empty() || token.is_empty() {
            return Err(BackendError::BadRequest(
                "missing transfer URL or token".into(),
            ));
        }
        if !s.start_transferring() {
            return Err(BackendError::InProgress);
        }
        if s.state() != ProcessState::Offline {
            let stop = async {
                self.get_or_create_env(&s)
                    .await?
                    .wait_for_stop(Duration::from_secs(15), false)
                    .await
                    .map_err(|e| BackendError::Internal(e.to_string()))
            }
            .await;
            if let Err(err) = stop
                && !is_docker_not_found(&err.to_string())
            {
                s.set_transferring(false);
                return Err(err);
            }
        }

        let tr = Arc::new(Transfer::new(uuid, s.events().clone()));
        if !self.outgoing_transfers.add(Arc::clone(&tr)) {
            tr.cancel();
            s.set_transferring(false);
            return Err(BackendError::InProgress);
        }

        let target_url = url.to_string();
        let target_token = token.to_string();
        let http = self.transfer_http.clone();
        let panel = self.panel.clone();
        let transfers = Arc::clone(&self.outgoing_transfers);
        let srv = Arc::clone(&s);
        let sid = uuid.to_string();

        tokio::spawn(async move {
            let res = transfer::archive_and_send_with_client(
                &srv,
                &target_url,
                &target_token,
                &http,
                &tr,
                transfer::TRANSFER_PROGRESS_INTERVAL,
            )
            .await;
            transfers.remove(&tr);
            if let Err(e) = res {
                let _ = panel.set_transfer_status(&sid, false).await;
                srv.events()
                    .publish(ServerEvent::TransferStatus("failure".into()));
                srv.set_transferring(false);
                if tr.is_cancelled() {
                    tracing::debug!(server = %sid, "outgoing transfer canceled");
                    tr.send_message("Canceled.");
                } else {
                    tracing::error!(server = %sid, error = %e, "outgoing transfer failed");
                }
            }
        });

        Ok(())
    }

    async fn cancel_transfer(&self, uuid: &str) -> Result<(), BackendError> {
        let s = self.get_server_arc(uuid).await?;
        if !s.is_transferring() {
            return Err(BackendError::InProgress);
        }
        let tr = self
            .outgoing_transfers
            .get(uuid)
            .ok_or(BackendError::InProgress)?;
        tr.cancel();
        Ok(())
    }

    async fn accept_incoming_transfer_stream(
        &self,
        uuid: &str,
        archive_reader: Box<dyn Read + Send>,
        cancel: CancellationToken,
    ) -> Result<(), BackendError> {
        let raw = self
            .panel
            .get_server_configuration(uuid)
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let (cfg, process) = Self::parse_server_strict(uuid, raw)?;
        let sys = self.config.read().await.system.clone();
        let data = sys.data.clone();
        let target = data.join(uuid);
        if target.exists()
            || self.manager.get(uuid).await.is_some()
            || self.pending_incoming.read().await.contains_key(uuid)
        {
            return Err(BackendError::Conflict);
        }
        std::fs::create_dir_all(&data).map_err(|e| BackendError::Internal(e.to_string()))?;
        let staging =
            tempfile::tempdir_in(&data).map_err(|e| BackendError::Internal(e.to_string()))?;

        let restore_opts = RestoreOptions {
            write_limit_bytes_per_sec: 0,
            cancel: Some(cancel.clone()),
            uid: if !sys.user.rootless.enabled && (sys.user.uid > 0 || sys.user.gid > 0) {
                Some(sys.user.uid)
            } else {
                None
            },
            gid: if !sys.user.rootless.enabled && (sys.user.uid > 0 || sys.user.gid > 0) {
                Some(sys.user.gid)
            } else {
                None
            },
            rootless: sys.user.rootless.enabled,
        };

        let staging_path = staging.path().to_path_buf();
        let disk_limit = cfg.disk_space_bytes();
        let denylist = cfg.egg.file_denylist.clone();
        tokio::task::spawn_blocking(move || {
            let fs = crate::server::filesystem::Filesystem::new(staging_path, disk_limit, &denylist)?;
            backup::restore_from_reader_with_options(
                &fs,
                archive_reader,
                false,
                &restore_opts,
                |_| {},
            )
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
        .map_err(Self::map_server_err)?;

        if cancel.is_cancelled() {
            return Err(BackendError::Conflict);
        }

        // Hold staging dir until checksum is verified and finish_incoming_transfer(true) renames
        // it to `target` and constructs `Server` directly against the final target directory
        // (preserving UnixFS dirfd validity).
        self.pending_incoming.write().await.insert(
            uuid.to_string(),
            PendingIncomingTransfer {
                cfg,
                process,
                staging,
                target,
                cancel,
            },
        );
        Ok(())
    }

    async fn finish_incoming_transfer(
        &self,
        uuid: &str,
        successful: bool,
    ) -> Result<(), BackendError> {
        let pending = self.pending_incoming.write().await.remove(uuid);
        let Some(pending) = pending else {
            // No staged transfer (e.g. failed before stream extraction or legacy path):
            // just report status to Panel.
            self.report_transfer(uuid, successful).await;
            return Ok(());
        };

        if !successful || pending.cancel.is_cancelled() {
            drop(pending.staging);
            let _ = std::fs::remove_dir_all(&pending.target);
            self.report_transfer(uuid, false).await;
            return Ok(());
        }

        // Commit staged files -> target directory (atomic rename), THEN construct Server
        // against the real target directory, register in manager, and create Docker env.
        let mut created_server: Option<Arc<Server>> = None;
        let commit_res: Result<Arc<Server>, BackendError> = async {
            if pending.target.exists() {
                return Err(BackendError::Conflict);
            }
            let staged_path = pending.staging.keep();
            if let Err(err) = std::fs::rename(&staged_path, &pending.target) {
                let _ = std::fs::remove_dir_all(&staged_path);
                return Err(BackendError::Internal(err.to_string()));
            }
            let server = Arc::new(
                Server::new(pending.cfg, &pending.target, EventBus::new(256))
                    .map_err(Self::map_server_err)?,
            );
            if let Some(pc) = pending.process {
                server.set_process_configuration(pc);
            }
            server.set_transferring(true);
            self.wire_server_hooks(&server);
            created_server = Some(Arc::clone(&server));

            if !self.manager.add_if_missing(Arc::clone(&server)).await {
                return Err(BackendError::Conflict);
            }
            let env = self.get_or_create_env(&server).await?;
            env.create()
                .await
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            if pending.cancel.is_cancelled() {
                return Err(BackendError::Conflict);
            }
            Ok(server)
        }
        .await;

        let server = match commit_res {
            Ok(s) => s,
            Err(err) => {
                if let Some(s) = created_server {
                    s.events()
                        .publish(ServerEvent::TransferStatus("failure".to_string()));
                    s.cleanup_for_destroy();
                }
                self.manager.remove(uuid).await;
                let removed_env = self.environments.write().await.remove(uuid);
                if let Some(env) = removed_env {
                    let _ = env.destroy().await;
                }
                let _ = std::fs::remove_dir_all(&pending.target);
                self.report_transfer(uuid, false).await;
                return Err(err);
            }
        };

        // Match Go `completeIncomingTransfer` (router_transfer.go:279-286):
        // Notify Panel FIRST, then clear transferring lock and emit TransferStatus("success").
        self.report_transfer(uuid, true).await;
        server.set_transferring(false);
        server
            .events()
            .publish(ServerEvent::TransferStatus("success".to_string()));
        Ok(())
    }

    async fn accept_incoming_transfer(
        &self,
        uuid: &str,
        archive: transfer::TransferReader,
    ) -> Result<(), BackendError> {
        let cancel = archive.cancel.clone();
        self.accept_incoming_transfer_stream(uuid, Box::new(archive), cancel)
            .await?;
        self.finish_incoming_transfer(uuid, true).await
    }

    async fn report_transfer(&self, uuid: &str, successful: bool) {
        if let Err(err) = self.panel.set_transfer_status(uuid, successful).await {
            tracing::error!(server = %uuid, %err, "transfer callback failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiConfig, DockerConfig, SftpConfig, SystemConfig};
    use tempfile::TempDir;

    #[tokio::test]
    async fn container_mounts_include_server_data_and_machine_id_only_by_default() {
        let dir = TempDir::new().unwrap();
        let mut config = Configuration::default();
        config.system.machine_id.directory = dir.path().into();
        let mut cfg = ServerConfiguration {
            uuid: uuid::Uuid::new_v4().to_string(),
            ..Default::default()
        };
        cfg.mounts.push(crate::server::configuration::Mount {
            source: dir.path().to_string_lossy().into_owned(),
            target: "/custom".into(),
            read_only: true,
        });
        let root = dir.path().join("data");
        let server = Server::new(cfg.clone(), &root, EventBus::default()).unwrap();
        let mounts = server_mounts(&server, &cfg, &config).unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].target, "/home/container");
        assert_eq!(Path::new(&mounts[0].source), root);
        assert_eq!(mounts[1].target, "/etc/machine-id");
        assert!(mounts[1].read_only);
        assert_eq!(
            std::fs::read_to_string(&mounts[1].source).unwrap().trim(),
            cfg.uuid.replace('-', "")
        );
    }

    #[tokio::test]
    async fn wings_server_backend_crud_files_and_backup() {
        let dir = TempDir::new().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = format!("http://{}", listener.local_addr().unwrap());
        let rejected = uuid::Uuid::new_v4().to_string();
        let failed_path = format!("/api/remote/backups/{rejected}");
        let app = axum::Router::new()
            .route(
                &failed_path,
                axum::routing::post(|| async { axum::http::StatusCode::BAD_REQUEST }),
            )
            .route(
                "/api/remote/servers/{id}",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "settings": {"skip_egg_scripts": true},
                        "process_configuration": {"startup": {"done": ["regex:^Ready"]}}
                    }))
                }),
            )
            .route(
                "/api/remote/servers/{id}/install",
                axum::routing::post(|| async { axum::http::StatusCode::NO_CONTENT }),
            )
            .route(
                "/api/remote/backups/{id}",
                axum::routing::post(|| async { axum::http::StatusCode::NO_CONTENT }),
            )
            .route(
                "/api/remote/backups/{id}/restore",
                axum::routing::post(|| async { axum::http::StatusCode::NO_CONTENT }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let cfg = Configuration {
            token_id: "id".to_string(),
            token: "secret".to_string(),
            api: ApiConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
                ..Default::default()
            },
            system: SystemConfig {
                root_directory: dir.path().to_path_buf(),
                log_directory: dir.path().join("logs"),
                data: dir.path().join("volumes"),
                archive_directory: dir.path().join("archives"),
                backup_directory: dir.path().join("backups"),
                sftp: SftpConfig::default(),
                ..Default::default()
            },
            docker: DockerConfig::default(),
            remote,
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.system.data).unwrap();
        std::fs::create_dir_all(&cfg.system.backup_directory).unwrap();

        let db = Arc::new(Database::open_in_memory().unwrap());
        let bus = EventBus::new(32);
        let mgr = Arc::new(ServerManager::new(bus));
        let panel = PanelClient::new(&cfg.remote, &cfg.token_id, &cfg.token);
        let backend = WingsServerBackend::new(
            mgr,
            Arc::new(RwLock::new(cfg)),
            panel,
            Some(Arc::clone(&db)),
        );

        let srv_id = uuid::Uuid::new_v4().to_string();
        backend
            .create_server(CreateServerRequest {
                uuid: srv_id.clone(),
                start_on_completion: false,
                suspended: false,
                configuration: serde_json::Value::Null,
            })
            .await
            .unwrap();

        assert!(backend.server_exists(&srv_id).await);
        let server = backend.get_server_arc(&srv_id).await.unwrap();
        let mut rx = server.events().subscribe();
        let another = uuid::Uuid::new_v4().to_string();
        backend
            .create_server(CreateServerRequest {
                uuid: another.clone(),
                start_on_completion: false,
                suspended: false,
                configuration: serde_json::Value::Null,
            })
            .await
            .unwrap();
        backend.install_server(&another).await.unwrap();
        assert!(rx.try_recv().is_err());

        // Verify activity recording persists to SQLite.
        backend
            .record_activity(
                &srv_id,
                Some("user-1".into()),
                "127.0.0.1:4444".into(),
                "server:console.command",
                serde_json::json!({"command": "say hi"}),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(db.count_server_activity(&srv_id).unwrap(), 1);

        let docker = DockerEnvironment::with_client(
            &srv_id,
            DockerMetadata {
                image: "test".into(),
                stop: ProcessStopConfiguration::None,
            },
            EnvironmentConfiguration::default(),
            DockerRuntimeConfig::default(),
            bollard::Docker::connect_with_http_defaults().unwrap(),
        );
        let env: Arc<dyn ProcessEnvironment> = Arc::new(docker);
        backend.register_environment(&srv_id, env.clone()).await;
        env.set_state(ProcessState::Starting);
        env.events().publish(EnvironmentEvent::Resources(
            crate::environment::Stats {
                memory_bytes: 1234,
                uptime: 56,
                ..Default::default()
            },
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(rx.recv().await.unwrap(), ServerEvent::Stats(_)) {}
        })
        .await
        .unwrap();
        assert_eq!(server.proc_usage().stats.memory_bytes, 1234);
        assert_eq!(server.state(), ProcessState::Starting);
        backend.environments.write().await.remove(&srv_id);
        server.on_console_output(b"Ready");
        assert_eq!(server.state(), ProcessState::Running);
        backend
            .write_file(&srv_id, "/hello.txt", b"wings".to_vec())
            .await
            .unwrap();
        let (data, stat) = backend.read_file(&srv_id, "/hello.txt").await.unwrap();
        assert_eq!(data, b"wings");
        assert_eq!(stat.name, "hello.txt");

        let backup_id = uuid::Uuid::new_v4().to_string();
        backend
            .create_backup(&srv_id, "wings", &backup_id, "")
            .await
            .unwrap();
        let (bk_bytes, _) = backend.read_local_backup(&backup_id).await.unwrap();
        assert!(!bk_bytes.is_empty());
        assert!(
            backend
                .create_backup(&srv_id, "wings", &rejected, "")
                .await
                .is_err()
        );
        assert!(!dir.path().join("backups").join(format!("{rejected}.tar.gz")).exists());
        server.set_state(ProcessState::Offline);
        backend
            .write_file(&srv_id, "/hello.txt", b"changed".to_vec())
            .await
            .unwrap();
        backend
            .restore_backup(&srv_id, "wings", &backup_id, true, None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(rx.recv().await.unwrap(), ServerEvent::BackupRestoreCompleted(_)) {}
        })
        .await
        .unwrap();
        assert_eq!(
            backend.read_file(&srv_id, "/hello.txt").await.unwrap().0,
            b"wings"
        );
        backend.delete_backup(&backup_id).await.unwrap();

        // Register a mock env to deterministically verify delete_server destroys container,
        // emits TransferStatus("completed") before Deleted, clears DB activity, and removes server.
        let mock_env = Arc::new(MockProcessEnv::new(ProcessState::Offline));
        backend
            .register_environment(&srv_id, mock_env.clone())
            .await;
        server.set_transferring(true);
        backend.delete_server(&srv_id).await.unwrap();
        assert!(mock_env.destroyed.load(Ordering::Acquire));
        assert!(!backend.server_exists(&srv_id).await);
        assert_eq!(db.count_server_activity(&srv_id).unwrap(), 0);
    }

    struct MockProcessEnv {
        cfg: EnvironmentConfiguration,
        events: crate::environment::EnvironmentEventBus,
        state: Mutex<ProcessState>,
        created: AtomicBool,
        destroyed: AtomicBool,
        started: AtomicBool,
        stopped: AtomicBool,
        in_situ_updated: AtomicBool,
        exit_code: AtomicU64,
    }

    impl MockProcessEnv {
        fn new(initial: ProcessState) -> Self {
            Self {
                cfg: EnvironmentConfiguration::default(),
                events: crate::environment::EnvironmentEventBus::new(64),
                state: Mutex::new(initial),
                created: AtomicBool::new(false),
                destroyed: AtomicBool::new(false),
                started: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                in_situ_updated: AtomicBool::new(false),
                exit_code: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl ProcessEnvironment for MockProcessEnv {
        fn env_type(&self) -> &str {
            "mock"
        }
        fn config(&self) -> &EnvironmentConfiguration {
            &self.cfg
        }
        fn update_metadata(&self, _metadata: DockerMetadata) {}
        fn events(&self) -> &crate::environment::EnvironmentEventBus {
            &self.events
        }
        async fn exists(&self) -> Result<bool, crate::system::WingsError> {
            Ok(true)
        }
        async fn is_running(&self) -> Result<bool, crate::system::WingsError> {
            Ok(matches!(
                self.state(),
                ProcessState::Running | ProcessState::Starting
            ))
        }
        async fn in_situ_update(&self) -> Result<(), crate::system::WingsError> {
            self.in_situ_updated.store(true, Ordering::Release);
            Ok(())
        }
        async fn on_before_start(&self) -> Result<(), crate::system::WingsError> {
            Ok(())
        }
        async fn start(&self) -> Result<(), crate::system::WingsError> {
            self.started.store(true, Ordering::Release);
            self.set_state(ProcessState::Running);
            Ok(())
        }
        async fn stop(&self) -> Result<(), crate::system::WingsError> {
            self.stopped.store(true, Ordering::Release);
            self.set_state(ProcessState::Offline);
            Ok(())
        }
        async fn wait_for_stop(
            &self,
            _duration: Duration,
            _terminate: bool,
        ) -> Result<(), crate::system::WingsError> {
            self.stopped.store(true, Ordering::Release);
            self.set_state(ProcessState::Stopping);
            self.set_state(ProcessState::Offline);
            Ok(())
        }
        async fn terminate(&self, _signal: &str) -> Result<(), crate::system::WingsError> {
            self.stopped.store(true, Ordering::Release);
            self.set_state(ProcessState::Offline);
            Ok(())
        }
        async fn destroy(&self) -> Result<(), crate::system::WingsError> {
            self.destroyed.store(true, Ordering::Release);
            self.set_state(ProcessState::Offline);
            Ok(())
        }
        async fn exit_state(&self) -> Result<(u32, bool), crate::system::WingsError> {
            Ok((self.exit_code.load(Ordering::Acquire) as u32, false))
        }
        async fn create(&self) -> Result<(), crate::system::WingsError> {
            self.created.store(true, Ordering::Release);
            Ok(())
        }
        async fn attach(&self) -> Result<(), crate::system::WingsError> {
            Ok(())
        }
        async fn send_command(&self, _cmd: &str) -> Result<(), crate::system::WingsError> {
            Ok(())
        }
        async fn read_log(&self, _lines: usize) -> Result<Vec<String>, crate::system::WingsError> {
            Ok(Vec::new())
        }
        fn state(&self) -> ProcessState {
            *self.state.lock().unwrap()
        }
        fn set_state(&self, state: ProcessState) {
            let mut guard = self.state.lock().unwrap();
            if *guard != state {
                *guard = state;
                self.events.publish(EnvironmentEvent::StateChange(state));
            }
        }
        async fn uptime(&self) -> Result<i64, crate::system::WingsError> {
            Ok(0)
        }
        fn set_log_callback(&self, _cb: Option<crate::environment::LogCallback>) {}
    }

    struct MockSftpCanceller {
        cancelled_servers: Mutex<Vec<String>>,
    }

    impl MockSftpCanceller {
        fn new() -> Self {
            Self {
                cancelled_servers: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl SftpCanceller for MockSftpCanceller {
        async fn cancel_user(&self, _user_uuid: &str) {}
        async fn cancel_server(&self, server_uuid: &str) {
            self.cancelled_servers
                .lock()
                .unwrap()
                .push(server_uuid.to_string());
        }
    }

    #[tokio::test]
    async fn server_mounts_resolves_missing_path_under_allowed_root_and_warns_on_disallowed() {
        // /tmp is world-writable and must fail the Unix mount parent check.
        #[cfg(unix)]
        let dir = TempDir::new_in(std::env::home_dir().unwrap()).unwrap();
        #[cfg(not(unix))]
        let dir = TempDir::new().unwrap();
        let allowed_root = dir.path().join("allowed");
        std::fs::create_dir_all(&allowed_root).unwrap();
        let missing_sub = allowed_root.join("nested").join("does_not_exist_yet");
        let disallowed = dir.path().join("outside");
        std::fs::create_dir_all(&disallowed).unwrap();

        let mut config = Configuration::default();
        config.system.machine_id.enable = false;
        #[cfg(unix)]
        {
            config.system.user.uid = unsafe { libc::geteuid() };
        }
        config.allowed_mounts = vec![allowed_root.to_string_lossy().into_owned()];

        let mut cfg = ServerConfiguration {
            uuid: uuid::Uuid::new_v4().to_string(),
            ..Default::default()
        };
        cfg.mounts.push(crate::server::configuration::Mount {
            source: missing_sub.to_string_lossy().into_owned(),
            target: "/mnt/missing".into(),
            read_only: false,
        });
        cfg.mounts.push(crate::server::configuration::Mount {
            source: disallowed.to_string_lossy().into_owned(),
            target: "/mnt/blocked".into(),
            read_only: true,
        });

        let root = dir.path().join("data");
        let server = Server::new(cfg.clone(), &root, EventBus::new(32)).unwrap();
        let mut rx = server.events().subscribe();

        let mounts = server_mounts(&server, &cfg, &config).unwrap();
        // Default /home/container + allowed missing_sub; disallowed must be skipped.
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[1].target, "/mnt/missing");
        assert!(mounts[1].source.ends_with("does_not_exist_yet"));

        let mut saw_warning = false;
        while let Ok(ev) = rx.try_recv() {
            if let ServerEvent::ConsoleOutput(msg) = ev
                && msg.contains("Skipped the mount for /mnt/blocked, ask an administrator to check the Wings logs.")
            {
                saw_warning = true;
            }
        }
        assert!(saw_warning, "expected Go-parity skipped mount console warning");
    }

    #[tokio::test]
    async fn delete_server_emits_transfer_completed_before_deleted_and_cancels_sessions() {
        let dir = TempDir::new().unwrap();
        let srv_id = uuid::Uuid::new_v4().to_string();
        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        std::fs::create_dir_all(&cfg.system.data).unwrap();

        let db = Arc::new(Database::open_in_memory().unwrap());
        let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
        let backend = WingsServerBackend::new(
            Arc::clone(&mgr),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new("http://127.0.0.1:1", "id", "tok"),
            Some(Arc::clone(&db)),
        );
        let sftp = Arc::new(MockSftpCanceller::new());
        let ws = WebsocketRegistry::new();
        let ws_rx = ws.try_push(&srv_id, "conn-1", "user-1", 10).await.unwrap();
        backend.set_sftp_canceller(sftp.clone());
        backend.set_ws_registry(ws);

        let scfg = ServerConfiguration {
            uuid: srv_id.clone(),
            ..Default::default()
        };
        let server = Arc::new(
            Server::new(scfg, cfg.system.data.join(&srv_id), EventBus::new(32)).unwrap(),
        );
        server.set_transferring(true);
        backend.wire_server_hooks(&server);
        mgr.add_if_missing(Arc::clone(&server)).await;

        let env = Arc::new(MockProcessEnv::new(ProcessState::Running));
        backend.register_environment(&srv_id, env.clone()).await;

        backend
            .record_activity(
                &srv_id,
                Some("u1".into()),
                "127.0.0.1".into(),
                "server:power.start",
                serde_json::json!({}),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(db.count_server_activity(&srv_id).unwrap(), 1);

        let mut rx = server.events().subscribe();
        backend.delete_server(&srv_id).await.unwrap();

        assert!(env.destroyed.load(Ordering::Acquire));
        assert!(*ws_rx.borrow());
        assert_eq!(
            sftp.cancelled_servers.lock().unwrap().as_slice(),
            &[srv_id.clone()]
        );
        assert_eq!(db.count_server_activity(&srv_id).unwrap(), 0);
        assert!(!backend.server_exists(&srv_id).await);

        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        let pos_transfer = events
            .iter()
            .position(|e| matches!(e, ServerEvent::TransferStatus(s) if s == "completed"))
            .expect("TransferStatus(completed) must be emitted");
        let pos_deleted = events
            .iter()
            .position(|e| matches!(e, ServerEvent::Deleted(_)))
            .expect("Deleted must be emitted");
        assert!(pos_transfer < pos_deleted);
    }

    #[tokio::test]
    async fn incoming_transfer_stream_stages_commits_and_rolls_back_cleanly() {
        let dir = TempDir::new().unwrap();
        let reports: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let reports_ok = Arc::clone(&reports);
        let reports_fail = Arc::clone(&reports);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .route(
                "/api/remote/servers/{id}",
                axum::routing::get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
                    axum::Json(serde_json::json!({
                        "settings": {"uuid": id, "build": {"disk_space": 64}},
                        "process_configuration": {"startup": {"done": []}}
                    }))
                }),
            )
            .route(
                "/api/remote/servers/{id}/transfer/success",
                axum::routing::post(move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let reports_ok = Arc::clone(&reports_ok);
                    async move {
                        reports_ok.lock().unwrap().push((id, true));
                        axum::http::StatusCode::NO_CONTENT
                    }
                }),
            )
            .route(
                "/api/remote/servers/{id}/transfer/failure",
                axum::routing::post(move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let reports_fail = Arc::clone(&reports_fail);
                    async move {
                        reports_fail.lock().unwrap().push((id, false));
                        axum::http::StatusCode::NO_CONTENT
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        cfg.system.machine_id.directory = dir.path().join("machine-id");
        std::fs::create_dir_all(&cfg.system.data).unwrap();
        let backend = WingsServerBackend::new(
            Arc::new(ServerManager::new(EventBus::new(32))),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new(&remote, "id", "tok"),
            None,
        );

        let build_archive = || -> Vec<u8> {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            {
                let mut tar = tar::Builder::new(&mut gz);
                let data = b"hello transferred world";
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tar.append_data(&mut hdr, "world/level.dat", &data[..])
                    .unwrap();
                tar.finish().unwrap();
            }
            gz.finish().unwrap()
        };

        // 1. Success path: staged first, target absent until commit, files readable after commit.
        let id_ok = uuid::Uuid::new_v4().to_string();
        let archive = build_archive();
        backend
            .accept_incoming_transfer_stream(
                &id_ok,
                Box::new(std::io::Cursor::new(archive)),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(!cfg.system.data.join(&id_ok).exists());
        assert!(!backend.server_exists(&id_ok).await);

        let mock_env = Arc::new(MockProcessEnv::new(ProcessState::Offline));
        backend
            .environments
            .write()
            .await
            .insert(id_ok.clone(), mock_env.clone());
        backend.finish_incoming_transfer(&id_ok, true).await.unwrap();

        assert!(mock_env.created.load(Ordering::Acquire));
        assert!(backend.server_exists(&id_ok).await);
        let (bytes, _) = backend.read_file(&id_ok, "/world/level.dat").await.unwrap();
        assert_eq!(bytes, b"hello transferred world");
        let srv = backend.get_server_arc(&id_ok).await.unwrap();
        assert!(!srv.is_transferring());

        // 2. Failure path: cleans up staging, does not create target or register server, reports failure.
        let id_fail = uuid::Uuid::new_v4().to_string();
        let archive2 = build_archive();
        backend
            .accept_incoming_transfer_stream(
                &id_fail,
                Box::new(std::io::Cursor::new(archive2)),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        backend
            .finish_incoming_transfer(&id_fail, false)
            .await
            .unwrap();
        assert!(!cfg.system.data.join(&id_fail).exists());
        assert!(!backend.server_exists(&id_fail).await);

        let recorded = reports.lock().unwrap().clone();
        assert_eq!(recorded, vec![(id_ok, true), (id_fail, false)]);
    }

    #[tokio::test]
    async fn sync_server_strict_validation_suspension_and_in_situ_update() {
        let dir = TempDir::new().unwrap();
        let mode: Arc<Mutex<String>> = Arc::new(Mutex::new("mismatch".into()));
        let mode_srv = Arc::clone(&mode);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/api/remote/servers/{id}",
            axum::routing::get(move |axum::extract::Path(id): axum::extract::Path<String>| {
                let mode_srv = Arc::clone(&mode_srv);
                async move {
                    let cur = mode_srv.lock().unwrap().clone();
                    match cur.as_str() {
                        "mismatch" => axum::Json(serde_json::json!({
                            "settings": {"uuid": uuid::Uuid::new_v4().to_string()},
                            "process_configuration": {"startup": {"done": []}}
                        })),
                        "missing_proc" => axum::Json(serde_json::json!({
                            "settings": {"uuid": id}
                        })),
                        "suspended" => axum::Json(serde_json::json!({
                            "settings": {"uuid": id, "suspended": true},
                            "process_configuration": {"startup": {"done": []}}
                        })),
                        _ => axum::Json(serde_json::json!({
                            "settings": {"uuid": id, "suspended": false},
                            "process_configuration": {"startup": {"done": []}}
                        })),
                    }
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        cfg.system.machine_id.directory = dir.path().join("machine-id");
        std::fs::create_dir_all(&cfg.system.data).unwrap();
        let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
        let backend = WingsServerBackend::new(
            Arc::clone(&mgr),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new(&remote, "id", "tok"),
            None,
        );
        let sftp = Arc::new(MockSftpCanceller::new());
        let ws = WebsocketRegistry::new();
        backend.set_sftp_canceller(sftp.clone());
        backend.set_ws_registry(ws.clone());

        let srv_id = uuid::Uuid::new_v4().to_string();
        let server = Arc::new(
            Server::new(
                ServerConfiguration {
                    uuid: srv_id.clone(),
                    ..Default::default()
                },
                cfg.system.data.join(&srv_id),
                EventBus::new(32),
            )
            .unwrap(),
        );
        mgr.add_if_missing(Arc::clone(&server)).await;
        let env = Arc::new(MockProcessEnv::new(ProcessState::Running));
        backend.register_environment(&srv_id, env.clone()).await;

        // 1. UUID mismatch rejected.
        assert!(backend.sync_server(&srv_id).await.is_err());

        // 2. Missing process_configuration rejected.
        *mode.lock().unwrap() = "missing_proc".into();
        assert!(backend.sync_server(&srv_id).await.is_err());

        // 3. Suspended cancels WS + SFTP and stops running container.
        let ws_rx = ws.try_push(&srv_id, "conn-1", "u1", 10).await.unwrap();
        *mode.lock().unwrap() = "suspended".into();
        backend.sync_server(&srv_id).await.unwrap();
        assert!(server.is_suspended());
        assert!(*ws_rx.borrow());
        assert!(env.stopped.load(Ordering::Acquire));
        assert_eq!(sftp.cancelled_servers.lock().unwrap().as_slice(), &[srv_id.clone()]);

        // 4. Unsuspended runs in_situ_update even while Offline.
        *mode.lock().unwrap() = "active".into();
        backend.sync_server(&srv_id).await.unwrap();
        assert!(!server.is_suspended());
        assert!(env.in_situ_updated.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn write_file_from_stream_enforces_quota_and_allows_in_place_overwrite() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        cfg.system.backup_directory = dir.path().join("backups");
        std::fs::create_dir_all(&cfg.system.data).unwrap();
        std::fs::create_dir_all(&cfg.system.backup_directory).unwrap();

        let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
        let backend = WingsServerBackend::new(
            Arc::clone(&mgr),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new("http://127.0.0.1:1", "id", "tok"),
            None,
        );
        let srv_id = uuid::Uuid::new_v4().to_string();
        let scfg = ServerConfiguration {
            uuid: srv_id.clone(),
            ..Default::default()
        };
        let server = Arc::new(
            Server::new(scfg, cfg.system.data.join(&srv_id), EventBus::new(32)).unwrap(),
        );
        server.filesystem().set_disk_limit(100);
        mgr.add_if_missing(Arc::clone(&server)).await;

        let stream_of = |data: Vec<u8>| {
            futures_util::stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from(data))]).boxed()
        };

        // Initial 80-byte write fits within 100-byte quota.
        backend
            .write_file_from_stream(&srv_id, "/cfg.txt", Some(80), stream_of(vec![b'a'; 80]))
            .await
            .unwrap();

        // Overwrite with 90 bytes must succeed (delta = +10, total 90 <= 100).
        backend
            .write_file_from_stream(&srv_id, "/cfg.txt", Some(90), stream_of(vec![b'b'; 90]))
            .await
            .unwrap();

        // Overwrite with 120 bytes must fail with DiskSpace and leave the 90-byte file intact.
        let err = backend
            .write_file_from_stream(&srv_id, "/cfg.txt", Some(120), stream_of(vec![b'c'; 120]))
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::DiskSpace(_)));

        // Verify open_file_read streams the intact 90-byte file.
        let (mut f, st) = backend.open_file_read(&srv_id, "/cfg.txt").await.unwrap();
        assert_eq!(st.size, 90);
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut f, &mut buf)
            .await
            .unwrap();
        assert_eq!(buf, vec![b'b'; 90]);
    }

    #[tokio::test]
    async fn state_change_stopping_to_offline_does_not_trigger_crash_handler() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        cfg.system.crash_detection.enabled = true;
        std::fs::create_dir_all(&cfg.system.data).unwrap();

        let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
        let backend = WingsServerBackend::new(
            Arc::clone(&mgr),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new("http://127.0.0.1:1", "id", "tok"),
            None,
        );
        let srv_id = uuid::Uuid::new_v4().to_string();
        let mut scfg = ServerConfiguration {
            uuid: srv_id.clone(),
            ..Default::default()
        };
        scfg.crash_detection_enabled = true;
        let server = Arc::new(
            Server::new(scfg, cfg.system.data.join(&srv_id), EventBus::new(32)).unwrap(),
        );
        server.set_state(ProcessState::Running);
        mgr.add_if_missing(Arc::clone(&server)).await;

        let env = Arc::new(MockProcessEnv::new(ProcessState::Running));
        env.exit_code.store(1, Ordering::Release);
        backend.register_environment(&srv_id, env.clone()).await;

        // Rapid intentional stop: Running -> Stopping -> Offline must NOT trigger crash restart.
        env.set_state(ProcessState::Stopping);
        env.set_state(ProcessState::Offline);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!env.started.load(Ordering::Acquire));
        assert_eq!(server.state(), ProcessState::Offline);
    }

    #[tokio::test]
    async fn crash_restart_does_not_block_subsequent_environment_events() {
        let dir = TempDir::new().unwrap();

        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        cfg.system.machine_id.enable = false;
        cfg.system.check_permissions_on_boot = false;
        cfg.system.crash_detection.enabled = true;
        std::fs::create_dir_all(&cfg.system.data).unwrap();

        let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
        let backend = WingsServerBackend::new(
            Arc::clone(&mgr),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new("http://127.0.0.1:1", "id", "tok"),
            None,
        );
        let srv_id = uuid::Uuid::new_v4().to_string();
        let scfg = ServerConfiguration {
            uuid: srv_id.clone(),
            crash_detection_enabled: true,
            ..Default::default()
        };
        let server = Arc::new(
            Server::new(scfg, cfg.system.data.join(&srv_id), EventBus::new(32)).unwrap(),
        );
        server.set_state(ProcessState::Running);
        mgr.add_if_missing(Arc::clone(&server)).await;

        let mut client_rx = server.events().subscribe();
        let env = Arc::new(MockProcessEnv::new(ProcessState::Running));
        env.exit_code.store(1, Ordering::Release);
        backend.register_environment(&srv_id, env.clone()).await;

        // Replace the Panel preflight after register_environment installs its hooks.
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        server.set_before_start_hook(Arc::new({
            let entered = entered.clone();
            let release = release.clone();
            move || {
                let release = release.clone();
                entered.notify_one();
                Box::pin(async move {
                    release.notified().await;
                    Ok(())
                })
            }
        }));

        env.set_state(ProcessState::Offline);
        let deadline = Duration::from_secs(2);
        tokio::time::timeout(deadline, entered.notified())
            .await
            .expect("automatic restart did not reach preflight");
        env.events()
            .publish(EnvironmentEvent::DockerImagePullStatus("layer-digest-1".into()));
        tokio::time::timeout(deadline, async {
            while !matches!(client_rx.recv().await.unwrap(), ServerEvent::InstallOutput(msg) if msg == "layer-digest-1") {}
        })
        .await
        .expect("restart blocked the environment event loop");
        assert!(!env.started.load(Ordering::Acquire));

        release.notify_one();
        tokio::time::timeout(deadline, async {
            while !matches!(client_rx.recv().await.unwrap(), ServerEvent::Status(s) if s == "running") {}
        })
        .await
        .expect("server did not restart after releasing preflight");
        assert!(env.started.load(Ordering::Acquire));
        assert_eq!(server.state(), ProcessState::Running);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn delete_server_uncached_calls_docker_delete_and_preserves_state_on_500_until_retry() {
        if std::env::var("DOCKER_HOST")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            eprintln!("Skipping disposable Docker socket test because DOCKER_HOST overrides it");
            return;
        }

        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let srv_id = uuid::Uuid::new_v4().to_string();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = attempts.clone();
        // A default 404 is treated as an already removed container by Docker.
        // Check the request explicitly, with or without a Docker API version prefix.
        let expected = format!("/containers/{srv_id}");
        let app = axum::Router::new().fallback(
            move |method: http::Method, uri: http::Uri| {
                assert_eq!(method, http::Method::DELETE);
                assert!(uri.path().ends_with(&expected), "unexpected Docker URI: {uri}");
                let count = count.clone();
                async move {
                    use axum::http::StatusCode;
                    if count.fetch_add(1, Ordering::SeqCst) == 0 {
                        (StatusCode::INTERNAL_SERVER_ERROR, r#"{"message":"destroy error"}"#)
                    } else {
                        (StatusCode::NO_CONTENT, "")
                    }
                }
            },
        );
        let server_task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut cfg = Configuration::default();
        cfg.system.data = dir.path().join("volumes");
        cfg.system.machine_id.enable = false;
        cfg.docker.socket = sock_path.to_string_lossy().into_owned();
        std::fs::create_dir_all(&cfg.system.data).unwrap();

        let mgr = Arc::new(ServerManager::new(EventBus::new(32)));
        let backend = WingsServerBackend::new(
            Arc::clone(&mgr),
            Arc::new(RwLock::new(cfg.clone())),
            PanelClient::new("http://127.0.0.1:1", "id", "tok"),
            None,
        );

        let srv_path = cfg.system.data.join(&srv_id);
        let server = Arc::new(
            Server::new(
                ServerConfiguration {
                    uuid: srv_id.clone(),
                    ..Default::default()
                },
                &srv_path,
                EventBus::new(32),
            )
            .unwrap(),
        );
        std::fs::write(srv_path.join("keep.txt"), b"data").unwrap();
        mgr.add_if_missing(Arc::clone(&server)).await;

        let err = backend.delete_server(&srv_id).await.unwrap_err();
        assert!(matches!(err, BackendError::Internal(ref msg) if msg.contains("destroy error")), "{err:?}");
        assert!(backend.server_exists(&srv_id).await);
        assert!(srv_path.join("keep.txt").exists());

        backend.delete_server(&srv_id).await.unwrap();
        assert!(!backend.server_exists(&srv_id).await);
        tokio::time::timeout(Duration::from_secs(2), async {
            while srv_path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!srv_path.exists());

        server_task.abort();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
