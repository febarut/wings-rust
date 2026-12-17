//! Server installation orchestration (matching Go `server/install.go` and `server/installer/`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bollard::container::{
    Config as ContainerConfig, CreateContainerOptions, LogsOptions, RemoveContainerOptions,
    StartContainerOptions, WaitContainerOptions,
};
use bollard::image::{CreateImageOptions, ListImagesOptions};
use bollard::secret::{HostConfig, HostConfigLogConfig, Mount as DockerMount, MountTypeEnum};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::{Configuration, CpuBurstConfig, DockerLogConfig, InstallerLimits, Overhead};
use crate::environment::docker::connect_docker;
use crate::environment::ProcessState;
use crate::events::ServerEvent;
use crate::server::errors::ServerError;
use crate::server::manager::Server;

/// Minimum process limit for installation containers matching Go `server/install.go:651`.
pub const INSTALLER_PID_LIMIT: i64 = 4096;

/// Maximum buffered line length for installer output streaming (64 KiB, matching Go `system.ScanReader`).
pub const MAX_INSTALL_LINE_BYTES: usize = 64 * 1024;

/// Default image pull timeout for installer images (15 minutes).
pub const DEFAULT_INSTALL_PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Timeout used when removing the installer container (fresh context even after server cancellation).
const REMOVE_CONTAINER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerDetails {
    pub uuid: String,
    #[serde(default)]
    pub start_on_completion: bool,
}

pub use crate::panel::InstallationScript;

/// Validates UUIDv4 format for installation requests.
pub fn validate_install_details(details: &ServerDetails) -> Result<Uuid, ServerError> {
    let parsed = Uuid::parse_str(&details.uuid)
        .map_err(|_| ServerError::InvalidUuid("uuid provided was not in a valid format".to_string()))?;
    if parsed.get_version_num() != 4 {
        return Err(ServerError::InvalidUuid(
            "uuid provided was not in a valid format".to_string(),
        ));
    }
    Ok(parsed)
}

/// Extended resource, logging, ownership, and cancellation options for installer containers.
#[derive(Debug, Clone)]
pub struct InstallerOptions {
    pub installer_limits: InstallerLimits,
    pub container_pid_limit: i64,
    pub cpu_period: i64,
    pub cpu_shares: i64,
    pub cpu_burst: CpuBurstConfig,
    pub overhead: Overhead,
    pub log_config: DockerLogConfig,
    pub user_uid: u32,
    pub user_gid: u32,
    pub rootless: bool,
    pub cancel: CancellationToken,
    pub pull_timeout: Duration,
}

impl Default for InstallerOptions {
    fn default() -> Self {
        Self {
            installer_limits: InstallerLimits::default(),
            container_pid_limit: 512,
            cpu_period: 100_000,
            cpu_shares: 0,
            cpu_burst: CpuBurstConfig::default(),
            overhead: Overhead::default(),
            log_config: DockerLogConfig::default(),
            user_uid: 0,
            user_gid: 0,
            rootless: false,
            cancel: CancellationToken::new(),
            pull_timeout: DEFAULT_INSTALL_PULL_TIMEOUT,
        }
    }
}

impl InstallerOptions {
    pub fn from_config(cfg: &Configuration, cancel: CancellationToken) -> Self {
        Self {
            installer_limits: cfg.docker.installer_limits.clone(),
            container_pid_limit: cfg.docker.container_pid_limit,
            cpu_period: cfg.docker.cpu_period_microseconds(),
            cpu_shares: cfg.docker.cpu_shares,
            cpu_burst: cfg.docker.cpu_burst.clone(),
            overhead: cfg.docker.overhead.clone(),
            log_config: cfg.docker.log_config.clone(),
            user_uid: cfg.system.user.uid,
            user_gid: cfg.system.user.gid,
            rootless: cfg.system.user.rootless.enabled,
            cancel,
            pull_timeout: DEFAULT_INSTALL_PULL_TIMEOUT,
        }
    }

    pub fn from_global_or_default() -> Self {
        if let Some(cfg) = crate::config::get_global() {
            Self::from_config(&cfg, CancellationToken::new())
        } else {
            Self::default()
        }
    }
}

/// Orchestrates server installation / reinstallation lifecycle events and state transitions.
pub struct Installer {
    pub server: Arc<Server>,
    pub start_on_completion: bool,
}

impl Installer {
    pub fn new(server: Arc<Server>, start_on_completion: bool) -> Self {
        Self {
            server,
            start_on_completion,
        }
    }

    /// Runs the installation orchestration using the provided async runner closure.
    pub async fn execute<F, Fut>(&self, run_script: F) -> Result<(), ServerError>
    where
        F: FnOnce(Arc<Server>) -> Fut,
        Fut: Future<Output = Result<(), ServerError>>,
    {
        self.execute_with_notify(run_script, |_| async {}).await
    }

    /// Runs the installation orchestration, invoking `on_before_complete(was_successful)`
    /// **before** clearing `is_installing`, marking the server `Offline`, and emitting
    /// `ServerEvent::InstallCompleted` (matching Go `server/install.go:54-75`).
    pub async fn execute_with_notify<F, Fut, N, NFut>(
        &self,
        run_script: F,
        on_before_complete: N,
    ) -> Result<(), ServerError>
    where
        F: FnOnce(Arc<Server>) -> Fut,
        Fut: Future<Output = Result<(), ServerError>>,
        N: FnOnce(bool) -> NFut,
        NFut: Future<Output = ()>,
    {
        if !self.server.start_installing() {
            return Err(self.server.protected_state_error());
        }

        let skip = self.server.config_snapshot().skip_egg_scripts;
        let result = if !skip {
            self.server
                .events()
                .publish(ServerEvent::InstallStarted(String::new()));
            run_script(Arc::clone(&self.server)).await
        } else {
            Ok(())
        };

        // Notify Panel BEFORE unlocking and publishing InstallCompleted so the UI
        // sees the updated DB state immediately on reload.
        on_before_complete(result.is_ok()).await;

        self.server.set_installing(false);
        self.server.set_state(ProcessState::Offline);
        self.server
            .events()
            .publish(ServerEvent::InstallCompleted(String::new()));

        result
    }

    /// Runs the installation script inside an ephemeral `<uuid>_installer` Docker container,
    /// streaming container output to `ServerEvent::InstallOutput`, writing the install log,
    /// and always removing the container and temporary script directory afterwards.
    pub async fn execute_in_docker(
        &self,
        script: &InstallationScript,
        cfg: &InstallerConfig,
    ) -> Result<(), ServerError> {
        self.execute_in_docker_with_options(
            script,
            cfg,
            InstallerOptions::from_global_or_default(),
            |_| async {},
        )
        .await
    }

    /// Runs the installation script inside Docker with explicit `InstallerOptions` and
    /// a `on_before_complete(was_successful)` hook executed before unlocking & emitting `InstallCompleted`.
    pub async fn execute_in_docker_with_options<N, NFut>(
        &self,
        script: &InstallationScript,
        cfg: &InstallerConfig,
        opts: InstallerOptions,
        on_before_complete: N,
    ) -> Result<(), ServerError>
    where
        N: FnOnce(bool) -> NFut,
        NFut: Future<Output = ()>,
    {
        self.execute_with_notify(
            move |srv| async move {
                let docker = connect_docker(Some(&cfg.docker_socket))
                    .map_err(|e| ServerError::Environment(e.to_string()))?;

                let temp_dir = cfg.tmp_directory.join(srv.id());
                write_install_script(&temp_dir, &script.script)?;

                // Pull image (falling back to local image if pull fails, matching Go pullInstallationImage).
                let pull_res = pull_installer_image(
                    &docker,
                    &script.container_image,
                    cfg.registry_auth.as_deref(),
                    opts.pull_timeout,
                    &opts.cancel,
                )
                .await;
                if let Err(pull_err) = pull_res {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err(pull_err);
                }

                let container_name = format!("{}_installer", srv.id());
                // Surface non-404 errors from removing a stale installer container (Go install.go:391-393).
                if let Err(err) = remove_installer_container(&docker, &container_name).await {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err(ServerError::Environment(format!(
                        "failed to remove existing install container for server: {err}"
                    )));
                }

                // Ensure the server data directory exists (0o700 + lchown) before mounting /mnt/server.
                if let Err(err) = ensure_server_data_dir(srv.filesystem().path(), &opts) {
                    let _ = fs::remove_dir_all(&temp_dir);
                    return Err(err);
                }

                let (container_cfg, host_cfg) =
                    build_installer_container_config_with_options(&srv, script, cfg, &temp_dir, &opts);
                let cpu_quota = host_cfg.cpu_quota.unwrap_or(0);
                let create_opts = CreateContainerOptions {
                    name: container_name.as_str(),
                    platform: None,
                };

                let created = docker
                    .create_container(Some(create_opts), container_cfg)
                    .await
                    .map_err(|e| {
                        let _ = fs::remove_dir_all(&temp_dir);
                        ServerError::Environment(format!("failed to create install container: {e}"))
                    })?;
                let cid = created.id;

                let run_result: Result<(), ServerError> = async {
                    docker
                        .start_container(&cid, None::<StartContainerOptions<String>>)
                        .await
                        .map_err(|e| {
                            ServerError::Environment(format!("failed to start install container: {e}"))
                        })?;

                    apply_installer_cpu_burst(&docker, &cid, cpu_quota, &opts).await;

                    srv.events().publish(ServerEvent::DaemonMessage(
                        "Starting installation process, this could take a few minutes...".to_string(),
                    ));

                    // Stream container logs via ContainerLogs(follow: true) with proper 64 KiB line scanning
                    // (matching Go server/install.go:599-612).
                    let log_docker = docker.clone();
                    let log_cid = cid.clone();
                    let log_events = srv.events().clone();
                    let log_cancel = opts.cancel.clone();
                    let log_task = tokio::spawn(async move {
                        let log_opts = LogsOptions::<String> {
                            stdout: true,
                            stderr: true,
                            follow: true,
                            ..Default::default()
                        };
                        let mut stream = log_docker.logs(&log_cid, Some(log_opts));
                        let mut scanner = InstallLineScanner::new();
                        loop {
                            tokio::select! {
                                _ = log_cancel.cancelled() => break,
                                item = stream.next() => {
                                    match item {
                                        Some(Ok(chunk)) => {
                                            scanner.push(&chunk.into_bytes(), |line| {
                                                log_events.publish(ServerEvent::InstallOutput(line));
                                            });
                                        }
                                        Some(Err(err)) => {
                                            tracing::warn!(container_id = %log_cid, %err, "error processing install output lines");
                                            break;
                                        }
                                        None => break,
                                    }
                                }
                            }
                        }
                        scanner.finish(|line| {
                            log_events.publish(ServerEvent::InstallOutput(line));
                        });
                    });

                    let mut wait_stream =
                        docker.wait_container(&cid, None::<WaitContainerOptions<String>>);
                    let wait_res = tokio::select! {
                        _ = opts.cancel.cancelled() => {
                            Err(ServerError::Environment("installation cancelled".to_string()))
                        }
                        item = wait_stream.next() => {
                            match item {
                                Some(Ok(exit)) => {
                                    // Match Go server/install.go:581-593: log non-zero exit code without
                                    // failing installation, as many community egg scripts exit non-zero.
                                    if exit.status_code != 0 {
                                        tracing::warn!(
                                            server = %srv.id(),
                                            exit_code = exit.status_code,
                                            "install container exited with non-zero status code"
                                        );
                                    }
                                    Ok(())
                                }
                                // bollard reports a non-zero exit code as an error variant;
                                // Go does not fail installation on a non-zero exit code.
                                Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => {
                                    tracing::warn!(
                                        server = %srv.id(),
                                        exit_code = code,
                                        "install container exited with non-zero status code"
                                    );
                                    Ok(())
                                }
                                Some(Err(e)) => Err(ServerError::Environment(format!(
                                    "install container wait error: {e}"
                                ))),
                                None => Ok(()),
                            }
                        }
                    };

                    if wait_res.is_ok() {
                        // Allow the log stream task a brief window to flush final lines.
                        let _ = tokio::time::timeout(Duration::from_secs(2), log_task).await;
                        srv.events().publish(ServerEvent::DaemonMessage(
                            "Installation process completed.".to_string(),
                        ));
                    } else {
                        log_task.abort();
                    }

                    wait_res
                }
                .await;

                // Save install log on completed execution (best-effort) before removing container.
                if run_result.is_ok() {
                    if let Err(err) =
                        save_install_log(&docker, &cid, &srv, script, &cfg.log_directory, &cfg.timezone)
                            .await
                    {
                        tracing::warn!(server = %srv.id(), %err, "failed to save installation log");
                    }
                }
                if let Err(err) = remove_installer_container(&docker, &container_name).await {
                    tracing::warn!(server = %srv.id(), %err, "failed to remove installation container");
                }
                let _ = fs::remove_dir_all(&temp_dir);

                run_result
            },
            on_before_complete,
        )
        .await
    }
}

#[derive(Debug, Clone)]
pub struct InstallerConfig {
    pub docker_socket: String,
    pub tmp_directory: PathBuf,
    pub log_directory: PathBuf,
    pub network_mode: String,
    pub dns: Vec<String>,
    pub tmpfs_size_mb: i64,
    pub userns_mode: String,
    pub timezone: String,
    pub registry_auth: Option<String>,
}

impl Default for InstallerConfig {
    fn default() -> Self {
        Self {
            docker_socket: String::new(),
            tmp_directory: std::env::temp_dir().join("pterodactyl"),
            log_directory: PathBuf::from("/var/log/pterodactyl"),
            network_mode: "pterodactyl_nw".to_string(),
            dns: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
            tmpfs_size_mb: 100,
            userns_mode: String::new(),
            timezone: "UTC".to_string(),
            registry_auth: None,
        }
    }
}

/// Line-buffered scanner matching Go `system.ScanReader`:
/// buffers partial chunks across reads, caps lines at 64 KiB, replaces `" \r"` with `"\r\n"`,
/// splits on `\n`, and skips empty lines.
pub struct InstallLineScanner {
    buf: Vec<u8>,
}

impl InstallLineScanner {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push<F: FnMut(String)>(&mut self, chunk: &[u8], mut on_line: F) {
        self.buf.extend_from_slice(chunk);
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = self.buf.drain(..=pos).collect();
                let line_bytes = raw.strip_suffix(b"\n").unwrap_or(&raw);
                let line_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
                let capped = &line_bytes[..line_bytes.len().min(MAX_INSTALL_LINE_BYTES)];
                Self::emit_line(capped, &mut on_line);
            } else if self.buf.len() >= MAX_INSTALL_LINE_BYTES {
                let raw: Vec<u8> = self.buf.drain(..MAX_INSTALL_LINE_BYTES).collect();
                Self::emit_line(&raw, &mut on_line);
            } else {
                break;
            }
        }
    }

    pub fn finish<F: FnMut(String)>(&mut self, mut on_line: F) {
        if !self.buf.is_empty() {
            let raw = std::mem::take(&mut self.buf);
            let line_bytes = raw.strip_suffix(b"\r").unwrap_or(&raw);
            let capped = &line_bytes[..line_bytes.len().min(MAX_INSTALL_LINE_BYTES)];
            Self::emit_line(capped, &mut on_line);
        }
    }

    fn emit_line<F: FnMut(String)>(bytes: &[u8], on_line: &mut F) {
        if bytes.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(bytes).replace(" \r", "\r\n");
        if !text.is_empty() {
            on_line(text);
        }
    }
}

impl Default for InstallLineScanner {
    fn default() -> Self {
        Self::new()
    }
}

/// Writes `install.sh` with LF line endings to `temp_dir/install.sh` (`temp_dir` `0o700`, script `0o644` on Unix).
pub fn write_install_script(temp_dir: &Path, script: &str) -> Result<PathBuf, ServerError> {
    fs::create_dir_all(temp_dir).map_err(|e| ServerError::Other(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(temp_dir, fs::Permissions::from_mode(0o700));
    }
    let path = temp_dir.join("install.sh");
    let normalized = script.replace("\r\n", "\n");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| ServerError::Other(e.to_string()))?;
    file.write_all(normalized.as_bytes())
        .map_err(|e| ServerError::Other(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
    }
    Ok(path)
}

fn ensure_server_data_dir(data_dir: &Path, opts: &InstallerOptions) -> Result<(), ServerError> {
    if fs::symlink_metadata(data_dir).is_err() {
        fs::create_dir_all(data_dir).map_err(|e| ServerError::Other(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
            if !opts.rootless
                && (opts.user_uid > 0 || opts.user_gid > 0)
                && unsafe { libc::geteuid() } == 0
            {
                let _ = std::os::unix::fs::lchown(
                    data_dir,
                    Some(opts.user_uid),
                    Some(opts.user_gid),
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = opts;
    Ok(())
}

/// Builds the Docker `ContainerConfig` and `HostConfig` for an installer container using global options,
/// matching Go `InstallationProcess.Execute()` in `server/install.go`.
pub fn build_installer_container_config(
    server: &Server,
    script: &InstallationScript,
    cfg: &InstallerConfig,
    temp_dir: &Path,
) -> (ContainerConfig<String>, HostConfig) {
    build_installer_container_config_with_options(
        server,
        script,
        cfg,
        temp_dir,
        &InstallerOptions::from_global_or_default(),
    )
}

/// Builds the Docker `ContainerConfig` and `HostConfig` for an installer container with explicit `InstallerOptions`,
/// applying Go `resourceLimits()` (max of server & installer limits, PIDs >= 4096, overhead, swap, CPU quota/period/shares,
/// cpuset, blkio weight, OOM, and container `LogConfig`).
pub fn build_installer_container_config_with_options(
    server: &Server,
    script: &InstallationScript,
    cfg: &InstallerConfig,
    temp_dir: &Path,
    opts: &InstallerOptions,
) -> (ContainerConfig<String>, HostConfig) {
    let mut labels = HashMap::new();
    labels.insert("Service".to_string(), "Pterodactyl".to_string());
    labels.insert("ContainerType".to_string(), "server_installer".to_string());

    let mut tmpfs = HashMap::new();
    tmpfs.insert(
        "/tmp".to_string(),
        format!("rw,exec,nosuid,size={}M", cfg.tmpfs_size_mb.max(1)),
    );

    // Compute installer resource limits matching Go `InstallationProcess.resourceLimits()` (server/install.go:623-647).
    let mut build = server.config_snapshot().build;
    if build.memory_limit < opts.installer_limits.memory {
        build.memory_limit = opts.installer_limits.memory;
    }
    if opts.installer_limits.cpu == 0 {
        build.cpu_limit = 0;
    } else if build.cpu_limit != 0 && build.cpu_limit < opts.installer_limits.cpu {
        build.cpu_limit = opts.installer_limits.cpu;
    }

    let multiplier = opts.overhead.get_multiplier(build.memory_limit);
    let bounded_memory =
        ((build.memory_limit as f64) * multiplier * 1024.0 * 1024.0).round() as i64;
    let memory_reservation = build.memory_limit.saturating_mul(1024 * 1024);
    let memory_swap = if build.swap < 0 {
        -1
    } else {
        build
            .swap
            .saturating_mul(1024 * 1024)
            .saturating_add(bounded_memory)
    };
    let pids_limit = opts.container_pid_limit.max(INSTALLER_PID_LIMIT);

    let (cpu_quota, cpu_period, cpu_shares) = if build.cpu_limit > 0 {
        let period = opts.cpu_period.clamp(1_000, 1_000_000);
        let quota = build.cpu_limit.saturating_mul(period) / 100;
        let shares = if opts.cpu_shares > 0 {
            Some(opts.cpu_shares)
        } else {
            None
        };
        (Some(quota), Some(period), shares)
    } else {
        (None, None, None)
    };

    let cpuset_cpus = if build.threads.is_empty() {
        None
    } else {
        Some(build.threads.clone())
    };

    let blkio_weight = if build.io_weight > 0 && blkio_weight_supported() {
        Some(build.io_weight)
    } else {
        None
    };

    let log_config = if opts.log_config.r#type.is_empty() {
        None
    } else {
        Some(HostConfigLogConfig {
            typ: Some(opts.log_config.r#type.clone()),
            config: Some(opts.log_config.config.clone()),
        })
    };

    let host_cfg = HostConfig {
        mounts: Some(vec![
            DockerMount {
                target: Some("/mnt/server".to_string()),
                source: Some(server.filesystem().path().to_string_lossy().to_string()),
                typ: Some(MountTypeEnum::BIND),
                read_only: Some(false),
                ..Default::default()
            },
            DockerMount {
                target: Some("/mnt/install".to_string()),
                source: Some(temp_dir.to_string_lossy().to_string()),
                typ: Some(MountTypeEnum::BIND),
                read_only: Some(true),
                ..Default::default()
            },
        ]),
        memory: Some(bounded_memory),
        memory_reservation: Some(memory_reservation),
        memory_swap: Some(memory_swap),
        oom_kill_disable: Some(build.oom_disabled),
        pids_limit: Some(pids_limit),
        blkio_weight,
        cpu_quota,
        cpu_period,
        cpu_shares,
        cpuset_cpus,
        tmpfs: Some(tmpfs),
        dns: if cfg.dns.is_empty() {
            None
        } else {
            Some(cfg.dns.clone())
        },
        log_config,
        network_mode: if cfg.network_mode.is_empty() {
            None
        } else {
            Some(cfg.network_mode.clone())
        },
        userns_mode: if cfg.userns_mode.is_empty() {
            None
        } else {
            Some(cfg.userns_mode.clone())
        },
        security_opt: Some(vec!["no-new-privileges".to_string()]),
        cap_drop: Some(vec![
            "setpcap".to_string(),
            "mknod".to_string(),
            "audit_write".to_string(),
            "net_raw".to_string(),
            "sys_chroot".to_string(),
        ]),
        ..Default::default()
    };

    let container_cfg = ContainerConfig {
        hostname: Some("installer".to_string()),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        attach_stdin: Some(true),
        open_stdin: Some(true),
        tty: Some(true),
        cmd: Some(vec![
            script.entrypoint.clone(),
            "/mnt/install/install.sh".to_string(),
        ]),
        image: Some(script.container_image.clone()),
        env: Some(server.config_snapshot().environment_variables(&cfg.timezone)),
        labels: Some(labels),
        host_config: Some(host_cfg.clone()),
        ..Default::default()
    };

    (container_cfg, host_cfg)
}

fn blkio_weight_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        if fs::metadata("/sys/fs/cgroup/cgroup.controllers").is_err() {
            return true;
        }
        fs::metadata("/sys/fs/cgroup/system.slice/io.weight").is_ok()
            || fs::metadata("/sys/fs/cgroup/io.weight").is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Writes the CFS CPU burst allowance (`cpu.max.burst` on cgroup v2 or `cpu.cfs_burst_us` on v1)
/// under `cgroup_root` for the first matching cgroup entry in `cgroup_raw`, returning the written path.
#[cfg(target_os = "linux")]
pub fn write_cgroup_cpu_burst(
    cgroup_root: &Path,
    cgroup_raw: &str,
    cpu_quota: i64,
    burst_cfg: &CpuBurstConfig,
) -> Option<PathBuf> {
    if !burst_cfg.enabled || cpu_quota <= 0 {
        return None;
    }
    let percent = burst_cfg.percent.clamp(0, 100);
    let burst = cpu_quota.saturating_mul(percent) / 100;
    for line in cgroup_raw.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(hier) = parts.next() else { continue };
        let Some(controllers) = parts.next() else { continue };
        let Some(path) = parts.next() else { continue };
        let rel = path.trim_start_matches('/');
        if hier == "0" && controllers.is_empty() {
            let p = cgroup_root.join(rel).join("cpu.max.burst");
            if p.exists() && fs::write(&p, burst.to_string()).is_ok() {
                return Some(p);
            }
        } else if controllers.split(',').any(|c| c == "cpu") {
            let p = cgroup_root.join("cpu").join(rel).join("cpu.cfs_burst_us");
            if p.exists() && fs::write(&p, burst.to_string()).is_ok() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
async fn apply_installer_cpu_burst(
    docker: &bollard::Docker,
    cid: &str,
    cpu_quota: i64,
    opts: &InstallerOptions,
) {
    if !opts.cpu_burst.enabled || cpu_quota <= 0 {
        return;
    }
    let Ok(info) = docker.inspect_container(cid, None).await else {
        return;
    };
    let Some(pid) = info.state.and_then(|s| s.pid).filter(|&p| p > 0) else {
        return;
    };
    let Ok(cgroup_raw) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return;
    };
    let _ = write_cgroup_cpu_burst(
        Path::new("/sys/fs/cgroup"),
        &cgroup_raw,
        cpu_quota,
        &opts.cpu_burst,
    );
}

#[cfg(not(target_os = "linux"))]
async fn apply_installer_cpu_burst(
    _docker: &bollard::Docker,
    _cid: &str,
    _cpu_quota: i64,
    _opts: &InstallerOptions,
) {
}

/// Splits an image reference into `(from_image, tag)` so untagged images default to `"latest"`
/// (preventing Docker from pulling all tags of a repository).
pub fn split_image_tag(image: &str) -> (&str, &str) {
    if image.contains('@') {
        return (image, "");
    }
    let last_slash = image.rfind('/');
    let last_colon = image.rfind(':');
    match (last_colon, last_slash) {
        (Some(colon), Some(slash)) if colon > slash => (&image[..colon], &image[colon + 1..]),
        (Some(colon), None) => (&image[..colon], &image[colon + 1..]),
        _ => (image, "latest"),
    }
}

async fn local_image_exists(docker: &bollard::Docker, image: &str) -> bool {
    let (_, tag) = split_image_tag(image);
    let normalized = if tag == "latest" && !image.contains('@') && !image.ends_with(":latest") {
        Some(format!("{image}:latest"))
    } else {
        None
    };
    if let Ok(images) = docker.list_images(None::<ListImagesOptions<String>>).await {
        for img in images {
            if img
                .repo_tags
                .iter()
                .any(|t| t == image || normalized.as_deref() == Some(t.as_str()))
            {
                return true;
            }
        }
    }
    false
}

async fn pull_installer_image(
    docker: &bollard::Docker,
    image: &str,
    registry_auth: Option<&str>,
    pull_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), ServerError> {
    if pull_timeout.is_zero() {
        if local_image_exists(docker, image).await {
            return Ok(());
        }
        return Err(ServerError::Environment(format!(
            "installer image {image} not found locally and pull_timeout is zero"
        )));
    }

    let creds = registry_auth.and_then(crate::environment::docker::decode_registry_credentials);
    let (from_image, tag) = split_image_tag(image);
    let opts = CreateImageOptions {
        from_image,
        tag,
        ..Default::default()
    };
    let mut stream = docker.create_image(Some(opts), None, creds);

    let pull_fut = async {
        while let Some(item) = stream.next().await {
            if let Err(e) = item {
                return Err(e.to_string());
            }
        }
        Ok(())
    };

    let pull_res = tokio::select! {
        _ = cancel.cancelled() => {
            return Err(ServerError::Environment("installer image pull cancelled".to_string()));
        }
        res = tokio::time::timeout(pull_timeout, pull_fut) => {
            match res {
                Ok(inner) => inner,
                Err(_) => Err(format!("timed out after {}s pulling installer image", pull_timeout.as_secs())),
            }
        }
    };

    if let Err(err_msg) = pull_res {
        // Fallback: check if image already exists locally (matching both exact and `:latest`).
        if local_image_exists(docker, image).await {
            tracing::warn!(
                image = %image,
                error = %err_msg,
                "unable to pull requested installer image from remote source, however the image exists locally"
            );
            return Ok(());
        }
        return Err(ServerError::Environment(format!(
            "failed to pull installer image {image}: {err_msg}"
        )));
    }
    Ok(())
}

async fn remove_installer_container(
    docker: &bollard::Docker,
    name: &str,
) -> Result<(), ServerError> {
    let opts = RemoveContainerOptions {
        v: true,
        force: true,
        ..Default::default()
    };
    match tokio::time::timeout(REMOVE_CONTAINER_TIMEOUT, docker.remove_container(name, Some(opts)))
        .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        })) => Ok(()),
        Ok(Err(e)) => Err(ServerError::Environment(format!(
            "failed to remove installer container {name}: {e}"
        ))),
        Err(_) => Err(ServerError::Environment(format!(
            "timed out removing installer container {name}"
        ))),
    }
}

/// Formats the installation log header matching Go `server/install.go:442-460`,
/// including the server's environment variables.
pub fn format_install_log_header(
    server: &Server,
    script: &InstallationScript,
    timezone: &str,
) -> String {
    let envs = server.config_snapshot().environment_variables(timezone);
    let mut env_block = String::new();
    for env in &envs {
        env_block.push_str("  ");
        env_block.push_str(env);
        env_block.push('\n');
    }
    format!(
        "Pterodactyl Server Installation Log\n\n|\n| Details\n| ------------------------------\n  Server UUID:          {}\n  Container Image:      {}\n  Container Entrypoint: {}\n\n|\n| Environment Variables\n| ------------------------------\n{}\n|\n| Script Output\n| ------------------------------\n",
        server.id(),
        script.container_image,
        script.entrypoint,
        env_block,
    )
}

async fn save_install_log(
    docker: &bollard::Docker,
    cid: &str,
    server: &Server,
    script: &InstallationScript,
    log_dir: &Path,
    timezone: &str,
) -> Result<(), ServerError> {
    let install_log_dir = log_dir.join("install");
    fs::create_dir_all(&install_log_dir).map_err(|e| ServerError::Other(e.to_string()))?;
    let log_path = install_log_dir.join(format!("{}.log", server.id()));

    let mut content = format_install_log_header(server, script, timezone);

    let opts = LogsOptions::<String> {
        stdout: true,
        stderr: true,
        follow: false,
        ..Default::default()
    };
    let mut logs = docker.logs(cid, Some(opts));
    while let Some(Ok(chunk)) = logs.next().await {
        content.push_str(&String::from_utf8_lossy(&chunk.into_bytes()));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut f = open_opts
        .open(&log_path)
        .map_err(|e| ServerError::Other(e.to_string()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| ServerError::Other(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventBus;
    use crate::server::configuration::ServerConfiguration;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::TempDir;

    #[tokio::test]
    async fn installer_emits_started_notifies_before_unlock_and_completed() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(16);
        let mut rx = bus.subscribe();

        let mut cfg = ServerConfiguration::default();
        cfg.uuid = Uuid::new_v4().hyphenated().to_string();
        let srv = Arc::new(Server::new(cfg, tmp.path(), bus).unwrap());

        let notified_while_locked = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&notified_while_locked);
        let srv_ref = Arc::clone(&srv);

        let installer = Installer::new(Arc::clone(&srv), false);
        installer
            .execute_with_notify(
                |s| async move {
                    assert!(s.is_installing());
                    s.events()
                        .publish(ServerEvent::InstallOutput("installing...".into()));
                    Ok(())
                },
                move |ok| {
                    let flag = Arc::clone(&flag);
                    let srv_ref = Arc::clone(&srv_ref);
                    async move {
                        assert!(ok);
                        // Panel notification MUST run while is_installing is still true
                        // and before InstallCompleted is emitted.
                        flag.store(srv_ref.is_installing(), Ordering::SeqCst);
                    }
                },
            )
            .await
            .unwrap();

        assert!(notified_while_locked.load(Ordering::SeqCst));
        assert!(!srv.is_installing());
        assert_eq!(srv.state(), ProcessState::Offline);

        match rx.recv().await.unwrap() {
            ServerEvent::InstallStarted(_) => {}
            other => panic!("expected InstallStarted, got {other:?}"),
        }
        match rx.recv().await.unwrap() {
            ServerEvent::InstallOutput(s) => assert_eq!(s, "installing..."),
            other => panic!("expected InstallOutput, got {other:?}"),
        }
        match rx.recv().await.unwrap() {
            ServerEvent::InstallCompleted(_) => {}
            other => panic!("expected InstallCompleted, got {other:?}"),
        }
    }

    #[test]
    fn validate_install_details_requires_uuidv4() {
        assert!(validate_install_details(&ServerDetails {
            uuid: "not-a-uuid".into(),
            start_on_completion: false,
        })
        .is_err());

        assert!(validate_install_details(&ServerDetails {
            uuid: Uuid::new_v4().hyphenated().to_string(),
            start_on_completion: true,
        })
        .is_ok());
    }

    #[test]
    fn split_image_tag_defaults_untagged_to_latest() {
        assert_eq!(split_image_tag("alpine"), ("alpine", "latest"));
        assert_eq!(
            split_image_tag("ghcr.io/pterodactyl/installers"),
            ("ghcr.io/pterodactyl/installers", "latest")
        );
        assert_eq!(
            split_image_tag("ghcr.io/pterodactyl/installers:alpine"),
            ("ghcr.io/pterodactyl/installers", "alpine")
        );
        assert_eq!(
            split_image_tag("localhost:5000/my/img"),
            ("localhost:5000/my/img", "latest")
        );
        assert_eq!(
            split_image_tag("localhost:5000/my/img:v2"),
            ("localhost:5000/my/img", "v2")
        );
        assert_eq!(
            split_image_tag("alpine@sha256:abcdef"),
            ("alpine@sha256:abcdef", "")
        );
    }

    #[test]
    fn install_line_scanner_handles_split_chunks_crlf_and_64k_cap() {
        let mut scanner = InstallLineScanner::new();
        let mut lines = Vec::new();
        scanner.push(b"hello ", |l| lines.push(l));
        assert!(lines.is_empty());
        scanner.push(b"world\n\nfoo \rbar\r\npartial", |l| lines.push(l));
        assert_eq!(lines, vec!["hello world", "foo\r\nbar"]);
        scanner.finish(|l| lines.push(l));
        assert_eq!(lines, vec!["hello world", "foo\r\nbar", "partial"]);

        // 64 KiB cap splits oversized lines without unbounded buffering.
        let mut big_lines = Vec::new();
        let big = vec![b'x'; MAX_INSTALL_LINE_BYTES + 10];
        scanner.push(&big, |l| big_lines.push(l));
        scanner.finish(|l| big_lines.push(l));
        assert_eq!(big_lines.len(), 2);
        assert_eq!(big_lines[0].len(), MAX_INSTALL_LINE_BYTES);
        assert_eq!(big_lines[1].len(), 10);
    }

    #[test]
    fn build_installer_container_config_applies_resource_limits_log_config_and_dns() {
        let tmp = TempDir::new().unwrap();
        let bus = EventBus::new(16);
        let mut cfg = ServerConfiguration::default();
        cfg.uuid = Uuid::new_v4().hyphenated().to_string();
        cfg.build.memory_limit = 256; // lower than installer default 1024 -> should raise to 1024
        cfg.build.cpu_limit = 50; // lower than installer default 100 -> should raise to 100
        cfg.build.swap = 128;
        cfg.build.threads = "0-1".to_string();
        cfg.build.io_weight = 500;
        let srv = Server::new(cfg, tmp.path().join("data"), bus).unwrap();

        let script = InstallationScript {
            container_image: "ghcr.io/pterodactyl/installers:alpine".to_string(),
            entrypoint: "ash".to_string(),
            script: "#!/bin/ash\r\necho hi\r\n".to_string(),
        };
        let inst_cfg = InstallerConfig::default();
        assert_eq!(inst_cfg.dns, vec!["1.1.1.1", "1.0.0.1"]);

        let temp_install_dir = tmp.path().join("install");
        let written = write_install_script(&temp_install_dir, &script.script).unwrap();
        assert_eq!(
            fs::read_to_string(written).unwrap(),
            "#!/bin/ash\necho hi\n"
        );

        let opts = InstallerOptions::default();
        let (container_cfg, host_cfg) = build_installer_container_config_with_options(
            &srv,
            &script,
            &inst_cfg,
            &temp_install_dir,
            &opts,
        );

        assert_eq!(container_cfg.hostname.as_deref(), Some("installer"));
        assert_eq!(
            container_cfg.cmd.as_deref(),
            Some(&["ash".to_string(), "/mnt/install/install.sh".to_string()][..])
        );
        assert_eq!(
            container_cfg.image.as_deref(),
            Some("ghcr.io/pterodactyl/installers:alpine")
        );
        let mounts = host_cfg.mounts.unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].target.as_deref(), Some("/mnt/server"));
        assert_eq!(mounts[0].read_only, Some(false));
        assert_eq!(mounts[1].target.as_deref(), Some("/mnt/install"));
        assert_eq!(mounts[1].read_only, Some(true));
        assert_eq!(
            host_cfg.security_opt.as_deref(),
            Some(&["no-new-privileges".to_string()][..])
        );

        // Verify installer resource limits: memory raised to 1024 MiB (* 1.15 overhead), CPU raised to 100%, PIDs >= 4096
        assert_eq!(host_cfg.memory_reservation, Some(1024 * 1024 * 1024));
        assert_eq!(
            host_cfg.memory,
            Some(((1024.0 * 1.15 * 1024.0 * 1024.0) as f64).round() as i64)
        );
        assert_eq!(host_cfg.cpu_period, Some(100_000));
        assert_eq!(host_cfg.cpu_quota, Some(100_000));
        assert_eq!(host_cfg.pids_limit, Some(INSTALLER_PID_LIMIT));
        assert_eq!(host_cfg.cpuset_cpus.as_deref(), Some("0-1"));
        assert_eq!(
            host_cfg.log_config.as_ref().and_then(|l| l.typ.as_deref()),
            Some("local")
        );

        // Unlimited installer CPU (0) must yield unlimited CPU (None quota/period).
        let mut unlimited_opts = InstallerOptions::default();
        unlimited_opts.installer_limits.cpu = 0;
        let (_, host_unlimited) = build_installer_container_config_with_options(
            &srv,
            &script,
            &inst_cfg,
            &temp_install_dir,
            &unlimited_opts,
        );
        assert_eq!(host_unlimited.cpu_quota, None);
        assert_eq!(host_unlimited.cpu_period, None);

        // Log header includes Environment Variables section matching Go template.
        let hdr = format_install_log_header(&srv, &script, "UTC");
        assert!(hdr.contains("| Environment Variables"));
        assert!(hdr.contains("TZ=UTC"));
        assert!(hdr.contains("SERVER_MEMORY=256"));
        assert!(hdr.contains("| Script Output"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires disposable Linux QEMU VM in /wings-test cgroup with WINGS_BURST_GROUP set"]
    async fn kernel_installer_pid_lookup() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        const V2_GROUP: &str = "/sys/fs/cgroup/wings-test";
        const V1_GROUP: &str = "/sys/fs/cgroup/cpu/wings-test";

        let burst_group = std::env::var("WINGS_BURST_GROUP").expect(
            "WINGS_BURST_GROUP must be set to /sys/fs/cgroup/wings-test or /sys/fs/cgroup/cpu/wings-test",
        );
        let is_v2 = match burst_group.as_str() {
            V2_GROUP => true,
            V1_GROUP => false,
            other => panic!(
                "WINGS_BURST_GROUP must be exactly {V2_GROUP} or {V1_GROUP}, got {other:?}"
            ),
        };

        let group_dir = PathBuf::from(&burst_group);
        assert!(
            group_dir.is_dir(),
            "cgroup test directory does not exist: {}",
            group_dir.display()
        );

        let own_pid = std::process::id();
        let proc_cgroup_path = format!("/proc/{own_pid}/cgroup");
        let proc_cgroup = fs::read_to_string(&proc_cgroup_path)
            .unwrap_or_else(|e| panic!("failed to read {proc_cgroup_path}: {e}"));

        let matched = proc_cgroup.lines().any(|raw_line| {
            let line = raw_line.trim_end_matches('\r');
            let mut parts = line.splitn(3, ':');
            let (Some(hier), Some(controllers), Some(path)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return false;
            };
            if is_v2 {
                hier == "0" && controllers.is_empty() && path == "/wings-test"
            } else {
                controllers.split(',').any(|c| c == "cpu") && path == "/wings-test"
            }
        });
        assert!(
            matched,
            "process {proc_cgroup_path} is not in /wings-test (is_v2={is_v2}):\n{proc_cgroup}"
        );

        let cgroup_procs_path = group_dir.join("cgroup.procs");
        let procs_raw = fs::read_to_string(&cgroup_procs_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", cgroup_procs_path.display()));
        let pid_str = own_pid.to_string();
        assert!(
            procs_raw.lines().any(|line| line.trim() == pid_str),
            "own PID {own_pid} is not listed in {}:\n{procs_raw}",
            cgroup_procs_path.display()
        );

        let burst_file = if is_v2 {
            group_dir.join("cpu.max.burst")
        } else {
            group_dir.join("cpu.cfs_burst_us")
        };
        assert!(
            burst_file.exists(),
            "expected kernel burst file does not exist: {}",
            burst_file.display()
        );

        let read_i64_trimmed = |path: &Path| -> i64 {
            let raw = fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            raw.trim()
                .parse::<i64>()
                .unwrap_or_else(|e| panic!("failed to parse {} ({raw:?}) as i64: {e}", path.display()))
        };

        let initial_quota = if is_v2 {
            let cpu_max_path = group_dir.join("cpu.max");
            let raw = fs::read_to_string(&cpu_max_path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", cpu_max_path.display()));
            raw.split_whitespace()
                .next()
                .unwrap_or_else(|| panic!("empty {} ({raw:?})", cpu_max_path.display()))
                .parse::<i64>()
                .unwrap_or_else(|e| {
                    panic!("failed to parse quota from {} ({raw:?}): {e}", cpu_max_path.display())
                })
        } else {
            read_i64_trimmed(&group_dir.join("cpu.cfs_quota_us"))
        };
        let initial_burst = read_i64_trimmed(&burst_file);
        eprintln!(
            "[kernel_installer_pid_lookup] is_v2={is_v2} WINGS_BURST_GROUP={burst_group} own_pid={own_pid} initial_quota={initial_quota} initial_burst={initial_burst}"
        );
        eprintln!("[kernel_installer_pid_lookup] {proc_cgroup_path}:\n{proc_cgroup}");
        assert_eq!(initial_quota, 200_000, "expected initial quota 200000 before writes");
        assert_eq!(initial_burst, 200_000, "expected initial burst 200000 before writes");

        let tmp = TempDir::new().expect("failed to create temp dir for mock docker socket");
        let sock_path = tmp.path().join("docker.sock");
        let listener = UnixListener::bind(&sock_path)
            .unwrap_or_else(|e| panic!("failed to bind mock socket {}: {e}", sock_path.display()));

        let cid = "mock-installer-cid";
        let expected_inspect_suffix = format!("/containers/{cid}/json");
        let inspect_body = serde_json::json!({
            "Id": cid,
            "State": {
                "Pid": i64::from(own_pid)
            }
        })
        .to_string();

        let (req_tx, req_rx) = tokio::sync::oneshot::channel::<String>();
        let server_task = tokio::spawn(async move {
            let mut req_tx = Some(req_tx);
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 512];
                loop {
                    let n = stream.read(&mut chunk).await.expect("mock socket read failed");
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16 * 1024 {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&buf);
                let first_line = req_str.lines().next().unwrap_or("").to_string();
                if let Some(tx) = req_tx.take() {
                    let _ = tx.send(first_line.clone());
                }
                let (status, body) = if first_line.starts_with("GET ")
                    && first_line.contains(&expected_inspect_suffix)
                {
                    ("200 OK", inspect_body.as_str())
                } else {
                    ("404 Not Found", r#"{"message":"unexpected request"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            }
        });

        let sock_str = sock_path
            .to_str()
            .expect("mock docker socket path must be valid UTF-8");
        let docker = bollard::Docker::connect_with_socket(
            sock_str,
            10,
            bollard::API_DEFAULT_VERSION,
        )
        .expect("failed to connect bollard to mock unix socket");

        let mut opts = InstallerOptions::default();
        opts.cpu_burst = CpuBurstConfig {
            enabled: true,
            percent: 25,
        };

        tokio::time::timeout(
            Duration::from_secs(5),
            apply_installer_cpu_burst(&docker, cid, 200_000, &opts),
        )
        .await
        .expect("apply_installer_cpu_burst timed out");

        let observed_req = tokio::time::timeout(Duration::from_secs(2), req_rx)
            .await
            .expect("timed out waiting for mock inspect request")
            .expect("mock inspect request channel closed");
        server_task.abort();

        assert!(
            observed_req.starts_with("GET ")
                && observed_req.contains(&format!("/containers/{cid}/json")),
            "unexpected mock docker request line: {observed_req:?}"
        );

        let after_burst = read_i64_trimmed(&burst_file);
        eprintln!(
            "[kernel_installer_pid_lookup] mock_request={observed_req:?} returned_pid={own_pid} percent=25 -> kernel burst={initial_burst} -> {after_burst}"
        );
        assert_eq!(
            after_burst, 50_000,
            "expected kernel burst readback 50000 after 25% of 200000"
        );
    }
}
