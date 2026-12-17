//! Docker `ProcessEnvironment` implementation using `bollard`.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bollard::Docker;
use bollard::container::{
    AttachContainerOptions, Config as ContainerConfig, CreateContainerOptions,
    KillContainerOptions, ListContainersOptions, LogOutput, LogsOptions, RemoveContainerOptions,
    StartContainerOptions, StatsOptions, StopContainerOptions, UpdateContainerOptions,
    WaitContainerOptions,
};
use bollard::errors::Error as BollardError;
use bollard::image::{CreateImageOptions, ListImagesOptions};
use bollard::network::{CreateNetworkOptions, InspectNetworkOptions};
use bollard::secret::{HostConfig, Ipam, IpamConfig, Mount as DockerMount, MountTypeEnum};
use chrono::{DateTime, Utc};
use futures_util::{Stream, StreamExt};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as TokioMutex;

use crate::system::WingsError;

use super::config::EnvironmentConfiguration;
use super::settings::{DockerNetworkConfig, DockerRuntimeConfig};
use super::stats::{parse_container_stats, stats_uptime_delta_ms};
use super::{
    EnvironmentEvent, EnvironmentEventBus, LogCallback, ProcessEnvironment,
    ProcessStopConfiguration, ProcessState,
};

const DEFAULT_COMMAND_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum buffered console line size (64 KiB, matching Go `system/utils.go`).
pub const MAX_CONSOLE_LINE_BYTES: usize = 64 * 1024;
const REATTACH_WINDOW: Duration = Duration::from_secs(5 * 60);
const MAX_REATTACH_ATTEMPTS: u32 = 3;

/// Metadata for a Docker environment instance.
#[derive(Debug, Clone, Default)]
pub struct DockerMetadata {
    pub image: String,
    pub stop: ProcessStopConfiguration,
}

/// Connects to the Docker daemon.
///
/// Honors `DOCKER_HOST` / `DOCKER_TLS_VERIFY` / `DOCKER_CERT_PATH` environment variables when
/// `DOCKER_HOST` is set (matching Go's `client.FromEnv`), otherwise connects via an explicit
/// `docker_socket` (Unix socket or Windows named pipe) or bollard's local defaults.
pub fn connect_docker(docker_socket: Option<&str>) -> Result<Docker, WingsError> {
    if std::env::var("DOCKER_HOST")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        return Docker::connect_with_defaults()
            .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")));
    }

    if let Some(sock) = docker_socket {
        let trimmed = sock.trim();
        if !trimmed.is_empty() {
            #[cfg(unix)]
            {
                return Docker::connect_with_socket(trimmed, 120, bollard::API_DEFAULT_VERSION)
                    .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")));
            }
            #[cfg(windows)]
            {
                if trimmed.starts_with("npipe://") || trimmed.starts_with(r"\\.\pipe\") {
                    return Docker::connect_with_named_pipe(
                        trimmed,
                        120,
                        bollard::API_DEFAULT_VERSION,
                    )
                    .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")));
                }
            }
        }
    }

    Docker::connect_with_defaults()
        .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")))
}

/// Connects to Docker and negotiates the daemon's API version (falling back to the initial
/// client if the daemon cannot be reached immediately).
pub async fn connect_docker_negotiated(docker_socket: Option<&str>) -> Result<Docker, WingsError> {
    let client = connect_docker(docker_socket)?;
    match client.clone().negotiate_version().await {
        Ok(negotiated) => Ok(negotiated),
        Err(err) => {
            tracing::debug!(error = %err, "docker API version negotiation failed; using default version");
            Ok(client)
        }
    }
}

/// Computes the CFS burst allowance in microseconds for the given CFS quota and percentage.
/// The Linux kernel rejects a burst larger than the quota, so `percent` is clamped to `0..=100`.
pub fn cpu_burst_microseconds(quota: i64, percent: u64) -> i64 {
    if quota <= 0 || percent == 0 {
        return 0;
    }
    let clamped = percent.min(100) as i64;
    quota * clamped / 100
}

/// Parses the contents of a `/proc/<pid>/cgroup` file and returns the path of the CFS burst file
/// under `cgroup_root` (`<cgroup_root>/<rel>/cpu.max.burst` on v2,
/// `<cgroup_root>/cpu/<rel>/cpu.cfs_burst_us` on v1).
pub fn resolve_cgroup_cpu_file_in(
    cgroup_root: &std::path::Path,
    proc_cgroup: &str,
    v2: bool,
) -> Result<std::path::PathBuf, WingsError> {
    for raw_line in proc_cgroup.lines() {
        let line = raw_line.trim_end_matches('\r');
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(cgroup_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !cgroup_path.starts_with('/') || cgroup_path.contains("..") {
            continue;
        }
        let rel = cgroup_path.trim_start_matches('/');
        if v2 {
            if hierarchy == "0" && controllers.is_empty() {
                return Ok(if rel.is_empty() {
                    cgroup_root.join("cpu.max.burst")
                } else {
                    cgroup_root.join(rel).join("cpu.max.burst")
                });
            }
            continue;
        }
        if controllers.split(',').any(|c| c == "cpu") {
            return Ok(if rel.is_empty() {
                cgroup_root.join("cpu").join("cpu.cfs_burst_us")
            } else {
                cgroup_root.join("cpu").join(rel).join("cpu.cfs_burst_us")
            });
        }
    }
    Err(WingsError::Environment(
        "environment/docker: no cpu controller found in cgroup file".to_string(),
    ))
}

/// Parses the contents of a `/proc/<pid>/cgroup` file and returns the absolute path of the
/// CFS burst file for that process's cgroup (`cpu.max.burst` on v2, `cpu.cfs_burst_us` on v1).
pub fn resolve_cgroup_cpu_file(proc_cgroup: &str, v2: bool) -> Result<String, WingsError> {
    resolve_cgroup_cpu_file_in(std::path::Path::new("/sys/fs/cgroup"), proc_cgroup, v2).map(|p| {
        #[cfg(windows)]
        {
            p.to_string_lossy().replace('\\', "/")
        }
        #[cfg(not(windows))]
        {
            p.to_string_lossy().into_owned()
        }
    })
}

fn is_cgroup_v2_in(cgroup_root: &std::path::Path) -> bool {
    std::fs::metadata(cgroup_root.join("cgroup.controllers")).is_ok()
}

#[cfg(target_os = "linux")]
fn is_cgroup_v2() -> bool {
    static CGROUP_V2: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CGROUP_V2.get_or_init(|| is_cgroup_v2_in(std::path::Path::new("/sys/fs/cgroup")))
}

fn write_burst_file_with_v2(
    proc_root: &std::path::Path,
    cgroup_root: &std::path::Path,
    pid: i64,
    burst: i64,
    v2: bool,
) -> Result<(), WingsError> {
    if pid <= 0 {
        return Err(WingsError::Environment(format!(
            "invalid container pid for cgroup burst: {pid}"
        )));
    }
    let proc_cgroup_path = proc_root.join(pid.to_string()).join("cgroup");
    let raw = std::fs::read_to_string(&proc_cgroup_path).map_err(|e| {
        WingsError::Environment(format!(
            "failed to read {}: {e}",
            proc_cgroup_path.display()
        ))
    })?;
    let path = resolve_cgroup_cpu_file_in(cgroup_root, &raw, v2)?;
    std::fs::write(&path, burst.to_string()).map_err(|e| {
        WingsError::Environment(format!(
            "failed to write cgroup burst {}: {e}",
            path.display()
        ))
    })
}

/// Resolves and writes a CFS burst value in microseconds using custom `proc_root` and `cgroup_root`.
pub fn write_burst_file_in(
    proc_root: &std::path::Path,
    cgroup_root: &std::path::Path,
    pid: i64,
    burst: i64,
) -> Result<(), WingsError> {
    let v2 = is_cgroup_v2_in(cgroup_root);
    write_burst_file_with_v2(proc_root, cgroup_root, pid, burst, v2)
}

#[cfg(target_os = "linux")]
fn write_burst_file(pid: i64, burst: i64) -> Result<(), WingsError> {
    write_burst_file_with_v2(
        std::path::Path::new("/proc"),
        std::path::Path::new("/sys/fs/cgroup"),
        pid,
        burst,
        is_cgroup_v2(),
    )
}

fn write_cpu_burst_for_pid_with(
    container_id: &str,
    pid: i64,
    burst: i64,
    write_fn: impl FnOnce(i64, i64) -> Result<(), WingsError>,
) {
    static BURST_WARNING: std::sync::Once = std::sync::Once::new();
    if pid <= 0 {
        return;
    }
    match write_fn(pid, burst) {
        Ok(()) => {
            tracing::debug!(
                container_id = %container_id,
                burst_us = burst,
                "updated container cpu burst"
            );
        }
        Err(err) => {
            if burst > 0 {
                let mut first = false;
                BURST_WARNING.call_once(|| first = true);
                if first {
                    tracing::warn!(
                        container_id = %container_id,
                        error = %err,
                        "failed to set cpu burst, this requires Linux 5.14 or newer and a writable cgroup hierarchy"
                    );
                    return;
                }
            }
            tracing::debug!(
                container_id = %container_id,
                error = %err,
                "failed to set cpu burst"
            );
        }
    }
}

/// Writes a CFS burst value in microseconds for the given PID under custom `proc_root` and `cgroup_root`.
pub fn write_cpu_burst_for_pid_in(
    proc_root: &std::path::Path,
    cgroup_root: &std::path::Path,
    container_id: &str,
    pid: i64,
    burst: i64,
) {
    write_cpu_burst_for_pid_with(container_id, pid, burst, |p, b| {
        write_burst_file_in(proc_root, cgroup_root, p, b)
    });
}

/// Zeroes the CFS burst for a container PID under custom `proc_root` and `cgroup_root`.
pub fn clear_cpu_burst_pid_in(
    proc_root: &std::path::Path,
    cgroup_root: &std::path::Path,
    container_id: &str,
    pid: i64,
) {
    write_cpu_burst_for_pid_in(proc_root, cgroup_root, container_id, pid, 0);
}

/// Writes a CFS burst value in microseconds for the given process PID (no-op on non-Linux).
pub fn write_cpu_burst_for_pid(container_id: &str, pid: i64, burst: i64) {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (container_id, pid, burst);
    }
    #[cfg(target_os = "linux")]
    {
        write_cpu_burst_for_pid_with(container_id, pid, burst, write_burst_file);
    }
}

/// Applies the configured CFS burst to a running container given its quota, enabled flag, and percent.
/// Matches Go `environment/docker/cgroup_burst.go:SetCpuBurst`.
pub async fn set_cpu_burst(
    client: &Docker,
    container_id: &str,
    quota: i64,
    enabled: bool,
    percent: u64,
) {
    if !enabled || quota <= 0 {
        return;
    }
    let Ok(ins) = client.inspect_container(container_id, None).await else {
        return;
    };
    let pid = ins.state.and_then(|s| s.pid).unwrap_or(0);
    write_cpu_burst_for_pid(container_id, pid, cpu_burst_microseconds(quota, percent));
}

/// Applies CFS burst to a running container (public helper for `DockerEnvironment` and `installer`).
pub async fn apply_cpu_burst(
    client: &Docker,
    container_id: &str,
    quota: i64,
    _period: i64,
    burst_percent: u64,
) {
    set_cpu_burst(client, container_id, quota, true, burst_percent).await;
}

/// Zeroes the CFS burst for a container PID (must run before lowering a CFS quota).
pub fn clear_cpu_burst_pid(container_id: &str, pid: i64) {
    write_cpu_burst_for_pid(container_id, pid, 0);
}

/// Inspects a container and zeroes its CFS burst (no-op if not running or on non-Linux).
pub async fn clear_cpu_burst(client: &Docker, container_id: &str) {
    if let Ok(ins) = client.inspect_container(container_id, None).await {
        if let Some(pid) = ins.state.and_then(|s| s.pid) {
            clear_cpu_burst_pid(container_id, pid);
        }
    }
}

/// Ensures the configured Docker network exists and updates `network.driver`, `interface`, and `ispn`.
pub async fn configure_docker_network(
    client: &Docker,
    network: &mut DockerNetworkConfig,
) -> Result<(), WingsError> {
    let inspect_opts = InspectNetworkOptions::<String>::default();
    let inspected = match client.inspect_network(&network.name, Some(inspect_opts)).await {
        Ok(net) => net,
        Err(err) if is_not_found_error(&err) => {
            tracing::info!(network = %network.name, "creating missing pterodactyl0 interface...");
            let mut options = HashMap::new();
            options.insert("encryption".to_string(), "false".to_string());
            options.insert(
                "com.docker.network.bridge.default_bridge".to_string(),
                "false".to_string(),
            );
            options.insert(
                "com.docker.network.bridge.enable_icc".to_string(),
                network.enable_icc.to_string(),
            );
            options.insert(
                "com.docker.network.bridge.enable_ip_masquerade".to_string(),
                "true".to_string(),
            );
            options.insert(
                "com.docker.network.bridge.host_binding_ipv4".to_string(),
                "0.0.0.0".to_string(),
            );
            options.insert(
                "com.docker.network.bridge.name".to_string(),
                "pterodactyl0".to_string(),
            );
            options.insert(
                "com.docker.network.driver.mtu".to_string(),
                network.network_mtu.to_string(),
            );

            let create_opts = CreateNetworkOptions {
                name: network.name.clone(),
                driver: network.driver.clone(),
                enable_ipv6: true,
                internal: network.is_internal,
                ipam: Ipam {
                    driver: None,
                    config: Some(vec![
                        IpamConfig {
                            subnet: Some(network.v4_subnet.clone()),
                            gateway: Some(network.v4_gateway.clone()),
                            ..Default::default()
                        },
                        IpamConfig {
                            subnet: Some(network.v6_subnet.clone()),
                            gateway: Some(network.v6_gateway.clone()),
                            ..Default::default()
                        },
                    ]),
                    options: None,
                },
                options,
                ..Default::default()
            };

            client
                .create_network(create_opts)
                .await
                .map_err(|e| WingsError::Environment(format!("failed to create network: {e}")))?;

            if network.driver != "host"
                && network.driver != "overlay"
                && network.driver != "weavemesh"
            {
                network.interface = network.v4_gateway.clone();
            }

            client
                .inspect_network(&network.name, Some(InspectNetworkOptions::<String>::default()))
                .await
                .map_err(|e| WingsError::Environment(format!("failed to inspect network: {e}")))?
        }
        Err(err) => {
            return Err(WingsError::Environment(format!(
                "failed to inspect docker network: {e}",
                e = err
            )));
        }
    };

    if let Some(driver) = inspected.driver {
        network.driver = driver;
    }

    match network.driver.as_str() {
        "host" => {
            network.interface = "127.0.0.1".to_string();
            network.ispn = false;
        }
        "overlay" | "weavemesh" => {
            network.interface.clear();
            network.ispn = true;
        }
        _ => {
            network.ispn = false;
        }
    }

    Ok(())
}

/// Docker-backed implementation of `ProcessEnvironment`.
pub struct DockerEnvironment {
    id: String,
    configuration: EnvironmentConfiguration,
    runtime_config: RwLock<DockerRuntimeConfig>,
    meta: RwLock<DockerMetadata>,
    client: Docker,
    emitter: EnvironmentEventBus,
    log_callback: Arc<StdMutex<Option<LogCallback>>>,
    state: Arc<AtomicU8>,
    stream_input: Arc<TokioMutex<Option<Pin<Box<dyn AsyncWrite + Send>>>>>,
    attached: Arc<AtomicBool>,
    attach_gen: Arc<AtomicU64>,
    reattach_state: Arc<StdMutex<(Instant, u32)>>,
    command_write_timeout: Duration,
}

impl DockerEnvironment {
    /// Creates a new `DockerEnvironment` using the configured Docker socket or local defaults.
    pub fn new(
        id: impl Into<String>,
        meta: DockerMetadata,
        configuration: EnvironmentConfiguration,
        runtime_config: DockerRuntimeConfig,
    ) -> Result<Self, WingsError> {
        let client = connect_docker(runtime_config.socket.as_deref())?;
        Ok(Self::with_client(
            id,
            meta,
            configuration,
            runtime_config,
            client,
        ))
    }

    /// Creates a new `DockerEnvironment` with an explicit `bollard::Docker` client.
    pub fn with_client(
        id: impl Into<String>,
        meta: DockerMetadata,
        configuration: EnvironmentConfiguration,
        runtime_config: DockerRuntimeConfig,
        client: Docker,
    ) -> Self {
        Self {
            id: id.into(),
            configuration,
            runtime_config: RwLock::new(runtime_config),
            meta: RwLock::new(meta),
            client,
            emitter: EnvironmentEventBus::new(128),
            log_callback: Arc::new(StdMutex::new(None)),
            state: Arc::new(AtomicU8::new(ProcessState::Offline as u8)),
            stream_input: Arc::new(TokioMutex::new(None)),
            attached: Arc::new(AtomicBool::new(false)),
            attach_gen: Arc::new(AtomicU64::new(0)),
            reattach_state: Arc::new(StdMutex::new((Instant::now(), 0))),
            command_write_timeout: DEFAULT_COMMAND_WRITE_TIMEOUT,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn is_attached(&self) -> bool {
        self.attached.load(Ordering::Acquire)
    }

    pub fn set_stop_configuration(&self, stop: ProcessStopConfiguration) {
        self.meta.write().expect("meta lock poisoned").stop = stop;
    }

    pub fn set_image(&self, image: impl Into<String>) {
        self.meta.write().expect("meta lock poisoned").image = image.into();
    }

    pub fn set_runtime_config(&self, runtime_config: DockerRuntimeConfig) {
        *self
            .runtime_config
            .write()
            .expect("runtime_config lock poisoned") = runtime_config;
    }

    /// Atomically transitions from `expected` to `new_state`, emitting `StateChange` only on success.
    pub fn set_state_if(&self, expected: ProcessState, new_state: ProcessState) -> bool {
        if expected == new_state {
            return self.state() == new_state;
        }
        let ok = self
            .state
            .compare_exchange(
                expected as u8,
                new_state as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if ok {
            self.emitter
                .publish(EnvironmentEvent::StateChange(new_state));
        }
        ok
    }

    /// Convenience helper matching restart semantics: `wait_for_stop` followed by `start`.
    pub async fn restart(&self, stop_timeout: Duration, terminate: bool) -> Result<(), WingsError> {
        self.wait_for_stop(stop_timeout, terminate).await?;
        self.start().await
    }

    /// Sends a signal to the container if it is currently running.
    pub async fn signal_container(&self, signal: &str) -> Result<(), WingsError> {
        let inspect = match self.client.inspect_container(&self.id, None).await {
            Ok(c) => c,
            Err(e) if is_not_found_error(&e) => return Ok(()),
            Err(e) => {
                return Err(WingsError::Environment(format!(
                    "failed to inspect container: {e}"
                )));
            }
        };

        let running = inspect.state.as_ref().and_then(|s| s.running).unwrap_or(false);
        if !running {
            if self.state() != ProcessState::Offline {
                self.set_state(ProcessState::Stopping);
                self.set_state(ProcessState::Offline);
            }
            return Ok(());
        }

        self.set_state(ProcessState::Stopping);
        let opts = KillContainerOptions {
            signal: signal.to_string(),
        };
        if let Err(e) = self.client.kill_container(&self.id, Some(opts)).await {
            if !is_not_found_error(&e) {
                return Err(WingsError::Environment(format!(
                    "failed to signal container: {e}"
                )));
            }
        }
        Ok(())
    }

    async fn close_stream(&self) {
        self.attached.store(false, Ordering::Release);
        let mut guard = crate::cmd::measure_wait("Docker::input", self.stream_input.lock()).await;
        if let Some(mut writer) = guard.take() {
            let _ = writer.shutdown().await;
        }
    }

    async fn ensure_image_exists(&self, img: &str) -> Result<(), WingsError> {
        self.emitter.publish(EnvironmentEvent::DockerImagePullStarted);
        let _guard = PullCompletedGuard(&self.emitter);

        if img.starts_with('~') {
            return Ok(());
        }

        let auth = {
            let runtime = self
                .runtime_config
                .read()
                .expect("runtime_config lock poisoned");
            find_registry_auth(&runtime.registry_auth, img)
        };

        let (from_image, tag) = split_image_ref(img);
        let opts = CreateImageOptions {
            from_image,
            tag: tag.clone(),
            ..Default::default()
        };

        let creds = auth.as_deref().and_then(decode_registry_credentials);

        let mut pull_stream = self.client.create_image(Some(opts), None, creds);
        let pull_timeout = Duration::from_secs(15 * 60);

        let pull_res = tokio::time::timeout(pull_timeout, async {
            while let Some(item) = pull_stream.next().await {
                match item {
                    Ok(info) => {
                        let status = info.status.unwrap_or_default();
                        let progress = info.progress.unwrap_or_default();
                        let msg = format!("{status} {progress}");
                        self.emitter
                            .publish(EnvironmentEvent::DockerImagePullStatus(msg));
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })
        .await;

        match pull_res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(pull_err)) => {
                // Fallback: check if image exists locally.
                let images = self
                    .client
                    .list_images(Some(ListImagesOptions::<String>::default()))
                    .await
                    .map_err(|e| {
                        WingsError::Environment(format!("failed to list local images: {e}"))
                    })?;

                let untagged_latest = (!tag.is_empty() && !img.contains('@') && !has_explicit_tag(img))
                    .then(|| format!("{img}:{tag}"));

                for local in images {
                    if local.repo_tags.iter().any(|t| {
                        t == img
                            || untagged_latest
                                .as_deref()
                                .is_some_and(|latest| t == latest)
                    }) {
                        tracing::warn!(
                            image = %img,
                            container_id = %self.id,
                            error = %pull_err,
                            "unable to pull image, but image exists locally"
                        );
                        return Ok(());
                    }
                }

                Err(WingsError::Environment(format!(
                    "failed to pull \"{img}\" image for server: {pull_err}"
                )))
            }
            Err(_) => Err(WingsError::Environment(format!(
                "timed out pulling \"{img}\" image"
            ))),
        }
    }

    async fn ensure_force_outgoing_network(&self, ip: &str) -> Result<String, WingsError> {
        let network_name = force_outgoing_network_name(ip);
        match self
            .client
            .inspect_network(&network_name, Some(InspectNetworkOptions::<String>::default()))
            .await
        {
            Ok(_) => Ok(network_name),
            Err(e) if is_not_found_error(&e) => {
                let mut options = HashMap::new();
                options.insert("encryption".to_string(), "false".to_string());
                options.insert(
                    "com.docker.network.bridge.default_bridge".to_string(),
                    "false".to_string(),
                );
                options.insert("com.docker.network.host_ipv4".to_string(), ip.to_string());

                let opts = CreateNetworkOptions {
                    name: network_name.clone(),
                    driver: "bridge".to_string(),
                    enable_ipv6: false,
                    internal: false,
                    attachable: false,
                    ingress: false,
                    options,
                    ..Default::default()
                };
                self.client.create_network(opts).await.map_err(|e| {
                    WingsError::Environment(format!("failed to create outgoing IP network: {e}"))
                })?;
                Ok(network_name)
            }
            Err(e) => Err(WingsError::Environment(format!(
                "failed to inspect outgoing IP network: {e}"
            ))),
        }
    }

    async fn poll_resources_loop(
        client: Docker,
        id: String,
        state: Arc<AtomicU8>,
        emitter: EnvironmentEventBus,
    ) {
        if ProcessState::from_u8(state.load(Ordering::Acquire)) == ProcessState::Offline {
            return;
        }

        let mut uptime = match compute_uptime(&client, &id).await {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!(container_id = %id, error = %e, "failed to calculate initial uptime");
                0
            }
        };

        let mut stats_stream = client.stats(
            &id,
            Some(StatsOptions {
                stream: true,
                one_shot: false,
            }),
        );

        let mut last_read: Option<DateTime<Utc>> = None;

        while let Some(item) = stats_stream.next().await {
            if ProcessState::from_u8(state.load(Ordering::Acquire)) == ProcessState::Offline {
                break;
            }

            match item {
                Ok(raw) => {
                    if let Some(delta) = stats_uptime_delta_ms(&raw.read, &raw.preread) {
                        uptime += delta;
                    } else if let Ok(read_ts) = DateTime::parse_from_rfc3339(&raw.read) {
                        let read_utc = read_ts.with_timezone(&Utc);
                        if let Some(prev) = last_read {
                            let delta = read_utc.signed_duration_since(prev).num_milliseconds();
                            if delta > 0 {
                                uptime += delta;
                            }
                        }
                    }
                    if let Ok(read_ts) = DateTime::parse_from_rfc3339(&raw.read) {
                        last_read = Some(read_ts.with_timezone(&Utc));
                    }

                    let parsed = parse_container_stats(&raw, uptime);
                    emitter.publish(EnvironmentEvent::Resources(parsed));
                }
                Err(e) => {
                    tracing::warn!(container_id = %id, error = %e, "error reading Docker stats stream");
                    break;
                }
            }
        }
    }

    fn attach_handle(&self) -> AttachHandle {
        AttachHandle {
            id: self.id.clone(),
            client: self.client.clone(),
            state: Arc::clone(&self.state),
            emitter: self.emitter.clone(),
            log_callback: Arc::clone(&self.log_callback),
            stream_input: Arc::clone(&self.stream_input),
            attached: Arc::clone(&self.attached),
            attach_gen: Arc::clone(&self.attach_gen),
            reattach_state: Arc::clone(&self.reattach_state),
        }
    }

    async fn apply_env_cpu_burst(&self) {
        let (enabled, percent, period) = {
            let runtime = self
                .runtime_config
                .read()
                .expect("runtime_config lock poisoned");
            (
                runtime.cpu_burst_enabled,
                runtime.cpu_burst_percent,
                runtime.cpu_period_microseconds(),
            )
        };
        let cpu_limit = self.configuration.limits().cpu_limit;
        if cpu_limit <= 0 {
            return;
        }
        let quota = cpu_limit * period / 100;
        set_cpu_burst(&self.client, &self.id, quota, enabled, percent).await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamDropOutcome {
    MarkOffline,
    Reattached,
    Terminated,
}

/// Advances the reattach attempt window and reports whether another attach attempt is permitted.
fn record_reattach_attempt(state: &mut (Instant, u32), now: Instant) -> bool {
    if now.saturating_duration_since(state.0) > REATTACH_WINDOW {
        state.0 = now;
        state.1 = 0;
    }
    state.1 = state.1.saturating_add(1);
    state.1 <= MAX_REATTACH_ATTEMPTS
}

async fn handle_stream_drop_with<FInspect, FAttach, FTerminate, FutInspect, FutAttach, FutTerm>(
    reattach_state: &StdMutex<(Instant, u32)>,
    container_id: &str,
    inspect_running: FInspect,
    do_attach: FAttach,
    do_terminate: FTerminate,
) -> StreamDropOutcome
where
    FInspect: Fn() -> FutInspect,
    FutInspect: std::future::Future<Output = bool>,
    FAttach: FnOnce() -> FutAttach,
    FutAttach: std::future::Future<Output = Result<(), WingsError>>,
    FTerminate: FnOnce() -> FutTerm,
    FutTerm: std::future::Future<Output = Result<(), WingsError>>,
{
    if !inspect_running().await {
        return StreamDropOutcome::MarkOffline;
    }

    let allow_reattach = {
        let mut rs = reattach_state.lock().expect("reattach lock poisoned");
        record_reattach_attempt(&mut rs, Instant::now())
    };

    if allow_reattach {
        tracing::warn!(
            container_id = %container_id,
            "lost the attached stream for a running container, attaching again"
        );
        match do_attach().await {
            Ok(()) => return StreamDropOutcome::Reattached,
            Err(err) => {
                // If the container stopped while attaching, treat it as a normal stop so crash
                // detection still applies (matching Go environment/docker/container.go:150-154).
                if !inspect_running().await {
                    return StreamDropOutcome::MarkOffline;
                }
                tracing::error!(
                    container_id = %container_id,
                    error = %err,
                    "failed to attach to running container"
                );
            }
        }
    }

    tracing::error!(
        container_id = %container_id,
        "unable to stay attached to running container, terminating it"
    );
    if let Err(err) = do_terminate().await {
        tracing::error!(
            container_id = %container_id,
            error = %err,
            "failed to terminate container"
        );
    }
    StreamDropOutcome::Terminated
}

#[derive(Clone)]
struct AttachHandle {
    id: String,
    client: Docker,
    state: Arc<AtomicU8>,
    emitter: EnvironmentEventBus,
    log_callback: Arc<StdMutex<Option<LogCallback>>>,
    stream_input: Arc<TokioMutex<Option<Pin<Box<dyn AsyncWrite + Send>>>>>,
    attached: Arc<AtomicBool>,
    attach_gen: Arc<AtomicU64>,
    reattach_state: Arc<StdMutex<(Instant, u32)>>,
}

impl AttachHandle {
    fn set_state(&self, new_state: ProcessState) {
        let prev = self.state.swap(new_state as u8, Ordering::AcqRel);
        if prev != new_state as u8 {
            self.emitter
                .publish(EnvironmentEvent::StateChange(new_state));
        }
    }

    async fn attach(&self) -> Result<(), WingsError> {
        if self.attached.load(Ordering::Acquire) {
            return Ok(());
        }

        let opts = AttachContainerOptions::<String> {
            stdin: Some(true),
            stdout: Some(true),
            stderr: Some(true),
            stream: Some(true),
            ..Default::default()
        };

        let results = self
            .client
            .attach_container(&self.id, Some(opts))
            .await
            .map_err(|e| WingsError::Environment(format!("error attaching to container: {e}")))?;

        let generation = {
            let mut guard = crate::cmd::measure_wait("Docker::input", self.stream_input.lock()).await;
            if self.attached.load(Ordering::Acquire) || guard.is_some() {
                // Another caller attached concurrently; close the duplicate stream.
                let mut dup_input = results.input;
                let _ = dup_input.shutdown().await;
                return Ok(());
            }
            let generation = self.attach_gen.fetch_add(1, Ordering::AcqRel) + 1;
            *guard = Some(results.input);
            self.attached.store(true, Ordering::Release);
            generation
        };

        self.spawn_attach_tasks(results.output, generation);
        Ok(())
    }

    async fn terminate_sigkill(&self) -> Result<(), WingsError> {
        let inspect = match self.client.inspect_container(&self.id, None).await {
            Ok(c) => c,
            Err(e) if is_not_found_error(&e) => {
                self.set_state(ProcessState::Offline);
                return Ok(());
            }
            Err(e) => {
                return Err(WingsError::Environment(format!(
                    "failed to inspect container: {e}"
                )));
            }
        };

        let running = inspect.state.as_ref().and_then(|s| s.running).unwrap_or(false);
        if running {
            // Transition through Stopping before SIGKILL -> Offline to suppress crash detection.
            self.set_state(ProcessState::Stopping);
            let opts = KillContainerOptions {
                signal: "SIGKILL".to_string(),
            };
            if let Err(e) = self.client.kill_container(&self.id, Some(opts)).await {
                if !is_not_found_error(&e) {
                    return Err(WingsError::Environment(format!(
                        "failed to signal container: {e}"
                    )));
                }
            }
        } else if ProcessState::from_u8(self.state.load(Ordering::Acquire)) != ProcessState::Offline
        {
            self.set_state(ProcessState::Stopping);
        }

        self.set_state(ProcessState::Offline);
        Ok(())
    }

    async fn reattach(&self) -> bool {
        let inspect_fn = || {
            let client = self.client.clone();
            let id = self.id.clone();
            async move {
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    client.inspect_container(&id, None),
                )
                .await
                {
                    Ok(Ok(c)) => c.state.as_ref().and_then(|s| s.running).unwrap_or(false),
                    _ => false,
                }
            }
        };

        let attach_handle = self.clone();
        let attach_fn = move || async move {
            tokio::time::timeout(Duration::from_secs(30), attach_handle.attach())
                .await
                .map_err(|_| WingsError::Environment("timed out reattaching to container".into()))?
        };

        let term_handle = self.clone();
        let term_fn = move || async move {
            tokio::time::timeout(Duration::from_secs(30), term_handle.terminate_sigkill())
                .await
                .map_err(|_| {
                    WingsError::Environment("timed out terminating container".into())
                })?
        };

        let outcome = handle_stream_drop_with(
            &self.reattach_state,
            &self.id,
            inspect_fn,
            attach_fn,
            term_fn,
        )
        .await;

        matches!(
            outcome,
            StreamDropOutcome::Reattached | StreamDropOutcome::Terminated
        )
    }

    fn spawn_attach_tasks(
        &self,
        mut output: Pin<Box<dyn Stream<Item = Result<LogOutput, BollardError>> + Send>>,
        generation: u64,
    ) {
        let handle = self.clone();
        let stats_handle = tokio::spawn(DockerEnvironment::poll_resources_loop(
            self.client.clone(),
            self.id.clone(),
            Arc::clone(&self.state),
            self.emitter.clone(),
        ));

        tokio::spawn(async move {
            let mut line_buf = Vec::with_capacity(1024);

            while let Some(item) = output.next().await {
                match item {
                    Ok(chunk) => {
                        let bytes = match chunk {
                            LogOutput::StdOut { message }
                            | LogOutput::StdErr { message }
                            | LogOutput::Console { message }
                            | LogOutput::StdIn { message } => message,
                        };
                        let cb = handle
                            .log_callback
                            .lock()
                            .expect("log_callback lock poisoned")
                            .clone();
                        scan_console_bytes(&mut line_buf, &bytes, &cb);
                    }
                    Err(e) => {
                        tracing::warn!(
                            container_id = %handle.id,
                            error = %e,
                            "error reading container console output"
                        );
                        break;
                    }
                }
            }

            if !line_buf.is_empty() {
                let cb = handle
                    .log_callback
                    .lock()
                    .expect("log_callback lock poisoned")
                    .clone();
                flush_console_buffer(&mut line_buf, &cb);
            }

            stats_handle.abort();

            {
                let mut guard =
                    crate::cmd::measure_wait("Docker::attach", handle.stream_input.lock()).await;
                if handle.attach_gen.load(Ordering::Acquire) != generation {
                    return;
                }
                handle.attached.store(false, Ordering::Release);
                *guard = None;
            }

            if handle.reattach().await {
                return;
            }

            if handle.attach_gen.load(Ordering::Acquire) != generation {
                return;
            }
            handle.set_state(ProcessState::Offline);
        });
    }
}

struct PullCompletedGuard<'a>(&'a EnvironmentEventBus);

impl Drop for PullCompletedGuard<'_> {
    fn drop(&mut self) {
        self.0.publish(EnvironmentEvent::DockerImagePullCompleted);
    }
}

pub(crate) fn decode_registry_credentials(b64: &str) -> Option<bollard::auth::DockerCredentials> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::URL_SAFE
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64))
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    Some(bollard::auth::DockerCredentials {
        username: val
            .get("username")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        password: val
            .get("password")
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        ..Default::default()
    })
}

fn has_explicit_tag(img: &str) -> bool {
    let without_digest = img.split('@').next().unwrap_or(img);
    match without_digest.rfind(':') {
        Some(idx) => !without_digest[idx..].contains('/'),
        None => false,
    }
}

/// Splits an image reference into `(from_image, tag)` for Docker `ImageCreate`, defaulting
/// untagged non-digest references to `"latest"` so Docker does not pull all tags.
pub fn split_image_ref(img: &str) -> (String, String) {
    let trimmed = img.trim();
    if trimmed.contains('@') {
        return (trimmed.to_string(), String::new());
    }
    if let Some(idx) = trimmed.rfind(':') {
        if !trimmed[idx..].contains('/') {
            let repo = &trimmed[..idx];
            let tag = &trimmed[idx + 1..];
            if tag.is_empty() {
                return (repo.to_string(), "latest".to_string());
            }
            return (repo.to_string(), tag.to_string());
        }
    }
    (trimmed.to_string(), "latest".to_string())
}

fn parse_image_domain_path(img: &str) -> Option<(String, String)> {
    let trimmed = img.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_digest = trimmed.split('@').next().unwrap_or(trimmed);
    let without_tag = match without_digest.rfind(':') {
        Some(idx) if !without_digest[idx..].contains('/') => &without_digest[..idx],
        _ => without_digest,
    };

    let parts: Vec<&str> = without_tag.splitn(2, '/').collect();
    if parts.len() == 1 {
        return Some(("docker.io".to_string(), format!("library/{}", parts[0])));
    }
    let first = parts[0];
    if first.contains('.') || first.contains(':') || first == "localhost" {
        let lower = first.to_ascii_lowercase();
        let domain = if lower == "index.docker.io" || lower == "registry-1.docker.io" {
            "docker.io".to_string()
        } else {
            lower
        };
        let path = if domain == "docker.io" && !parts[1].contains('/') {
            format!("library/{}", parts[1])
        } else {
            parts[1].to_string()
        };
        Some((domain, path))
    } else {
        Some(("docker.io".to_string(), without_tag.to_string()))
    }
}

fn parse_registry_domain_path(registry: &str) -> Option<(String, String)> {
    let mut r = registry.trim().to_string();
    if r.is_empty() {
        return None;
    }
    if let Ok(u) = url::Url::parse(&r) {
        if let Some(host) = u.host_str() {
            let p = u.path().trim_matches('/');
            let host_port = match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
            r = if p.is_empty() || p == "v1" || p == "v2" {
                host_port
            } else {
                format!("{host_port}/{p}")
            };
        }
    }
    let r = r.trim_matches('/');
    if r.is_empty() {
        return None;
    }
    let mut parts = r.splitn(2, '/');
    let first = parts.next()?.to_ascii_lowercase();
    let domain = if first == "index.docker.io" || first == "registry-1.docker.io" {
        "docker.io".to_string()
    } else if !first.contains('.') && !first.contains(':') && first != "localhost" {
        // Bare org path like "myorg" -> docker.io/myorg
        return Some(("docker.io".to_string(), r.to_ascii_lowercase()));
    } else {
        first
    };
    let mut path = parts.next().unwrap_or("").to_string();
    if domain == "docker.io" && (path == "v1" || path == "v2") {
        path.clear();
    }
    Some((domain, path))
}

fn registry_path_matches(registry_path: &str, image_path: &str) -> bool {
    if registry_path.is_empty() {
        return true;
    }
    image_path == registry_path || image_path.starts_with(&format!("{registry_path}/"))
}

/// Finds the most specific matching registry credential for `img` using normalized domain
/// equality and path boundary checks (matching Go `config/config_docker.go:RegistryCredentialsForImage`).
pub fn find_registry_auth(auth_map: &HashMap<String, String>, img: &str) -> Option<String> {
    let (image_domain, image_path) = parse_image_domain_path(img)?;
    let mut best: Option<(usize, &str, &str)> = None;

    for (registry, b64) in auth_map {
        let Some((domain, path)) = parse_registry_domain_path(registry) else {
            continue;
        };
        if domain != image_domain || !registry_path_matches(&path, &image_path) {
            continue;
        }
        let score = domain.len() + path.len();
        let take = match best {
            None => true,
            Some((best_score, best_reg, _)) => {
                score > best_score || (score == best_score && registry.as_str() < best_reg)
            }
        };
        if take {
            best = Some((score, registry.as_str(), b64.as_str()));
        }
    }

    best.map(|(_, _, b64)| b64.to_string())
}

async fn compute_uptime(client: &Docker, id: &str) -> Result<i64, WingsError> {
    let ins = client
        .inspect_container(id, None)
        .await
        .map_err(|e| WingsError::Environment(format!("failed to inspect container: {e}")))?;

    let running = ins.state.as_ref().and_then(|s| s.running).unwrap_or(false);
    if !running {
        return Ok(0);
    }

    let started_at = ins
        .state
        .as_ref()
        .and_then(|s| s.started_at.as_deref())
        .unwrap_or_default();

    let started = DateTime::parse_from_rfc3339(started_at).map_err(|e| {
        WingsError::Environment(format!("failed to parse container start time: {e}"))
    })?;
    let elapsed = Utc::now()
        .signed_duration_since(started.with_timezone(&Utc))
        .num_milliseconds();
    Ok(elapsed.max(0))
}

#[async_trait]
impl ProcessEnvironment for DockerEnvironment {
    fn env_type(&self) -> &str {
        "docker"
    }

    fn config(&self) -> &EnvironmentConfiguration {
        &self.configuration
    }

    fn update_metadata(&self, metadata: DockerMetadata) {
        *self.meta.write().expect("meta lock poisoned") = metadata;
    }

    fn events(&self) -> &EnvironmentEventBus {
        &self.emitter
    }

    async fn exists(&self) -> Result<bool, WingsError> {
        match self.client.inspect_container(&self.id, None).await {
            Ok(_) => Ok(true),
            Err(e) if is_not_found_error(&e) => Ok(false),
            Err(e) => Err(WingsError::Environment(format!(
                "failed to inspect container: {e}"
            ))),
        }
    }

    async fn is_running(&self) -> Result<bool, WingsError> {
        let ins = self
            .client
            .inspect_container(&self.id, None)
            .await
            .map_err(|e| WingsError::Environment(format!("failed to inspect container: {e}")))?;
        Ok(ins.state.and_then(|s| s.running).unwrap_or(false))
    }

    async fn in_situ_update(&self) -> Result<(), WingsError> {
        let container_pid = match self.client.inspect_container(&self.id, None).await {
            Ok(c) => c.state.and_then(|s| s.pid).unwrap_or(0),
            Err(e) if is_not_found_error(&e) => return Ok(()),
            Err(e) => {
                return Err(WingsError::Environment(format!(
                    "could not inspect container: {e}"
                )));
            }
        };

        // The Linux kernel rejects a CFS quota lower than the current burst, so clear burst
        // before applying updated limits and re-apply it afterwards.
        clear_cpu_burst_pid(&self.id, container_pid);

        let resources = {
            let runtime = self
                .runtime_config
                .read()
                .expect("runtime_config lock poisoned");
            self.configuration.limits().as_container_resources(&runtime)
        };

        let update_cfg = UpdateContainerOptions::<String> {
            memory: resources.memory,
            memory_reservation: resources.memory_reservation,
            memory_swap: resources.memory_swap,
            oom_kill_disable: resources.oom_kill_disable,
            pids_limit: resources.pids_limit,
            blkio_weight: resources.blkio_weight,
            cpu_quota: resources.cpu_quota,
            cpu_period: resources.cpu_period,
            cpu_shares: resources.cpu_shares.map(|v| v as isize),
            cpuset_cpus: resources.cpuset_cpus,
            ..Default::default()
        };

        self.client
            .update_container(&self.id, update_cfg)
            .await
            .map_err(|e| WingsError::Environment(format!("could not update container: {e}")))?;

        self.apply_env_cpu_burst().await;
        Ok(())
    }

    async fn on_before_start(&self) -> Result<(), WingsError> {
        let rm_opts = RemoveContainerOptions {
            v: true,
            ..Default::default()
        };
        if let Err(e) = self.client.remove_container(&self.id, Some(rm_opts)).await {
            if !is_not_found_error(&e) {
                return Err(WingsError::Environment(format!(
                    "failed to remove container during pre-boot: {e}"
                )));
            }
        }

        self.create().await
    }

    async fn start(&self) -> Result<(), WingsError> {
        match self.client.inspect_container(&self.id, None).await {
            Ok(c) => {
                if c.state.as_ref().and_then(|s| s.running).unwrap_or(false) {
                    self.set_state(ProcessState::Running);
                    self.apply_env_cpu_burst().await;
                    return self.attach().await;
                }

                // Truncate existing container log file before start (matching Go power.go:88-92).
                if let Some(ref log_path) = c.log_path {
                    if !log_path.is_empty() && std::path::Path::new(log_path).exists() {
                        std::fs::OpenOptions::new()
                            .write(true)
                            .truncate(true)
                            .open(log_path)
                            .map_err(|e| {
                                WingsError::Environment(format!(
                                    "failed to truncate instance logs: {e}"
                                ))
                            })?;
                    }
                }
            }
            Err(e) if is_not_found_error(&e) => {}
            Err(e) => {
                return Err(WingsError::Environment(format!(
                    "failed to inspect container: {e}"
                )));
            }
        }

        self.set_state(ProcessState::Starting);

        let res: Result<(), WingsError> = async {
            self.on_before_start().await?;

            tokio::time::timeout(Duration::from_secs(30), async {
                self.attach().await?;
                if let Err(e) = self
                    .client
                    .start_container(&self.id, None::<StartContainerOptions<String>>)
                    .await
                {
                    self.close_stream().await;
                    return Err(WingsError::Environment(format!(
                        "failed to start container: {e}"
                    )));
                }
                self.apply_env_cpu_burst().await;
                Ok(())
            })
            .await
            .map_err(|_| WingsError::Environment("timed out starting container".to_string()))??;

            Ok(())
        }
        .await;

        if res.is_err() {
            if self.state() != ProcessState::Offline {
                self.set_state(ProcessState::Stopping);
                self.set_state(ProcessState::Offline);
            }
        }

        res
    }

    async fn stop(&self) -> Result<(), WingsError> {
        let stop_cfg = self.meta.read().expect("meta lock poisoned").stop.clone();

        if self.state() != ProcessState::Offline {
            self.set_state(ProcessState::Stopping);
        }

        match stop_cfg {
            ProcessStopConfiguration::Signal(ref val) => {
                let signal = normalize_stop_signal(val);
                return self.signal_container(signal).await;
            }
            ProcessStopConfiguration::Command(ref cmd) if self.is_attached() => {
                return self.send_command(cmd).await;
            }
            _ => {}
        }

        let opts = StopContainerOptions { t: -1 };
        if let Err(e) = self.client.stop_container(&self.id, Some(opts)).await {
            if is_not_found_error(&e) {
                self.close_stream().await;
                self.set_state(ProcessState::Offline);
                return Ok(());
            }
            return Err(WingsError::Environment(format!(
                "cannot stop container: {e}"
            )));
        }

        Ok(())
    }

    async fn wait_for_stop(&self, duration: Duration, terminate: bool) -> Result<(), WingsError> {
        let deadline = tokio::time::Instant::now() + duration;

        let stop_res = tokio::time::timeout_at(deadline, self.stop()).await;
        match stop_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if terminate {
                    tracing::warn!(container_id = %self.id, error = %e, "failed to stop container; terminating");
                    return self.terminate("SIGKILL").await;
                }
                return Err(e);
            }
            Err(_) => {
                if terminate {
                    return self.terminate("SIGKILL").await;
                }
                return Err(WingsError::Environment(
                    "timed out waiting for stop command".to_string(),
                ));
            }
        }

        let mut wait_stream = self.client.wait_container(
            &self.id,
            Some(WaitContainerOptions {
                condition: "not-running",
            }),
        );

        match tokio::time::timeout_at(deadline, wait_stream.next()).await {
            Ok(Some(Ok(_))) | Ok(None) => Ok(()),
            Ok(Some(Err(e))) if is_not_found_error(&e) => Ok(()),
            Ok(Some(Err(e))) => {
                if terminate {
                    tracing::warn!(container_id = %self.id, error = %e, "error waiting for container stop; terminating");
                    self.terminate("SIGKILL").await
                } else {
                    Err(WingsError::Environment(format!(
                        "error waiting for container stop: {e}"
                    )))
                }
            }
            Err(_) => {
                if terminate {
                    self.terminate("SIGKILL").await
                } else {
                    Err(WingsError::Environment(
                        "timed out waiting for container to stop".to_string(),
                    ))
                }
            }
        }
    }

    async fn terminate(&self, signal: &str) -> Result<(), WingsError> {
        self.signal_container(signal).await?;
        self.set_state(ProcessState::Offline);
        Ok(())
    }

    async fn destroy(&self) -> Result<(), WingsError> {
        if self.state() != ProcessState::Offline {
            self.set_state(ProcessState::Stopping);
        }
        let opts = RemoveContainerOptions {
            v: true,
            link: false,
            force: true,
        };
        let res = self.client.remove_container(&self.id, Some(opts)).await;
        self.close_stream().await;
        self.set_state(ProcessState::Offline);

        match res {
            Ok(()) => Ok(()),
            Err(e) if is_not_found_error(&e) => Ok(()),
            Err(e) => Err(WingsError::Environment(format!(
                "failed to remove container: {e}"
            ))),
        }
    }

    async fn exit_state(&self) -> Result<(u32, bool), WingsError> {
        match self.client.inspect_container(&self.id, None).await {
            Ok(c) => {
                let Some(state) = c.state else {
                    return Ok((1, false));
                };
                let code = state.exit_code.unwrap_or(0).max(0) as u32;
                let oom = state.oom_killed.unwrap_or(false);
                Ok((code, oom))
            }
            Err(e) if is_not_found_error(&e) => Ok((1, false)),
            Err(e) => Err(WingsError::Environment(format!(
                "failed to inspect container: {e}"
            ))),
        }
    }

    async fn create(&self) -> Result<(), WingsError> {
        match self.client.inspect_container(&self.id, None).await {
            Ok(_) => return Ok(()),
            Err(e) if is_not_found_error(&e) => {}
            Err(e) => {
                return Err(WingsError::Environment(format!(
                    "failed to inspect container: {e}"
                )));
            }
        }

        let image = self.meta.read().expect("meta lock poisoned").image.clone();
        self.ensure_image_exists(&image).await?;

        let runtime = self
            .runtime_config
            .read()
            .expect("runtime_config lock poisoned")
            .clone();

        let allocs = self.configuration.allocations();
        let network_mode = if allocs.force_outgoing_ip {
            self.ensure_force_outgoing_network(&allocs.default_mapping.ip)
                .await?
        } else {
            runtime.network.mode.clone()
        };

        let container_cfg = build_container_config(&self.id, &image, &self.configuration, &runtime);
        let host_cfg = build_host_config(&self.configuration, &runtime, network_mode);

        let full_cfg = ContainerConfig {
            host_config: Some(host_cfg),
            ..container_cfg
        };

        let create_opts = CreateContainerOptions {
            name: self.id.clone(),
            platform: None,
        };

        self.client
            .create_container(Some(create_opts), full_cfg)
            .await
            .map_err(|e| WingsError::Environment(format!("failed to create container: {e}")))?;

        Ok(())
    }

    async fn attach(&self) -> Result<(), WingsError> {
        self.attach_handle().attach().await
    }

    async fn send_command(&self, cmd: &str) -> Result<(), WingsError> {
        validate_command(cmd)?;

        if !self.is_attached() {
            return Err(WingsError::Environment(
                "not attached to instance".to_string(),
            ));
        }

        let stop = self.meta.read().expect("meta lock poisoned").stop.clone();
        if let ProcessStopConfiguration::Command(ref stop_cmd) = stop {
            if cmd == stop_cmd {
                self.set_state(ProcessState::Stopping);
            }
        }

        send_command_with_mutex(&self.stream_input, cmd, self.command_write_timeout).await
    }

    async fn read_log(&self, lines: usize) -> Result<Vec<String>, WingsError> {
        let opts = LogsOptions::<String> {
            stdout: true,
            stderr: true,
            tail: lines.to_string(),
            ..Default::default()
        };

        let mut stream = self.client.logs(&self.id, Some(opts));
        let mut chunks = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(log) => {
                    let bytes = match log {
                        LogOutput::StdOut { message }
                        | LogOutput::StdErr { message }
                        | LogOutput::Console { message }
                        | LogOutput::StdIn { message } => message.to_vec(),
                    };
                    chunks.push(bytes);
                }
                Err(e) => {
                    return Err(WingsError::Environment(format!(
                        "failed to read container logs: {e}"
                    )));
                }
            }
        }

        Ok(collect_log_chunks(chunks))
    }

    fn state(&self) -> ProcessState {
        ProcessState::from_u8(self.state.load(Ordering::Acquire))
    }

    fn set_state(&self, state: ProcessState) {
        let prev = self.state.swap(state as u8, Ordering::AcqRel);
        if prev != state as u8 {
            self.emitter.publish(EnvironmentEvent::StateChange(state));
        }
    }

    fn set_state_if(&self, expected: ProcessState, new_state: ProcessState) -> bool {
        DockerEnvironment::set_state_if(self, expected, new_state)
    }

    async fn uptime(&self) -> Result<i64, WingsError> {
        compute_uptime(&self.client, &self.id).await
    }

    fn set_log_callback(&self, cb: Option<LogCallback>) {
        *self
            .log_callback
            .lock()
            .expect("log_callback lock poisoned") = cb;
    }
}

/// Validates that a console command does not contain disallowed control characters.
pub fn validate_command(cmd: &str) -> Result<(), WingsError> {
    if cmd.chars().any(|c| {
        let code = c as u32;
        (code < 0x20 && c != '\t' && c != '\n' && c != '\r') || code == 0x7f
    }) {
        return Err(WingsError::Environment(
            "command contains control characters".to_string(),
        ));
    }
    Ok(())
}

/// Normalizes a configured stop signal string to one of Docker's supported signals.
pub fn normalize_stop_signal(sig: &str) -> &'static str {
    match sig.to_uppercase().as_str() {
        "SIGABRT" => "SIGABRT",
        "SIGINT" | "C" => "SIGINT",
        "SIGTERM" => "SIGTERM",
        "SIGKILL" => "SIGKILL",
        _ => "SIGKILL",
    }
}

/// Computes the dedicated bridge network name when `force_outgoing_ip` is enabled.
pub fn force_outgoing_network_name(ip: &str) -> String {
    format!("ip-{}", ip.replace(['.', ':'], "-"))
}

/// Rewrites `SERVER_IP=127.0.0.1` to `SERVER_IP=<interface_ip>`.
pub fn rewrite_server_ip_env(envs: Vec<String>, interface_ip: &str) -> Vec<String> {
    envs.into_iter()
        .map(|v| {
            if v == "SERVER_IP=127.0.0.1" {
                format!("SERVER_IP={interface_ip}")
            } else {
                v
            }
        })
        .collect()
}

/// Builds Bollard's `ContainerConfig` from environment settings and runtime config.
pub fn build_container_config(
    id: &str,
    image: &str,
    cfg: &EnvironmentConfiguration,
    runtime: &DockerRuntimeConfig,
) -> ContainerConfig<String> {
    let mut labels = cfg.labels();
    labels.insert("Service".to_string(), "Pterodactyl".to_string());
    labels.insert("ContainerType".to_string(), "server_process".to_string());

    let envs = rewrite_server_ip_env(cfg.environment_variables(), &runtime.network.interface);
    let exposed_ports = cfg.allocations().exposed_ports(&runtime.network);

    ContainerConfig {
        hostname: Some(id.to_string()),
        domainname: if runtime.domainname.is_empty() {
            None
        } else {
            Some(runtime.domainname.clone())
        },
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        open_stdin: Some(true),
        tty: Some(true),
        exposed_ports: Some(exposed_ports),
        image: Some(image.strip_prefix('~').unwrap_or(image).to_string()),
        env: Some(envs),
        labels: Some(labels),
        user: Some(runtime.container_user()),
        ..Default::default()
    }
}

/// Builds Bollard's `HostConfig` from environment settings and runtime config.
pub fn build_host_config(
    cfg: &EnvironmentConfiguration,
    runtime: &DockerRuntimeConfig,
    network_mode: String,
) -> HostConfig {
    let mounts: Vec<DockerMount> = cfg
        .mounts()
        .into_iter()
        .map(|m| DockerMount {
            target: Some(m.target),
            source: Some(m.source),
            typ: Some(MountTypeEnum::BIND),
            read_only: Some(m.read_only),
            ..Default::default()
        })
        .collect();

    let mut tmpfs = HashMap::new();
    tmpfs.insert(
        "/tmp".to_string(),
        format!("rw,exec,nosuid,size={}M", runtime.tmpfs_size),
    );

    let resources = cfg.limits().as_container_resources(runtime);

    let log_config = if runtime.log_config.log_type.is_empty() {
        None
    } else {
        Some(bollard::secret::HostConfigLogConfig {
            typ: Some(runtime.log_config.log_type.clone()),
            config: Some(runtime.log_config.config.clone()),
        })
    };

    HostConfig {
        port_bindings: Some(cfg.allocations().docker_bindings(&runtime.network)),
        mounts: Some(mounts),
        tmpfs: Some(tmpfs),
        dns: if runtime.network.dns.is_empty() {
            None
        } else {
            Some(runtime.network.dns.clone())
        },
        log_config,
        security_opt: Some(vec!["no-new-privileges".to_string()]),
        readonly_rootfs: Some(true),
        cap_drop: Some(vec![
            "setpcap".to_string(),
            "mknod".to_string(),
            "audit_write".to_string(),
            "net_raw".to_string(),
            "dac_override".to_string(),
            "fowner".to_string(),
            "fsetid".to_string(),
            "net_bind_service".to_string(),
            "sys_chroot".to_string(),
            "setfcap".to_string(),
        ]),
        network_mode: Some(network_mode),
        userns_mode: if runtime.userns_mode.is_empty() {
            None
        } else {
            Some(runtime.userns_mode.clone())
        },
        memory: resources.memory,
        memory_reservation: resources.memory_reservation,
        memory_swap: resources.memory_swap,
        oom_kill_disable: resources.oom_kill_disable,
        pids_limit: resources.pids_limit,
        blkio_weight: resources.blkio_weight,
        cpu_quota: resources.cpu_quota,
        cpu_period: resources.cpu_period,
        cpu_shares: resources.cpu_shares,
        cpuset_cpus: resources.cpuset_cpus,
        ..Default::default()
    }
}

fn is_not_found_error(err: &BollardError) -> bool {
    matches!(
        err,
        BollardError::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

async fn send_command_with_mutex(
    stream_input: &TokioMutex<Option<Pin<Box<dyn AsyncWrite + Send>>>>,
    cmd: &str,
    timeout: Duration,
) -> Result<(), WingsError> {
    let deadline = tokio::time::Instant::now() + timeout;

    let mut guard = tokio::time::timeout_at(deadline, crate::cmd::measure_wait("Docker::command", stream_input.lock()))
        .await
        .map_err(|_| {
            WingsError::Environment("timed out waiting to acquire command write lock".to_string())
        })?;

    let writer = guard
        .as_mut()
        .ok_or_else(|| WingsError::Environment("not attached to instance".to_string()))?;

    let payload = format!("{cmd}\n");
    tokio::time::timeout_at(deadline, writer.write_all(payload.as_bytes()))
        .await
        .map_err(|_| WingsError::Environment("timed out writing command to container".to_string()))?
        .map_err(|e| WingsError::Environment(format!("could not write to container stream: {e}")))?;

    Ok(())
}

/// Replaces `" \r"` with `"\r\n"` and caps output to `MAX_CONSOLE_LINE_BYTES`,
/// matching Go's `system.ScanReader`.
fn normalize_and_cap_console_line(mut line: Vec<u8>) -> Vec<u8> {
    if line.ends_with(b"\n") {
        line.pop();
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    if line.is_empty() {
        return line;
    }

    let mut out = Vec::with_capacity(line.len().min(MAX_CONSOLE_LINE_BYTES));
    let mut i = 0;
    while i < line.len() && out.len() < MAX_CONSOLE_LINE_BYTES {
        if i + 1 < line.len() && line[i] == b' ' && line[i + 1] == b'\r' {
            if out.len() + 2 <= MAX_CONSOLE_LINE_BYTES {
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(b'\r');
            }
            i += 2;
        } else {
            out.push(line[i]);
            i += 1;
        }
    }
    out
}

fn emit_console_line(line: Vec<u8>, cb: &Option<LogCallback>) {
    let normalized = normalize_and_cap_console_line(line);
    if !normalized.is_empty() {
        if let Some(f) = cb {
            f(&normalized);
        }
    }
}

fn flush_console_buffer(buf: &mut Vec<u8>, cb: &Option<LogCallback>) {
    if !buf.is_empty() {
        let remaining = std::mem::take(buf);
        emit_console_line(remaining, cb);
    }
}

/// Scans incoming container console bytes into `\n`-delimited lines with a 64 KiB cap
/// (truncating/flushing oversized lines without `\n` to prevent unbounded OOM growth),
/// normalizing `" \r"` to `"\r\n"` and skipping empty lines (matching Go `system.ScanReader`).
fn scan_console_bytes(buf: &mut Vec<u8>, chunk: &[u8], cb: &Option<LogCallback>) {
    let mut rest = chunk;
    while !rest.is_empty() {
        let nl_pos = rest.iter().position(|&b| b == b'\n');
        let space_left = MAX_CONSOLE_LINE_BYTES.saturating_sub(buf.len());

        match nl_pos {
            Some(pos) if pos <= space_left => {
                buf.extend_from_slice(&rest[..pos]);
                let line = std::mem::take(buf);
                emit_console_line(line, cb);
                rest = &rest[pos + 1..];
            }
            _ => {
                let take = rest.len().min(space_left);
                buf.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                if buf.len() >= MAX_CONSOLE_LINE_BYTES {
                    let line = std::mem::take(buf);
                    emit_console_line(line, cb);
                }
            }
        }
    }
}

/// Reassembles log lines across arbitrary Docker TTY/stream chunks (matching Go `bufio.NewScanner`).
fn collect_log_chunks<I: IntoIterator<Item = Vec<u8>>>(chunks: I) -> Vec<String> {
    let mut buf = Vec::new();
    let mut out = Vec::new();
    for chunk in chunks {
        buf.extend_from_slice(&chunk);
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = buf.drain(..=pos).collect();
            if line.ends_with(b"\n") {
                line.pop();
            }
            if line.ends_with(b"\r") {
                line.pop();
            }
            out.push(String::from_utf8_lossy(&line).into_owned());
        }
    }
    if !buf.is_empty() {
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        out.push(String::from_utf8_lossy(&buf).into_owned());
    }
    out
}

/// Lists all containers with the `Service=Pterodactyl` label (utility for daemon startup).
pub async fn list_pterodactyl_containers(client: &Docker) -> Result<Vec<String>, WingsError> {
    let mut filters = HashMap::new();
    filters.insert("label".to_string(), vec!["Service=Pterodactyl".to_string()]);
    let opts = ListContainersOptions {
        all: true,
        filters,
        ..Default::default()
    };
    let list = client
        .list_containers(Some(opts))
        .await
        .map_err(|e| WingsError::Environment(format!("failed to list containers: {e}")))?;
    Ok(list.into_iter().filter_map(|c| c.id).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::allocations::{Allocations, DefaultMapping};
    use crate::environment::config::Settings;
    use crate::environment::settings::{Limits, Mount};
    use tokio::io::AsyncReadExt;

    fn dummy_env() -> DockerEnvironment {
        let client = Docker::connect_with_http_defaults().expect("dummy docker client");
        DockerEnvironment::with_client(
            "test-server-uuid",
            DockerMetadata {
                image: "~ghcr.io/pterodactyl/yolks:java_21".to_string(),
                stop: ProcessStopConfiguration::Command("stop".to_string()),
            },
            EnvironmentConfiguration::new(
                Settings::default(),
                vec!["SERVER_IP=127.0.0.1".to_string(), "EULA=TRUE".to_string()],
            ),
            DockerRuntimeConfig::default(),
            client,
        )
    }

    #[tokio::test]
    async fn state_transitions_and_atomic_cas_emit_events() {
        let env = dummy_env();
        let mut rx = env.events().subscribe();

        assert_eq!(env.state(), ProcessState::Offline);

        // Setting same state does not emit an event.
        env.set_state(ProcessState::Offline);
        assert!(rx.try_recv().is_err());

        // Atomic CAS fails if expected doesn't match.
        assert!(!env.set_state_if(ProcessState::Running, ProcessState::Stopping));
        assert_eq!(env.state(), ProcessState::Offline);

        // Valid lifecycle sequence: Offline -> Starting -> Running -> Stopping -> Offline.
        assert!(env.set_state_if(ProcessState::Offline, ProcessState::Starting));
        assert_eq!(
            rx.recv().await.unwrap(),
            EnvironmentEvent::StateChange(ProcessState::Starting)
        );

        env.set_state(ProcessState::Running);
        assert_eq!(
            rx.recv().await.unwrap(),
            EnvironmentEvent::StateChange(ProcessState::Running)
        );

        env.set_state(ProcessState::Stopping);
        assert_eq!(
            rx.recv().await.unwrap(),
            EnvironmentEvent::StateChange(ProcessState::Stopping)
        );

        env.set_state(ProcessState::Offline);
        assert_eq!(
            rx.recv().await.unwrap(),
            EnvironmentEvent::StateChange(ProcessState::Offline)
        );
    }

    #[test]
    fn container_config_and_host_config_mapping() {
        let mut mappings = HashMap::new();
        mappings.insert("127.0.0.1".to_string(), vec![25565]);
        let mut custom_labels = HashMap::new();
        custom_labels.insert("Custom".to_string(), "Value".to_string());

        let cfg = EnvironmentConfiguration::new(
            Settings {
                mounts: vec![Mount {
                    default: true,
                    target: "/home/container".to_string(),
                    source: "/var/lib/pterodactyl/volumes/abc".to_string(),
                    read_only: false,
                }],
                allocations: Allocations {
                    force_outgoing_ip: true,
                    default_mapping: DefaultMapping {
                        ip: "192.168.1.10".to_string(),
                        port: 25565,
                    },
                    mappings,
                },
                limits: Limits {
                    memory_limit: 2048,
                    cpu_limit: 150,
                    ..Default::default()
                },
                labels: custom_labels,
            },
            vec!["SERVER_IP=127.0.0.1".to_string(), "PORT=25565".to_string()],
        );

        let runtime = DockerRuntimeConfig::default();
        let c_cfg = build_container_config("srv-1", "~my/local:latest", &cfg, &runtime);
        assert_eq!(c_cfg.hostname.as_deref(), Some("srv-1"));
        assert_eq!(c_cfg.image.as_deref(), Some("my/local:latest"));
        assert_eq!(c_cfg.user.as_deref(), Some("988:988"));
        assert_eq!(
            c_cfg.env.as_ref().unwrap(),
            &vec![
                "SERVER_IP=172.18.0.1".to_string(),
                "PORT=25565".to_string()
            ]
        );
        let labels = c_cfg.labels.as_ref().unwrap();
        assert_eq!(labels.get("Service").map(String::as_str), Some("Pterodactyl"));
        assert_eq!(
            labels.get("ContainerType").map(String::as_str),
            Some("server_process")
        );
        assert_eq!(labels.get("Custom").map(String::as_str), Some("Value"));

        let net_name = force_outgoing_network_name("192.168.1.10");
        assert_eq!(net_name, "ip-192-168-1-10");
        assert_eq!(force_outgoing_network_name("fd00::1"), "ip-fd00--1");

        let h_cfg = build_host_config(&cfg, &runtime, net_name.clone());
        assert_eq!(h_cfg.readonly_rootfs, Some(true));
        assert_eq!(h_cfg.network_mode.as_deref(), Some("ip-192-168-1-10"));
        assert_eq!(
            h_cfg.tmpfs.as_ref().unwrap().get("/tmp").map(String::as_str),
            Some("rw,exec,nosuid,size=100M")
        );
        assert_eq!(h_cfg.mounts.as_ref().unwrap().len(), 1);
        assert_eq!(h_cfg.cpu_quota, Some(150_000));
    }

    #[test]
    fn validate_command_and_signal_normalization() {
        for bad in ["\x10\x11", "say \x10", "\x03", "\x1b[A", "\x7f"] {
            assert!(validate_command(bad).is_err(), "expected {bad:?} to fail");
        }
        assert!(validate_command("say\thello world").is_ok());

        assert_eq!(normalize_stop_signal("c"), "SIGINT");
        assert_eq!(normalize_stop_signal("sigint"), "SIGINT");
        assert_eq!(normalize_stop_signal("SIGTERM"), "SIGTERM");
        assert_eq!(normalize_stop_signal("SIGABRT"), "SIGABRT");
        assert_eq!(normalize_stop_signal("unknown"), "SIGKILL");
    }

    #[tokio::test]
    async fn send_command_writes_and_respects_timeout() {
        let (writer, mut reader) = tokio::io::duplex(64);
        let stream_input: TokioMutex<Option<Pin<Box<dyn AsyncWrite + Send>>>> =
            TokioMutex::new(Some(Box::pin(writer)));

        send_command_with_mutex(&stream_input, "say hello", Duration::from_secs(1))
            .await
            .expect("write succeeds");

        let mut buf = [0u8; 32];
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"say hello\n");

        // Holding the mutex causes a subsequent write to time out rather than block forever.
        let held = stream_input.lock().await;
        let res = send_command_with_mutex(&stream_input, "say blocked", Duration::from_millis(50)).await;
        assert!(res.is_err());
        drop(held);
    }

    #[test]
    fn scan_console_bytes_splits_lines_across_chunks() {
        let lines = Arc::new(StdMutex::new(Vec::<String>::new()));
        let lines_clone = Arc::clone(&lines);
        let cb: Option<LogCallback> = Some(Arc::new(move |b: &[u8]| {
            lines_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(b).into_owned());
        }));

        let mut buf = Vec::new();
        scan_console_bytes(&mut buf, b"first line\r\nsec", &cb);
        scan_console_bytes(&mut buf, b"ond line\nthird", &cb);

        let captured = lines.lock().unwrap();
        assert_eq!(&*captured, &["first line", "second line"]);
        assert_eq!(buf, b"third");
    }

    #[test]
    fn scan_console_bytes_caps_at_64kib_replaces_space_cr_and_skips_empty() {
        let lines = Arc::new(StdMutex::new(Vec::<Vec<u8>>::new()));
        let lines_clone = Arc::clone(&lines);
        let cb: Option<LogCallback> = Some(Arc::new(move |b: &[u8]| {
            lines_clone.lock().unwrap().push(b.to_vec());
        }));

        // Empty lines are skipped, and " \r" becomes "\r\n".
        let mut buf = Vec::new();
        scan_console_bytes(&mut buf, b"\n\r\nhello \rworld\n", &cb);
        {
            let captured = lines.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(captured[0], b"hello\r\nworld");
        }
        lines.lock().unwrap().clear();

        // Unterminated oversized input is flushed at 64 KiB cap rather than growing unboundedly.
        let huge = vec![b'A'; MAX_CONSOLE_LINE_BYTES + 100];
        scan_console_bytes(&mut buf, &huge, &cb);
        assert_eq!(buf.len(), 100);
        {
            let captured = lines.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(captured[0].len(), MAX_CONSOLE_LINE_BYTES);
        }
    }

    #[test]
    fn collect_log_chunks_reassembles_split_lines() {
        let chunks = vec![
            b"first ".to_vec(),
            b"line\r\nsec".to_vec(),
            b"ond line\nlast".to_vec(),
        ];
        assert_eq!(
            collect_log_chunks(chunks),
            vec!["first line", "second line", "last"]
        );
    }

    #[test]
    fn registry_auth_boundary_and_specificity_matching() {
        let mut auth = HashMap::new();
        auth.insert("ghcr.io".to_string(), "root-cred".to_string());
        auth.insert("ghcr.io/org".to_string(), "org-cred".to_string());
        auth.insert("https://index.docker.io/v1/".to_string(), "hub-cred".to_string());
        auth.insert("reg.io".to_string(), "reg-cred".to_string());

        // Longest path boundary match wins.
        assert_eq!(
            find_registry_auth(&auth, "ghcr.io/org/game:latest").as_deref(),
            Some("org-cred")
        );
        // Prefix collision must NOT leak org-cred to org-evil!
        assert_eq!(
            find_registry_auth(&auth, "ghcr.io/org-evil/game:latest").as_deref(),
            Some("root-cred")
        );
        // Domain prefix collision must NOT leak reg-cred to reg.io.attacker.com!
        assert_eq!(
            find_registry_auth(&auth, "reg.io.attacker.com/img:1"),
            None
        );
        // Implicit Docker Hub image matches normalized index.docker.io URL!
        assert_eq!(
            find_registry_auth(&auth, "ubuntu:24.04").as_deref(),
            Some("hub-cred")
        );
    }

    #[test]
    fn split_image_ref_defaults_untagged_to_latest_and_strips_single_tilde() {
        assert_eq!(
            split_image_ref("alpine"),
            ("alpine".to_string(), "latest".to_string())
        );
        assert_eq!(
            split_image_ref("localhost:5000/myimg"),
            ("localhost:5000/myimg".to_string(), "latest".to_string())
        );
        assert_eq!(
            split_image_ref("localhost:5000/myimg:v2"),
            ("localhost:5000/myimg".to_string(), "v2".to_string())
        );
        assert_eq!(
            split_image_ref("ghcr.io/pterodactyl/yolks@sha256:abcdef"),
            (
                "ghcr.io/pterodactyl/yolks@sha256:abcdef".to_string(),
                String::new()
            )
        );

        let cfg = EnvironmentConfiguration::default();
        let runtime = DockerRuntimeConfig::default();
        let c_cfg = build_container_config("srv", "~~double/tilde:1", &cfg, &runtime);
        assert_eq!(c_cfg.image.as_deref(), Some("~double/tilde:1"));
    }

    #[test]
    fn cpu_burst_math_and_cgroup_path_resolution() {
        assert_eq!(cpu_burst_microseconds(100_000, 100), 100_000);
        assert_eq!(cpu_burst_microseconds(200_000, 50), 100_000);
        assert_eq!(cpu_burst_microseconds(100_000, 250), 100_000); // clamped to 100%
        assert_eq!(cpu_burst_microseconds(0, 100), 0);
        assert_eq!(cpu_burst_microseconds(100_000, 0), 0);

        let v2_proc = "0::/system.slice/docker-abc.scope\n";
        assert_eq!(
            resolve_cgroup_cpu_file(v2_proc, true).unwrap(),
            "/sys/fs/cgroup/system.slice/docker-abc.scope/cpu.max.burst"
        );

        let v1_proc = "5:cpu,cpuacct:/docker/abc123\n2:memory:/docker/abc123\n";
        assert_eq!(
            resolve_cgroup_cpu_file(v1_proc, false).unwrap(),
            "/sys/fs/cgroup/cpu/docker/abc123/cpu.cfs_burst_us"
        );

        // Traversal attempt rejected
        assert!(resolve_cgroup_cpu_file("0::/../escape\n", true).is_err());
    }

    #[tokio::test]
    async fn reattach_retries_up_to_three_times_then_terminates() {
        let reattach_state = StdMutex::new((Instant::now(), 0u32));
        let attach_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let term_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Attempts 1, 2, 3 succeed -> Reattached (never MarkOffline or Terminated).
        for expected in 1..=3 {
            let a = Arc::clone(&attach_calls);
            let t = Arc::clone(&term_calls);
            let outcome = handle_stream_drop_with(
                &reattach_state,
                "srv-1",
                || async { true },
                || async move {
                    a.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                || async move {
                    t.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await;
            assert_eq!(outcome, StreamDropOutcome::Reattached);
            assert_eq!(attach_calls.load(Ordering::SeqCst), expected);
            assert_eq!(term_calls.load(Ordering::SeqCst), 0);
        }

        // Attempt 4 within 5 minutes -> Terminated (does NOT call attach).
        let a = Arc::clone(&attach_calls);
        let t = Arc::clone(&term_calls);
        let outcome = handle_stream_drop_with(
            &reattach_state,
            "srv-1",
            || async { true },
            || async move {
                a.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || async move {
                t.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert_eq!(outcome, StreamDropOutcome::Terminated);
        assert_eq!(attach_calls.load(Ordering::SeqCst), 3);
        assert_eq!(term_calls.load(Ordering::SeqCst), 1);

        // If container is already stopped -> MarkOffline (no attach, no terminate).
        let outcome_stopped = handle_stream_drop_with(
            &reattach_state,
            "srv-1",
            || async { false },
            || async { Ok(()) },
            || async { Ok(()) },
        )
        .await;
        assert_eq!(outcome_stopped, StreamDropOutcome::MarkOffline);
    }

    #[tokio::test]
    async fn wait_for_stop_shared_deadline_does_not_double_timeout() {
        let total = Duration::from_millis(120);
        let deadline = tokio::time::Instant::now() + total;
        let start = Instant::now();

        // Phase 1 consumes 80ms of the 120ms budget.
        let p1 = tokio::time::timeout_at(deadline, tokio::time::sleep(Duration::from_millis(80))).await;
        assert!(p1.is_ok());

        // Phase 2 only gets the remaining ~40ms, NOT a fresh 120ms!
        let p2 = tokio::time::timeout_at(deadline, tokio::time::sleep(Duration::from_millis(200))).await;
        assert!(p2.is_err());

        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(210),
            "shared deadline should expire near 120ms, took {elapsed:?}"
        );
    }

    fn setup_fake_proc_cgroup(proc_root: &std::path::Path, pid: i64, contents: &str) {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup"), contents).unwrap();
    }

    #[test]
    fn cgroup_v2_burst_reset_writes_zero_to_cpu_max_burst() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("system.slice/docker-abc.scope")).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu memory\n").unwrap();
        let burst_file = cgroup_root.join("system.slice/docker-abc.scope/cpu.max.burst");
        std::fs::write(&burst_file, "100000").unwrap();
        setup_fake_proc_cgroup(&proc_root, 42, "0::/system.slice/docker-abc.scope\n");

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "abc", 42);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");
    }

    #[test]
    fn cgroup_v1_burst_reset_writes_zero_to_cpu_cfs_burst_us() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("cpu/docker/abc123")).unwrap();
        let burst_file = cgroup_root.join("cpu/docker/abc123/cpu.cfs_burst_us");
        std::fs::write(&burst_file, "100000").unwrap();
        setup_fake_proc_cgroup(
            &proc_root,
            43,
            "5:cpu,cpuacct:/docker/abc123\n2:memory:/docker/abc123\n",
        );

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "abc123", 43);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");
    }

    #[test]
    fn cgroup_v2_lowering_quota_reset_and_reapply_sequence() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("system.slice/docker-q2.scope")).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu\n").unwrap();
        let burst_file = cgroup_root.join("system.slice/docker-q2.scope/cpu.max.burst");
        std::fs::write(&burst_file, "200000").unwrap();
        setup_fake_proc_cgroup(&proc_root, 100, "0::/system.slice/docker-q2.scope\n");

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "q2", 100);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");

        let lowered_burst = cpu_burst_microseconds(50_000, 50);
        write_cpu_burst_for_pid_in(&proc_root, &cgroup_root, "q2", 100, lowered_burst);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "25000");
    }

    #[test]
    fn cgroup_v1_lowering_quota_reset_and_reapply_sequence() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("cpu/docker/q1")).unwrap();
        let burst_file = cgroup_root.join("cpu/docker/q1/cpu.cfs_burst_us");
        std::fs::write(&burst_file, "200000").unwrap();
        setup_fake_proc_cgroup(&proc_root, 101, "3:cpu:/docker/q1\n");

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "q1", 101);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");

        let lowered_burst = cpu_burst_microseconds(50_000, 50);
        write_cpu_burst_for_pid_in(&proc_root, &cgroup_root, "q1", 101, lowered_burst);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "25000");
    }

    #[test]
    fn cgroup_v2_root_cgroup_path_reset() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&cgroup_root).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu\n").unwrap();
        let burst_file = cgroup_root.join("cpu.max.burst");
        std::fs::write(&burst_file, "50000").unwrap();
        setup_fake_proc_cgroup(&proc_root, 102, "0::/\n");

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "root-v2", 102);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");
    }

    #[test]
    fn cgroup_v1_root_cgroup_path_reset() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("cpu")).unwrap();
        let burst_file = cgroup_root.join("cpu/cpu.cfs_burst_us");
        std::fs::write(&burst_file, "50000").unwrap();
        setup_fake_proc_cgroup(&proc_root, 103, "1:cpu:/\n");

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "root-v1", 103);
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");
    }

    #[test]
    fn cgroup_v1_hybrid_proc_ignores_v2_line_and_matches_cpu_controller() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("cpu/docker/hybrid1")).unwrap();
        std::fs::create_dir_all(cgroup_root.join("user.slice")).unwrap();
        let v1_burst = cgroup_root.join("cpu/docker/hybrid1/cpu.cfs_burst_us");
        let v2_burst = cgroup_root.join("user.slice/cpu.max.burst");
        std::fs::write(&v1_burst, "80000").unwrap();
        std::fs::write(&v2_burst, "80000").unwrap();
        setup_fake_proc_cgroup(
            &proc_root,
            77,
            "0::/user.slice\n4:cpuacct,cpu:/docker/hybrid1\n",
        );

        write_burst_file_in(&proc_root, &cgroup_root, 77, 0).unwrap();
        assert_eq!(std::fs::read_to_string(&v1_burst).unwrap(), "0");
        assert_eq!(std::fs::read_to_string(&v2_burst).unwrap(), "80000");
    }

    #[test]
    fn cgroup_v2_hybrid_proc_ignores_v1_line_and_matches_unified() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("system.slice/docker-hybrid2.scope")).unwrap();
        std::fs::create_dir_all(cgroup_root.join("cpu/docker/hybrid2")).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu\n").unwrap();
        let v2_burst = cgroup_root.join("system.slice/docker-hybrid2.scope/cpu.max.burst");
        let v1_burst = cgroup_root.join("cpu/docker/hybrid2/cpu.cfs_burst_us");
        std::fs::write(&v2_burst, "80000").unwrap();
        std::fs::write(&v1_burst, "80000").unwrap();
        setup_fake_proc_cgroup(
            &proc_root,
            78,
            "4:cpu,cpuacct:/docker/hybrid2\n0::/system.slice/docker-hybrid2.scope\n",
        );

        write_burst_file_in(&proc_root, &cgroup_root, 78, 0).unwrap();
        assert_eq!(std::fs::read_to_string(&v2_burst).unwrap(), "0");
        assert_eq!(std::fs::read_to_string(&v1_burst).unwrap(), "80000");
    }

    #[test]
    fn cgroup_v1_does_not_match_cpuset_only_controller() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("cpu/docker/onlycpuset")).unwrap();
        setup_fake_proc_cgroup(&proc_root, 79, "3:cpuset:/docker/onlycpuset\n");

        assert!(write_burst_file_in(&proc_root, &cgroup_root, 79, 0).is_err());
    }

    #[test]
    fn cgroup_burst_reset_non_positive_pid_is_noop() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(&cgroup_root).unwrap();

        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "srv", 0);
        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "srv", -5);
        assert!(write_burst_file_in(&proc_root, &cgroup_root, 0, 0).is_err());
        assert!(write_burst_file_in(&proc_root, &cgroup_root, -5, 0).is_err());
    }

    #[test]
    fn cgroup_burst_reset_missing_proc_file_is_err_and_pid_helper_does_not_panic() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(&cgroup_root).unwrap();

        assert!(write_burst_file_in(&proc_root, &cgroup_root, 9999, 0).is_err());
        clear_cpu_burst_pid_in(&proc_root, &cgroup_root, "srv", 9999);
    }

    #[test]
    fn cgroup_burst_reset_missing_burst_file_parent_returns_err() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&cgroup_root).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu\n").unwrap();
        setup_fake_proc_cgroup(&proc_root, 88, "0::/system.slice/missing.scope\n");

        assert!(write_burst_file_in(&proc_root, &cgroup_root, 88, 0).is_err());
    }

    #[test]
    fn cgroup_burst_path_traversal_rejected_before_fs_write() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(&cgroup_root).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu\n").unwrap();
        setup_fake_proc_cgroup(&proc_root, 89, "0::/../../escape\n");

        assert!(write_burst_file_in(&proc_root, &cgroup_root, 89, 0).is_err());
        assert!(!tmp.path().join("escape/cpu.max.burst").exists());
    }

    #[test]
    fn cgroup_burst_crlf_and_leading_slashes_handled() {
        let tmp = tempfile::TempDir::new().unwrap();
        let proc_root = tmp.path().join("proc");
        let cgroup_root = tmp.path().join("sys/fs/cgroup");
        std::fs::create_dir_all(cgroup_root.join("system.slice/docker-crlf.scope")).unwrap();
        std::fs::write(cgroup_root.join("cgroup.controllers"), "cpu\n").unwrap();
        let burst_file = cgroup_root.join("system.slice/docker-crlf.scope/cpu.max.burst");
        std::fs::write(&burst_file, "60000").unwrap();
        setup_fake_proc_cgroup(&proc_root, 90, "0:://system.slice/docker-crlf.scope\r\n");

        write_burst_file_in(&proc_root, &cgroup_root, 90, 0).unwrap();
        assert_eq!(std::fs::read_to_string(&burst_file).unwrap(), "0");
    }
}
