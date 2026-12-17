//! Shared router state, DTOs, and backend abstraction for Wings API endpoints.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::config::Configuration;
use crate::events::{EventBus, ServerEvent};
use crate::system;

use super::downloader::DownloadManager;

pub use crate::system::Information as SystemInformation;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("server not found")]
    NotFound,
    #[error("server already exists")]
    Conflict,
    #[error("server is suspended")]
    Suspended,
    #[error("server is not running")]
    NotRunning,
    #[error("invalid input: {0}")]
    BadRequest(String),
    #[error("validation failed: {0}")]
    Unprocessable(String),
    #[error("This file cannot be modified: present in egg denylist.")]
    Denylisted,
    #[error("path escapes server root")]
    PathTraversal,
    #[error("file or backup not found")]
    FileNotFound,
    #[error("Cannot move or rename file, destination already exists.")]
    AlreadyExists,
    #[error("Part of the path being created is not a directory (ENOTDIR).")]
    NotADirectory,
    #[error("Cannot perform that action: file is a directory.")]
    IsADirectory,
    #[error("There is not enough disk space available to perform that action.")]
    DiskSpace(String),
    #[error("The archive provided is in a format Wings does not understand.")]
    UnknownArchive(String),
    #[error("{0}")]
    InvalidFileType(String),
    #[error("Request aborted by client.")]
    RequestCanceled,
    #[error("The server could not process this request in time, please try again.")]
    GatewayTimeout(String),
    #[error("operation already in progress")]
    InProgress,
    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PowerAction {
    Start,
    Stop,
    Restart,
    Kill,
}

pub enum FileReadContent {
    Stream(tokio::fs::File),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfoV1 {
    pub architecture: String,
    pub cpu_count: usize,
    pub kernel_version: String,
    pub os: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfoV2 {
    pub version: String,
    pub docker: serde_json::Value,
    pub system: SystemDetailsV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemDetailsV2 {
    pub architecture: String,
    pub cpu_threads: usize,
    pub memory_bytes: u64,
    pub kernel_version: String,
    pub os: String,
    pub os_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerApiResponse {
    pub state: String,
    pub is_suspended: bool,
    pub utilization: ServerUtilization,
    pub configuration: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerUtilization {
    pub memory_bytes: u64,
    pub memory_limit_bytes: u64,
    pub cpu_absolute: f64,
    pub network: NetworkStats,
    pub uptime: u64,
    pub state: String,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStatResponse {
    pub name: String,
    pub created: DateTime<Utc>,
    pub modified: DateTime<Utc>,
    pub mode: String,
    pub mode_bits: String,
    pub size: u64,
    pub directory: bool,
    pub file: bool,
    pub symlink: bool,
    pub mime: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateServerRequest {
    pub uuid: String,
    #[serde(default)]
    pub start_on_completion: bool,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub configuration: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RenameFileEntry {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChmodFileEntry {
    pub file: String,
    pub mode: String,
}

/// Callback interface to disconnect active SFTP sessions for a deauthorized user or server.
#[async_trait]
pub trait SftpCanceller: Send + Sync {
    async fn cancel_user(&self, user_uuid: &str);

    async fn cancel_user_for_server(&self, user_uuid: &str, _server_uuid: &str) {
        self.cancel_user(user_uuid).await;
    }

    async fn cancel_server(&self, _server_uuid: &str) {}
}

#[derive(Default)]
struct WebsocketRegistryInner {
    // server_uuid -> conn_id -> (user_uuid, cancel_tx)
    conns: HashMap<String, HashMap<String, (String, tokio::sync::watch::Sender<bool>)>>,
    // (server_uuid, user_uuid) -> revoked_at (10-min retention)
    revoked_user: HashMap<(String, String), Instant>,
    // server_uuid -> revoked_at (10-min retention)
    revoked_server: HashMap<String, Instant>,
}

impl WebsocketRegistryInner {
    fn prune(&mut self, now: Instant) {
        let retention = system::REVOCATION_RETENTION;
        self.revoked_user
            .retain(|_, ts| now.saturating_duration_since(*ts) < retention);
        self.revoked_server
            .retain(|_, ts| now.saturating_duration_since(*ts) < retention);
    }
}

/// Active WebSocket connection registry per server for `/ws/deny`, `/api/deauthorize-user`,
/// suspension, and server deletion.
#[derive(Clone, Default)]
pub struct WebsocketRegistry {
    inner: Arc<StdRwLock<WebsocketRegistryInner>>,
}

impl WebsocketRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn len_for_server(&self, server_uuid: &str) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .conns
            .get(server_uuid)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    pub async fn try_push(
        &self,
        server_uuid: &str,
        conn_id: &str,
        user_uuid: &str,
        max_connections: usize,
    ) -> Option<tokio::sync::watch::Receiver<bool>> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let map = guard.conns.entry(server_uuid.to_string()).or_default();
        if map.len() >= max_connections {
            return None;
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        map.insert(conn_id.to_string(), (user_uuid.to_string(), tx));
        Some(rx)
    }

    pub async fn remove(&self, server_uuid: &str, conn_id: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(map) = guard.conns.get_mut(server_uuid) {
            map.remove(conn_id);
            if map.is_empty() {
                guard.conns.remove(server_uuid);
            }
        }
    }

    /// Cancels all active WebSockets for `user_uuid` on `server_uuid` (async wrapper).
    pub async fn cancel_user(&self, server_uuid: &str, user_uuid: &str) {
        self.cancel_user_for_server(user_uuid, server_uuid);
    }

    /// Cancels all active WebSockets for `user_id` on `server_id` and records a
    /// 10-minute revocation timestamp.
    pub fn cancel_user_for_server(&self, user_id: &str, server_id: &str) {
        let now = Instant::now();
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune(now);
        guard
            .revoked_user
            .insert((server_id.to_string(), user_id.to_string()), now);
        if let Some(map) = guard.conns.get_mut(server_id) {
            map.retain(|_, (uid, tx)| {
                if uid == user_id {
                    let _ = tx.send(true);
                    false
                } else {
                    true
                }
            });
            if map.is_empty() {
                guard.conns.remove(server_id);
            }
        }
    }

    /// Cancels all open WebSockets for `server_id` and records a 10-minute server
    /// revocation timestamp.
    pub fn cancel_all(&self, server_id: &str) {
        let now = Instant::now();
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.prune(now);
        guard.revoked_server.insert(server_id.to_string(), now);
        if let Some(map) = guard.conns.remove(server_id) {
            for (_, tx) in map.into_values() {
                let _ = tx.send(true);
            }
        }
    }

    /// Reports whether `(user_id, server_id)` or `server_id` was revoked at or after `auth_at`.
    pub fn is_revoked_since(&self, user_id: &str, server_id: &str, auth_at: Instant) -> bool {
        let now = Instant::now();
        let retention = system::REVOCATION_RETENTION;
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(&ts) = guard.revoked_server.get(server_id)
            && now.saturating_duration_since(ts) < retention
            && ts >= auth_at
        {
            return true;
        }
        if let Some(&ts) = guard
            .revoked_user
            .get(&(server_id.to_string(), user_id.to_string()))
            && now.saturating_duration_since(ts) < retention
            && ts >= auth_at
        {
            return true;
        }
        false
    }
}

/// Abstract backend for server lifecycle, files, backups, and transfers.
#[async_trait]
pub trait ServerBackend: Send + Sync {
    fn set_panel_credentials(&self, _id: &str, _token: &str) {}
    async fn system_info_v1(&self) -> Result<SystemInfoV1, BackendError>;
    async fn system_info_v2(&self) -> Result<SystemInfoV2, BackendError>;

    async fn server_exists(&self, uuid: &str) -> bool;
    async fn list_servers(&self) -> Vec<ServerApiResponse>;
    async fn get_server(&self, uuid: &str) -> Result<ServerApiResponse, BackendError>;
    async fn create_server(&self, req: CreateServerRequest) -> Result<(), BackendError>;
    async fn delete_server(&self, uuid: &str) -> Result<(), BackendError>;
    async fn all_server_ids(&self) -> Vec<String>;

    async fn is_suspended(&self, uuid: &str) -> Result<bool, BackendError>;
    async fn executing_power_action(&self, _uuid: &str) -> bool {
        false
    }
    async fn can_upload(&self, uuid: &str) -> bool {
        matches!(self.is_suspended(uuid).await, Ok(false))
    }
    async fn is_running(&self, uuid: &str) -> Result<bool, BackendError>;
    async fn read_logs(&self, uuid: &str, size: usize) -> Result<Vec<String>, BackendError>;
    async fn power_action(
        &self,
        uuid: &str,
        action: PowerAction,
        wait_seconds: u64,
    ) -> Result<(), BackendError>;
    async fn send_commands(&self, uuid: &str, commands: Vec<String>) -> Result<(), BackendError>;
    async fn sync_server(&self, uuid: &str) -> Result<(), BackendError>;
    async fn provision_server(&self, uuid: &str) -> Result<(), BackendError> {
        self.install_server(uuid).await
    }
    async fn install_server(&self, uuid: &str) -> Result<(), BackendError>;
    async fn reinstall_server(&self, uuid: &str) -> Result<(), BackendError>;
    async fn event_bus(&self, uuid: &str) -> Result<EventBus, BackendError>;
    async fn get_utilization(&self, uuid: &str) -> Result<ServerUtilization, BackendError>;

    // Filesystem operations
    async fn is_ignored(&self, uuid: &str, path: &str) -> Result<(), BackendError>;
    async fn read_file(&self, uuid: &str, path: &str) -> Result<(Vec<u8>, FileStatResponse), BackendError>;
    async fn list_directory(&self, uuid: &str, dir: &str) -> Result<Vec<FileStatResponse>, BackendError>;
    async fn rename_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<RenameFileEntry>,
    ) -> Result<(), BackendError>;
    async fn copy_file(&self, uuid: &str, location: &str) -> Result<(), BackendError>;
    async fn write_file(&self, uuid: &str, path: &str, data: Vec<u8>) -> Result<(), BackendError>;
    async fn write_download(&self, uuid: &str, path: &str, mut file: std::fs::File, _size: u64) -> Result<FileStatResponse, BackendError> {
        use std::io::Read;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|e| BackendError::Internal(e.to_string()))?;
        self.write_file(uuid, path, bytes).await?;
        self.read_file(uuid, path).await.map(|(_, stat)| stat)
    }
    async fn create_directory(&self, uuid: &str, name: &str, path: &str) -> Result<(), BackendError>;
    async fn delete_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<String>,
    ) -> Result<(), BackendError>;
    async fn compress_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<String>,
    ) -> Result<FileStatResponse, BackendError>;
    async fn decompress_file(
        &self,
        uuid: &str,
        root: &str,
        file: &str,
    ) -> Result<(), BackendError>;
    async fn chmod_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<ChmodFileEntry>,
    ) -> Result<(), BackendError>;

    // Backups
    async fn create_backup(
        &self,
        uuid: &str,
        adapter: &str,
        backup_uuid: &str,
        ignore: &str,
    ) -> Result<(), BackendError>;
    async fn restore_backup(
        &self,
        uuid: &str,
        adapter: &str,
        backup_uuid: &str,
        truncate: bool,
        download_url: Option<String>,
    ) -> Result<(), BackendError>;
    async fn delete_backup(&self, backup_uuid: &str) -> Result<(), BackendError>;
    async fn read_local_backup(&self, backup_uuid: &str) -> Result<(Vec<u8>, String), BackendError>;

    // Transfers
    async fn start_transfer(&self, uuid: &str, url: &str, token: &str) -> Result<(), BackendError>;
    async fn cancel_transfer(&self, uuid: &str) -> Result<(), BackendError>;
    async fn accept_incoming_transfer(&self, uuid: &str, archive: crate::server::transfer::TransferReader) -> Result<(), BackendError>;
    async fn report_transfer(&self, _uuid: &str, _successful: bool) {}

    // Wave 2 streaming, quota, activity, and strict system-info extensions (with defaults)
    async fn open_file_read(
        &self,
        _uuid: &str,
        _path: &str,
    ) -> Result<(tokio::fs::File, FileStatResponse), BackendError> {
        Err(BackendError::Internal(
            "streaming file read not implemented".to_string(),
        ))
    }

    async fn open_file_read_or_bytes(
        &self,
        uuid: &str,
        path: &str,
    ) -> Result<(FileReadContent, FileStatResponse), BackendError> {
        let (file, stat) = self.open_file_read(uuid, path).await?;
        Ok((FileReadContent::Stream(file), stat))
    }

    async fn write_file_bytes(
        &self,
        uuid: &str,
        path: &str,
        content_length: u64,
        data: Bytes,
    ) -> Result<(), BackendError> {
        let stream: BoxStream<'static, Result<Bytes, std::io::Error>> =
            Box::pin(futures_util::stream::once(std::future::ready(Ok(data))));
        self.write_file_from_stream(uuid, path, Some(content_length), stream)
            .await
    }

    async fn open_local_backup_read(
        &self,
        _uuid: &str,
        _backup_uuid: &str,
    ) -> Result<(tokio::fs::File, u64, String), BackendError> {
        Err(BackendError::Internal(
            "streaming backup read not implemented".to_string(),
        ))
    }

    async fn write_file_from_stream(
        &self,
        uuid: &str,
        path: &str,
        _content_length: Option<u64>,
        mut stream: BoxStream<'static, Result<Bytes, std::io::Error>>,
    ) -> Result<(), BackendError> {
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| BackendError::Internal(e.to_string()))?;
            buf.extend_from_slice(&chunk);
        }
        self.write_file(uuid, path, buf).await
    }

    async fn check_file_upload_allowed(&self, uuid: &str, path: &str) -> Result<(), BackendError> {
        self.is_ignored(uuid, path).await
    }

    async fn check_disk_space_available(
        &self,
        _uuid: &str,
        _allow_stale: bool,
    ) -> Result<bool, BackendError> {
        Ok(true)
    }

    async fn record_activity(
        &self,
        _uuid: &str,
        _user: Option<String>,
        _ip: String,
        _event: &str,
        _metadata: serde_json::Value,
    ) {
    }

    async fn is_server_attached(&self, _uuid: &str) -> bool {
        true
    }

    async fn is_server_running(&self, uuid: &str) -> Result<bool, BackendError> {
        self.is_running(uuid).await
    }

    async fn accept_incoming_transfer_stream(
        &self,
        uuid: &str,
        mut archive_reader: Box<dyn Read + Send>,
        cancel: CancellationToken,
    ) -> Result<(), BackendError> {
        let file = tokio::task::spawn_blocking(move || -> std::io::Result<std::fs::File> {
            use std::io::Seek;
            let mut tmp = tempfile::tempfile()?;
            std::io::copy(&mut archive_reader, &mut tmp)?;
            tmp.rewind()?;
            Ok(tmp)
        })
        .await
        .map_err(|e| BackendError::Internal(e.to_string()))?
        .map_err(|e| BackendError::Internal(e.to_string()))?;
        self.accept_incoming_transfer(
            uuid,
            crate::server::transfer::TransferReader { file, cancel },
        )
        .await
    }

    async fn finish_incoming_transfer(
        &self,
        uuid: &str,
        successful: bool,
    ) -> Result<(), BackendError> {
        self.report_transfer(uuid, successful).await;
        Ok(())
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
        let path = format!(
            "{}/{}",
            dir.trim_end_matches('/'),
            filename.trim_start_matches('/')
        );
        self.is_ignored(uuid, &path).await?;
        let mut buf = Vec::with_capacity(content_length.min(4 * 1024 * 1024) as usize);
        super::downloader::stream_response_to_async_writer(
            resp,
            content_length,
            cancel,
            progress,
            &mut buf,
        )
        .await
        .map_err(|e| match e {
            super::downloader::DownloadError::Cancelled => BackendError::RequestCanceled,
            other => BackendError::Internal(other.to_string()),
        })?;
        self.write_file(uuid, &path, buf).await?;
        self.read_file(uuid, &path).await.map(|(_, st)| st)
    }

    async fn system_information_strict(&self) -> Result<SystemInfoV2, BackendError> {
        self.system_info_v2().await
    }
}

/// Shared application state passed into all Axum handlers & middleware.
#[derive(Clone)]
pub struct RouterState {
    pub config: Arc<RwLock<Configuration>>,
    pub backend: Arc<dyn ServerBackend>,
    pub downloads: DownloadManager,
    pub incoming: Arc<crate::server::transfer::TransferManager>,
    pub ws_registry: WebsocketRegistry,
    pub sftp_canceller: Option<Arc<dyn SftpCanceller>>,
    daemon_token_cache: Arc<std::sync::RwLock<String>>,
    panel_location_cache: Arc<std::sync::RwLock<String>>,
    allowed_origins_cache: Arc<std::sync::RwLock<Vec<String>>>,
    allow_cors_private: bool,
    disable_remote_download: bool,
    ignore_panel_updates: bool,
}

impl RouterState {
    pub fn new(config: Configuration, backend: Arc<dyn ServerBackend>) -> Self {
        let token = config.effective_token().to_owned();
        let remote = config.remote.clone();
        let origins = config.allowed_origins.clone();
        let allow_private = config.allow_cors_private_network;
        let disable_remote_download = config.api.disable_remote_download;
        let ignore_panel_updates = config.ignore_panel_config_updates;
        Self {
            config: Arc::new(RwLock::new(config)),
            backend,
            downloads: DownloadManager::new(),
            incoming: Arc::default(),
            ws_registry: WebsocketRegistry::new(),
            sftp_canceller: None,
            daemon_token_cache: Arc::new(std::sync::RwLock::new(token)),
            panel_location_cache: Arc::new(std::sync::RwLock::new(remote)),
            allowed_origins_cache: Arc::new(std::sync::RwLock::new(origins)),
            allow_cors_private: allow_private,
            disable_remote_download,
            ignore_panel_updates,
        }
    }

    pub fn with_allowed_origins(self, origins: Vec<String>, allow_private: bool) -> Self {
        *self.allowed_origins_cache.write().unwrap() = origins;
        Self {
            allow_cors_private: allow_private,
            ..self
        }
    }

    pub fn with_disable_remote_download(mut self, disabled: bool) -> Self {
        self.disable_remote_download = disabled;
        self
    }

    pub fn with_ignore_panel_updates(mut self, ignore: bool) -> Self {
        self.ignore_panel_updates = ignore;
        self
    }

    pub fn with_sftp_canceller(mut self, canceller: Arc<dyn SftpCanceller>) -> Self {
        self.sftp_canceller = Some(canceller);
        self
    }

    pub fn daemon_token(&self) -> String {
        self.daemon_token_cache.read().unwrap().clone()
    }

    pub fn set_daemon_token(&self, token: String) {
        *self.daemon_token_cache.write().unwrap() = token;
    }

    pub fn panel_location(&self) -> String {
        self.panel_location_cache.read().unwrap().clone()
    }

    pub fn allowed_origins(&self) -> Vec<String> {
        self.allowed_origins_cache.read().unwrap().clone()
    }

    pub fn allow_cors_private_network(&self) -> bool {
        self.allow_cors_private
    }

    pub fn disable_remote_download(&self) -> bool {
        self.disable_remote_download
    }

    pub fn ignore_panel_updates(&self) -> bool {
        self.ignore_panel_updates
    }

}

/// Sandboxed in-memory + real-directory server backend for full endpoint parity and testing.
pub struct InMemoryServerBackend {
    data_root: PathBuf,
    backup_root: PathBuf,
    servers: RwLock<HashMap<String, InMemoryServer>>,
    #[cfg(test)]
    start_hook: std::sync::Mutex<Option<StartHook>>,
}

#[cfg(test)]
struct StartHook {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

struct InMemoryServer {
    #[allow(dead_code)]
    uuid: String,
    root: PathBuf,
    state: String,
    suspended: bool,
    transferring: bool,
    restoring: bool,
    logs: VecDeque<String>,
    events: EventBus,
    denylist: Vec<String>,
    configuration: serde_json::Value,
}

impl InMemoryServerBackend {
    pub fn new(data_root: PathBuf, backup_root: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&data_root);
        let _ = std::fs::create_dir_all(&backup_root);
        Self {
            data_root,
            backup_root,
            servers: RwLock::new(HashMap::new()),
            #[cfg(test)]
            start_hook: std::sync::Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub fn set_start_hook(
        &self,
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.start_hook.lock().unwrap() = Some(StartHook { entered, release });
    }

    pub async fn insert_server(&self, uuid: &str, suspended: bool, denylist: Vec<String>) -> PathBuf {
        let root = self.data_root.join(uuid);
        let _ = std::fs::create_dir_all(&root);
        let mut guard = self.servers.write().await;
        guard.insert(
            uuid.to_string(),
            InMemoryServer {
                uuid: uuid.to_string(),
                root: root.clone(),
                state: "offline".to_string(),
                suspended,
                transferring: false,
                restoring: false,
                logs: VecDeque::from(["Server initialized".to_string()]),
                events: EventBus::new(128),
                denylist,
                configuration: serde_json::json!({ "uuid": uuid }),
            },
        );
        root
    }

    fn build_globset(patterns: &[String]) -> GlobSet {
        let mut builder = GlobSetBuilder::new();
        for p in patterns {
            let trimmed = p.trim().trim_start_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(g) = Glob::new(trimmed) {
                builder.add(g);
            }
            if let Ok(g) = Glob::new(&format!("**/{trimmed}")) {
                builder.add(g);
            }
        }
        builder.build().unwrap_or_else(|_| GlobSet::empty())
    }

    fn resolve_safe_path(root: &Path, rel: &str) -> Result<(PathBuf, String), BackendError> {
        let mut norm_parts: Vec<String> = Vec::new();
        let cleaned = rel.replace('\\', "/");
        for comp in Path::new(&cleaned).components() {
            match comp {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    if norm_parts.pop().is_none() {
                        return Err(BackendError::PathTraversal);
                    }
                }
                Component::Normal(seg) => {
                    norm_parts.push(seg.to_string_lossy().to_string());
                }
            }
        }
        let mut full = root.to_path_buf();
        for part in &norm_parts {
            full.push(part);
        }
        let rel_norm = norm_parts.join("/");
        Ok((full, rel_norm))
    }

    fn check_denylist(denylist: &[String], rel_norm: &str) -> Result<(), BackendError> {
        if rel_norm.is_empty() {
            return Ok(());
        }
        let gs = Self::build_globset(denylist);
        if gs.is_match(rel_norm) {
            return Err(BackendError::Denylisted);
        }
        Ok(())
    }

    fn metadata_to_stat(name: String, meta: &std::fs::Metadata) -> FileStatResponse {
        let modified: DateTime<Utc> = meta
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());
        let created: DateTime<Utc> = meta
            .created()
            .map(DateTime::<Utc>::from)
            .unwrap_or(modified);
        let is_dir = meta.is_dir();
        let is_symlink = meta.file_type().is_symlink();
        let mime = if is_dir {
            "inode/directory".to_string()
        } else {
            crate::server::filesystem::file_mime(&name)
        };
        FileStatResponse {
            name,
            created,
            modified,
            mode: if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" }.to_string(),
            mode_bits: if is_dir { "0755" } else { "0644" }.to_string(),
            size: meta.len(),
            directory: is_dir,
            file: meta.is_file(),
            symlink: is_symlink,
            mime,
        }
    }
}

#[async_trait]
impl ServerBackend for InMemoryServerBackend {
    async fn system_info_v1(&self) -> Result<SystemInfoV1, BackendError> {
        Ok(SystemInfoV1 {
            architecture: std::env::consts::ARCH.to_string(),
            cpu_count: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            kernel_version: "unknown".to_string(),
            os: std::env::consts::OS.to_string(),
            version: system::VERSION.to_string(),
        })
    }

    async fn system_info_v2(&self) -> Result<SystemInfoV2, BackendError> {
        Ok(SystemInfoV2 {
            version: system::VERSION.to_string(),
            docker: serde_json::json!({ "version": "unknown" }),
            system: SystemDetailsV2 {
                architecture: std::env::consts::ARCH.to_string(),
                cpu_threads: std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
                memory_bytes: 0,
                kernel_version: "unknown".to_string(),
                os: std::env::consts::OS.to_string(),
                os_type: std::env::consts::OS.to_string(),
            },
        })
    }

    async fn server_exists(&self, uuid: &str) -> bool {
        self.servers.read().await.contains_key(uuid)
    }

    async fn list_servers(&self) -> Vec<ServerApiResponse> {
        self.servers
            .read()
            .await
            .values()
            .map(|s| ServerApiResponse {
                state: s.state.clone(),
                is_suspended: s.suspended,
                utilization: ServerUtilization {
                    state: s.state.clone(),
                    ..Default::default()
                },
                configuration: s.configuration.clone(),
            })
            .collect()
    }

    async fn get_server(&self, uuid: &str) -> Result<ServerApiResponse, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        Ok(ServerApiResponse {
            state: s.state.clone(),
            is_suspended: s.suspended,
            utilization: ServerUtilization {
                state: s.state.clone(),
                ..Default::default()
            },
            configuration: s.configuration.clone(),
        })
    }

    async fn create_server(&self, req: CreateServerRequest) -> Result<(), BackendError> {
        if req.uuid.is_empty() {
            return Err(BackendError::Unprocessable("uuid is required".to_string()));
        }
        let mut guard = self.servers.write().await;
        if guard.contains_key(&req.uuid) {
            return Err(BackendError::Conflict);
        }
        let root = self.data_root.join(&req.uuid);
        let _ = std::fs::create_dir_all(&root);
        guard.insert(
            req.uuid.clone(),
            InMemoryServer {
                uuid: req.uuid,
                root,
                state: if req.start_on_completion {
                    "running".to_string()
                } else {
                    "offline".to_string()
                },
                suspended: req.suspended,
                transferring: false,
                restoring: false,
                logs: VecDeque::new(),
                events: EventBus::new(128),
                denylist: Vec::new(),
                configuration: req.configuration,
            },
        );
        Ok(())
    }

    async fn delete_server(&self, uuid: &str) -> Result<(), BackendError> {
        let mut guard = self.servers.write().await;
        let removed = guard.remove(uuid).ok_or(BackendError::NotFound)?;
        let _ = std::fs::remove_dir_all(&removed.root);
        Ok(())
    }

    async fn all_server_ids(&self) -> Vec<String> {
        self.servers.read().await.keys().cloned().collect()
    }

    async fn is_suspended(&self, uuid: &str) -> Result<bool, BackendError> {
        let guard = self.servers.read().await;
        Ok(guard.get(uuid).ok_or(BackendError::NotFound)?.suspended)
    }

    async fn is_running(&self, uuid: &str) -> Result<bool, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        Ok(s.state == "running" || s.state == "starting")
    }

    async fn read_logs(&self, uuid: &str, size: usize) -> Result<Vec<String>, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let len = s.logs.len();
        let skip = len.saturating_sub(size);
        Ok(s.logs.iter().skip(skip).cloned().collect())
    }

    async fn power_action(
        &self,
        uuid: &str,
        action: PowerAction,
        _wait_seconds: u64,
    ) -> Result<(), BackendError> {
        #[cfg(test)]
        if action == PowerAction::Start {
            let hook = self.start_hook.lock().unwrap().take();
            if let Some(hook) = hook {
                let _ = hook.entered.send(());
                let _ = hook.release.await;
            }
        }
        let mut guard = self.servers.write().await;
        let s = guard.get_mut(uuid).ok_or(BackendError::NotFound)?;
        if matches!(action, PowerAction::Start | PowerAction::Restart) && s.suspended {
            return Err(BackendError::Suspended);
        }
        s.state = match action {
            PowerAction::Start | PowerAction::Restart => "running".to_string(),
            PowerAction::Stop | PowerAction::Kill => "offline".to_string(),
        };
        s.events.publish(ServerEvent::Status(s.state.clone()));
        Ok(())
    }

    async fn send_commands(&self, uuid: &str, commands: Vec<String>) -> Result<(), BackendError> {
        let mut guard = self.servers.write().await;
        let s = guard.get_mut(uuid).ok_or(BackendError::NotFound)?;
        if s.state != "running" && s.state != "starting" {
            return Err(BackendError::NotRunning);
        }
        for cmd in commands {
            if s.logs.len() >= 1000 {
                s.logs.pop_front();
            }
            s.logs.push_back(cmd.clone());
            s.events.publish(ServerEvent::ConsoleOutput(cmd));
        }
        Ok(())
    }

    async fn sync_server(&self, uuid: &str) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        if !guard.contains_key(uuid) {
            return Err(BackendError::NotFound);
        }
        Ok(())
    }

    async fn install_server(&self, uuid: &str) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        if !guard.contains_key(uuid) {
            return Err(BackendError::NotFound);
        }
        Ok(())
    }

    async fn reinstall_server(&self, uuid: &str) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        if !guard.contains_key(uuid) {
            return Err(BackendError::NotFound);
        }
        Ok(())
    }

    async fn event_bus(&self, uuid: &str) -> Result<EventBus, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        Ok(s.events.clone())
    }

    async fn get_utilization(&self, uuid: &str) -> Result<ServerUtilization, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        Ok(ServerUtilization {
            state: s.state.clone(),
            ..Default::default()
        })
    }

    async fn is_ignored(&self, uuid: &str, path: &str) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (_, rel_norm) = Self::resolve_safe_path(&s.root, path)?;
        Self::check_denylist(&s.denylist, &rel_norm)
    }

    async fn read_file(
        &self,
        uuid: &str,
        path: &str,
    ) -> Result<(Vec<u8>, FileStatResponse), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (full, rel_norm) = Self::resolve_safe_path(&s.root, path)?;
        Self::check_denylist(&s.denylist, &rel_norm)?;
        let meta = std::fs::metadata(&full).map_err(|_| BackendError::FileNotFound)?;
        if meta.is_dir() {
            return Err(BackendError::IsADirectory);
        }
        let data = std::fs::read(&full).map_err(|e| BackendError::Internal(e.to_string()))?;
        let name = full
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        Ok((data, Self::metadata_to_stat(name, &meta)))
    }

    async fn list_directory(
        &self,
        uuid: &str,
        dir: &str,
    ) -> Result<Vec<FileStatResponse>, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (full, rel_norm) = Self::resolve_safe_path(&s.root, dir)?;
        Self::check_denylist(&s.denylist, &rel_norm)?;
        let entries = std::fs::read_dir(&full).map_err(|_| BackendError::FileNotFound)?;
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let item_rel = if rel_norm.is_empty() {
                name.clone()
            } else {
                format!("{rel_norm}/{name}")
            };
            if Self::check_denylist(&s.denylist, &item_rel).is_err() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                out.push(Self::metadata_to_stat(name, &meta));
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn rename_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<RenameFileEntry>,
    ) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        for f in files {
            let from_rel = format!("{}/{}", root.trim_end_matches('/'), f.from.trim_start_matches('/'));
            let to_rel = format!("{}/{}", root.trim_end_matches('/'), f.to.trim_start_matches('/'));
            let (from_full, from_norm) = Self::resolve_safe_path(&s.root, &from_rel)?;
            let (to_full, to_norm) = Self::resolve_safe_path(&s.root, &to_rel)?;
            Self::check_denylist(&s.denylist, &from_norm)?;
            Self::check_denylist(&s.denylist, &to_norm)?;
            if to_full.exists() {
                return Err(BackendError::AlreadyExists);
            }
            if !from_full.exists() {
                continue;
            }
            if let Some(parent) = to_full.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::rename(&from_full, &to_full)
                .map_err(|e| BackendError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    async fn copy_file(&self, uuid: &str, location: &str) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (full, norm) = Self::resolve_safe_path(&s.root, location)?;
        Self::check_denylist(&s.denylist, &norm)?;
        if !full.exists() {
            return Err(BackendError::FileNotFound);
        }
        let stem = full
            .file_stem()
            .map(|x| x.to_string_lossy().to_string())
            .unwrap_or_else(|| "copy".to_string());
        let ext = full
            .extension()
            .map(|x| format!(".{}", x.to_string_lossy()))
            .unwrap_or_default();
        let mut dest = full.with_file_name(format!("{stem} copy{ext}"));
        let mut i = 1u32;
        while dest.exists() && i <= 50 {
            dest = full.with_file_name(format!("{stem} copy {i}{ext}"));
            i += 1;
        }
        if dest.exists() {
            dest = full.with_file_name(format!(
                "{stem} copy.{}{ext}",
                Utc::now().to_rfc3339().replace(':', "-")
            ));
        }
        std::fs::copy(&full, &dest).map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn write_file(&self, uuid: &str, path: &str, data: Vec<u8>) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (full, norm) = Self::resolve_safe_path(&s.root, path)?;
        Self::check_denylist(&s.denylist, &norm)?;
        if full.is_dir() {
            return Err(BackendError::IsADirectory);
        }
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).map_err(|e| BackendError::Internal(e.to_string()))?;
        }
        std::fs::write(&full, data).map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn create_directory(
        &self,
        uuid: &str,
        name: &str,
        path: &str,
    ) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let combined = format!("{}/{}", path.trim_end_matches('/'), name.trim_start_matches('/'));
        let (full, norm) = Self::resolve_safe_path(&s.root, &combined)?;
        Self::check_denylist(&s.denylist, &norm)?;
        if let Some(parent) = full.parent()
            && parent.exists()
            && !parent.is_dir()
        {
            return Err(BackendError::NotADirectory);
        }
        std::fs::create_dir_all(&full).map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn delete_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<String>,
    ) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        for f in files {
            let rel = format!("{}/{}", root.trim_end_matches('/'), f.trim_start_matches('/'));
            let (full, norm) = Self::resolve_safe_path(&s.root, &rel)?;
            Self::check_denylist(&s.denylist, &norm)?;
            if full.is_dir() {
                std::fs::remove_dir_all(&full)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
            } else if full.exists() {
                std::fs::remove_file(&full).map_err(|e| BackendError::Internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    async fn compress_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<String>,
    ) -> Result<FileStatResponse, BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (base_dir, base_norm) = Self::resolve_safe_path(&s.root, root)?;
        Self::check_denylist(&s.denylist, &base_norm)?;
        let archive_name = format!("archive-{}.tar.gz", Utc::now().format("%Y-%m-%dT%H%M%S"));
        let archive_path = base_dir.join(&archive_name);
        let out_file =
            std::fs::File::create(&archive_path).map_err(|e| BackendError::Internal(e.to_string()))?;
        let enc = GzEncoder::new(out_file, Compression::default());
        let mut tar = tar::Builder::new(enc);
        for f in files {
            let rel = format!("{}/{}", root.trim_end_matches('/'), f.trim_start_matches('/'));
            let (full, norm) = Self::resolve_safe_path(&s.root, &rel)?;
            Self::check_denylist(&s.denylist, &norm)?;
            if full.is_dir() {
                tar.append_dir_all(&f, &full)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
            } else if full.exists() {
                tar.append_path_with_name(&full, &f)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
            }
        }
        let enc = tar
            .into_inner()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let mut out_file = enc
            .finish()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let _ = out_file.flush();
        let meta = std::fs::metadata(&archive_path)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let mut stat = Self::metadata_to_stat(archive_name, &meta);
        stat.mime = "application/tar+gzip".to_string();
        Ok(stat)
    }

    async fn decompress_file(
        &self,
        uuid: &str,
        root: &str,
        file: &str,
    ) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let (dest_dir, _) = Self::resolve_safe_path(&s.root, root)?;
        let rel = format!("{}/{}", root.trim_end_matches('/'), file.trim_start_matches('/'));
        let (archive_path, norm) = Self::resolve_safe_path(&s.root, &rel)?;
        Self::check_denylist(&s.denylist, &norm)?;
        if !archive_path.exists() {
            return Err(BackendError::FileNotFound);
        }
        let f = std::fs::File::open(&archive_path)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let dec = GzDecoder::new(f);
        let mut archive = tar::Archive::new(dec);
        for entry in archive
            .entries()
            .map_err(|e| BackendError::BadRequest(e.to_string()))?
        {
            let mut entry = entry.map_err(|e| BackendError::BadRequest(e.to_string()))?;
            let path = entry
                .path()
                .map_err(|e| BackendError::BadRequest(e.to_string()))?
                .to_string_lossy()
                .to_string();
            let (out_path, _) = Self::resolve_safe_path(&dest_dir, &path)?;
            if entry.header().entry_type().is_dir() {
                let _ = std::fs::create_dir_all(&out_path);
            } else {
                if let Some(parent) = out_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
                std::fs::write(&out_path, buf)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
            }
        }
        Ok(())
    }

    async fn chmod_files(
        &self,
        uuid: &str,
        root: &str,
        files: Vec<ChmodFileEntry>,
    ) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        for entry in files {
            let rel = format!("{}/{}", root.trim_end_matches('/'), entry.file.trim_start_matches('/'));
            let (full, norm) = Self::resolve_safe_path(&s.root, &rel)?;
            Self::check_denylist(&s.denylist, &norm)?;
            let _mode = u32::from_str_radix(&entry.mode, 8)
                .map_err(|_| BackendError::BadRequest("Invalid file mode.".to_string()))?;
            #[cfg(unix)]
            if full.exists() {
                use std::os::unix::fs::PermissionsExt;
                let perms = std::fs::Permissions::from_mode(_mode);
                std::fs::set_permissions(&full, perms)
                    .map_err(|e| BackendError::Internal(e.to_string()))?;
            }
            #[cfg(not(unix))]
            let _ = full;
        }
        Ok(())
    }

    async fn create_backup(
        &self,
        uuid: &str,
        _adapter: &str,
        backup_uuid: &str,
        _ignore: &str,
    ) -> Result<(), BackendError> {
        let guard = self.servers.read().await;
        let _s = guard.get(uuid).ok_or(BackendError::NotFound)?;
        let path = self.backup_root.join(format!("{backup_uuid}.tar.gz"));
        std::fs::write(&path, b"wings-backup").map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn restore_backup(
        &self,
        uuid: &str,
        _adapter: &str,
        backup_uuid: &str,
        _truncate: bool,
        _download_url: Option<String>,
    ) -> Result<(), BackendError> {
        let mut guard = self.servers.write().await;
        let s = guard.get_mut(uuid).ok_or(BackendError::NotFound)?;
        if s.restoring || s.transferring {
            return Err(BackendError::InProgress);
        }
        let path = self.backup_root.join(format!("{backup_uuid}.tar.gz"));
        if !path.exists() {
            return Err(BackendError::FileNotFound);
        }
        Ok(())
    }

    async fn delete_backup(&self, backup_uuid: &str) -> Result<(), BackendError> {
        let path = self.backup_root.join(format!("{backup_uuid}.tar.gz"));
        if !path.exists() {
            return Err(BackendError::FileNotFound);
        }
        std::fs::remove_file(&path).map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn read_local_backup(&self, backup_uuid: &str) -> Result<(Vec<u8>, String), BackendError> {
        let name = format!("{backup_uuid}.tar.gz");
        let path = self.backup_root.join(&name);
        if !path.exists() {
            return Err(BackendError::FileNotFound);
        }
        let bytes = std::fs::read(&path).map_err(|e| BackendError::Internal(e.to_string()))?;
        Ok((bytes, name))
    }

    async fn start_transfer(&self, uuid: &str, _url: &str, _token: &str) -> Result<(), BackendError> {
        let mut guard = self.servers.write().await;
        let s = guard.get_mut(uuid).ok_or(BackendError::NotFound)?;
        if s.transferring || s.restoring {
            return Err(BackendError::InProgress);
        }
        s.transferring = true;
        Ok(())
    }

    async fn cancel_transfer(&self, uuid: &str) -> Result<(), BackendError> {
        let mut guard = self.servers.write().await;
        let s = guard.get_mut(uuid).ok_or(BackendError::NotFound)?;
        if !s.transferring {
            return Err(BackendError::InProgress);
        }
        s.transferring = false;
        Ok(())
    }

    async fn accept_incoming_transfer(&self, uuid: &str, _archive: crate::server::transfer::TransferReader) -> Result<(), BackendError> {
        if self.servers.read().await.contains_key(uuid) {
            return Err(BackendError::Conflict);
        }
        let root = self.data_root.join(uuid);
        let _ = std::fs::create_dir_all(&root);
        self.servers.write().await.insert(
            uuid.to_string(),
            InMemoryServer {
                uuid: uuid.to_string(),
                root,
                state: "offline".to_string(),
                suspended: false,
                transferring: true,
                restoring: false,
                logs: VecDeque::new(),
                events: EventBus::new(128),
                denylist: Vec::new(),
                configuration: serde_json::json!({ "uuid": uuid }),
            },
        );
        Ok(())
    }

    async fn finish_incoming_transfer(
        &self,
        uuid: &str,
        successful: bool,
    ) -> Result<(), BackendError> {
        let mut guard = self.servers.write().await;
        if successful {
            if let Some(srv) = guard.get_mut(uuid) {
                srv.transferring = false;
                srv.events
                    .publish(ServerEvent::TransferStatus("success".to_string()));
            }
        } else if let Some(srv) = guard.remove(uuid) {
            srv.events
                .publish(ServerEvent::TransferStatus("failure".to_string()));
            let _ = std::fs::remove_dir_all(&srv.root);
        }
        Ok(())
    }
}
