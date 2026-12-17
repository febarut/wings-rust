//! HTTP route handlers matching Pterodactyl Wings endpoints.

use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::Path as StdPath;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::{
    Extension, Json,
    body::Body,
    extract::{ConnectInfo, FromRequest, Multipart, Path, Query, Request, State},
    http::{Extensions, HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::downloader::{DownloadError, DownloadManager};
use super::middleware::{RequestId, clear_deadlines, extract_client_ip};
use super::state::{
    BackendError, ChmodFileEntry, CreateServerRequest, PowerAction, RenameFileEntry, RouterState,
    SystemInfoV1,
};
use super::tokens::{
    BackupPayload, FilePayload, JwtScope, TransferPayload, UploadPayload, deny_for_server,
    deny_jti, parse_token,
};

const MAX_BATCH_FILE_ENTRIES: usize = 1000;
const STREAMING_UNSUPPORTED_MARKER: &str = "not implemented";

fn request_id_from(ext: &Extensions) -> String {
    ext.get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_default()
}

fn unexpected_error(request_id: String) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "error": "An unexpected error was encountered while processing this request",
            "request_id": request_id,
        })),
    )
        .into_response()
}

fn map_backend_err_with_id(err: BackendError, request_id: String) -> Response {
    match &err {
        BackendError::Internal(detail) => {
            tracing::error!(request_id = %request_id, error = %detail, "error while handling HTTP request");
            return unexpected_error(request_id);
        }
        _ => {}
    }

    let (status, msg) = match &err {
        BackendError::NotFound | BackendError::FileNotFound => {
            (StatusCode::NOT_FOUND, err.to_string())
        }
        BackendError::Conflict | BackendError::InProgress => {
            (StatusCode::CONFLICT, err.to_string())
        }
        BackendError::Suspended
        | BackendError::BadRequest(_)
        | BackendError::AlreadyExists
        | BackendError::NotADirectory
        | BackendError::IsADirectory
        | BackendError::DiskSpace(_)
        | BackendError::UnknownArchive(_)
        | BackendError::InvalidFileType(_)
        | BackendError::RequestCanceled => (StatusCode::BAD_REQUEST, err.to_string()),
        BackendError::NotRunning => (StatusCode::BAD_GATEWAY, err.to_string()),
        BackendError::Unprocessable(_) => (StatusCode::UNPROCESSABLE_ENTITY, err.to_string()),
        BackendError::Denylisted | BackendError::PathTraversal => {
            (StatusCode::FORBIDDEN, err.to_string())
        }
        BackendError::GatewayTimeout(_) => (StatusCode::GATEWAY_TIMEOUT, err.to_string()),
        BackendError::Internal(_) => unreachable!(),
    };
    (
        status,
        Json(json!({ "error": msg, "request_id": request_id })),
    )
        .into_response()
}

/// Quotes a filename matching Go `strconv.Quote` for `Content-Disposition: attachment; filename=...`.
pub fn quote_content_disposition_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('"');
    for ch in name.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Validates a canonical 36-character lowercase hyphenated UUID (matching Go `parseBackupUuid`).
fn parse_canonical_uuid(value: &str) -> Option<String> {
    let parsed = Uuid::parse_str(value).ok()?;
    let canonical = parsed.to_string();
    if value.len() == canonical.len() && canonical == value.to_ascii_lowercase() {
        Some(canonical)
    } else {
        None
    }
}

fn clean_virtual_dir(dir: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in dir.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        if dir.starts_with('/') {
            "/".to_string()
        } else {
            ".".to_string()
        }
    } else if dir.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn is_streaming_unsupported(err: &BackendError) -> bool {
    matches!(err, BackendError::Internal(msg) if msg.contains(STREAMING_UNSUPPORTED_MARKER))
}

// ============================================================================
// System, Servers, Configuration, Deauthorization
// ============================================================================

#[derive(Deserialize)]
pub struct SystemQuery {
    pub v: Option<String>,
}

pub async fn get_system_information(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Query(q): Query<SystemQuery>,
) -> Response {
    match state.backend.system_information_strict().await {
        Ok(info) => {
            if q.v.as_deref() == Some("2") {
                (StatusCode::OK, Json(info)).into_response()
            } else {
                let v1 = SystemInfoV1 {
                    architecture: info.system.architecture,
                    cpu_count: info.system.cpu_threads,
                    kernel_version: info.system.kernel_version,
                    os: info.system.os_type,
                    version: info.version,
                };
                (StatusCode::OK, Json(v1)).into_response()
            }
        }
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

pub async fn get_all_servers(State(state): State<RouterState>) -> Response {
    let servers = state.backend.list_servers().await;
    (StatusCode::OK, Json(servers)).into_response()
}

pub async fn post_create_server(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Json(req): Json<CreateServerRequest>,
) -> Response {
    let id = req.uuid.clone();
    let start = req.start_on_completion;
    match state.backend.create_server(req).await {
        Ok(()) => {
            tokio::spawn(async move {
                if let Err(err) = state.backend.provision_server(&id).await {
                    tracing::error!(server = %id, %err, "installation failed");
                } else if start
                    && let Err(err) = state
                        .backend
                        .power_action(&id, PowerAction::Start, 30)
                        .await
                {
                    tracing::error!(server = %id, %err, "start after installation failed");
                }
            });
            StatusCode::ACCEPTED.into_response()
        }
        Err(BackendError::Conflict) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "A server with this identifier already exists on this instance."})),
        )
            .into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct UpdateConfigRequest {
    #[serde(default)]
    pub token_id: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub debug: Option<bool>,
    pub uuid: Option<String>,
    pub api: Option<ApiUpdate>,
    pub system: Option<SystemUpdate>,
}

#[derive(Deserialize)]
pub struct ApiUpdate {
    host: Option<String>,
    port: Option<u16>,
    upload_limit: Option<u64>,
    ssl: Option<SslUpdate>,
}

#[derive(Deserialize)]
struct SslUpdate {
    enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct SystemUpdate {
    sftp: Option<SftpUpdate>,
}

#[derive(Deserialize)]
struct SftpUpdate {
    bind_port: Option<u16>,
}

#[derive(Serialize)]
struct UpdateConfigResponse {
    applied: bool,
}

pub async fn post_update_configuration(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Json(req): Json<UpdateConfigRequest>,
) -> Response {
    if state.ignore_panel_updates() {
        return (
            StatusCode::OK,
            Json(UpdateConfigResponse { applied: false }),
        )
            .into_response();
    }

    let mut current = state.config.write().await;
    let mut cfg = current.clone();
    if let Some(id) = req.token_id {
        cfg.token_id = id;
    }
    if let Some(token) = req.token {
        cfg.token = token;
    }
    if let Some(debug) = req.debug {
        cfg.debug = debug;
    }
    if let Some(uuid) = req.uuid {
        cfg.uuid = uuid;
    }
    if let Some(api) = req.api {
        if let Some(host) = api.host {
            cfg.api.host = host;
        }
        if let Some(port) = api.port {
            cfg.api.port = port;
        }
        if let Some(limit) = api.upload_limit {
            cfg.api.upload_limit = limit;
        }
        if let Some(enabled) = api.ssl.and_then(|ssl| ssl.enabled) {
            cfg.api.ssl.enabled = enabled;
        }
    }
    if let Some(port) = req.system.and_then(|s| s.sftp).and_then(|s| s.bind_port) {
        cfg.system.sftp.bind_port = port;
    }
    if cfg.resolve_token(true).is_err()
        || cfg.effective_token_id().is_empty()
        || cfg.effective_token().is_empty()
    {
        return map_backend_err_with_id(
            BackendError::Internal("invalid panel credentials".into()),
            request_id,
        );
    }
    if let Err(err) = cfg.write_to_disk() {
        return map_backend_err_with_id(BackendError::Internal(err.to_string()), request_id);
    }
    state
        .backend
        .set_panel_credentials(cfg.effective_token_id(), cfg.effective_token());
    state.set_daemon_token(cfg.effective_token().to_owned());
    crate::config::set_global(cfg.clone());
    *current = cfg;
    (
        StatusCode::OK,
        Json(UpdateConfigResponse { applied: true }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct DeauthorizeUserRequest {
    pub user: String,
    #[serde(default)]
    pub servers: Vec<String>,
}

pub async fn post_deauthorize_user(
    State(state): State<RouterState>,
    Json(req): Json<DeauthorizeUserRequest>,
) -> Response {
    let scoped = !req.servers.is_empty();
    let targets = if scoped {
        req.servers
    } else {
        state.backend.all_server_ids().await
    };

    for server_id in &targets {
        if state.backend.server_exists(server_id).await {
            deny_for_server(server_id, &req.user);
            state.ws_registry.cancel_user_for_server(&req.user, server_id);
            if let Some(ref sftp) = state.sftp_canceller {
                sftp.cancel_user_for_server(&req.user, server_id).await;
            }
        }
    }

    if !scoped && targets.is_empty()
        && let Some(ref sftp) = state.sftp_canceller
    {
        sftp.cancel_user(&req.user).await;
    }

    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// Server Lifecycle & Control
// ============================================================================

pub async fn get_server(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
) -> Response {
    match state.backend.get_server(&server_id).await {
        Ok(srv) => (StatusCode::OK, Json(srv)).into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

pub async fn delete_server(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
) -> Response {
    state.downloads.cancel_all_for_server(&server_id).await;
    state.ws_registry.cancel_all(&server_id);
    if let Some(ref sftp) = state.sftp_canceller {
        sftp.cancel_server(&server_id).await;
    }
    match state.backend.delete_server(&server_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default)]
    pub size: Option<String>,
}

pub async fn get_server_logs(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Query(q): Query<LogsQuery>,
) -> Response {
    let parsed = q
        .size
        .as_deref()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(100);
    let size = if parsed <= 0 || parsed > 100 {
        100
    } else {
        parsed as usize
    };
    match state.backend.read_logs(&server_id, size).await {
        Ok(data) => (StatusCode::OK, Json(json!({ "data": data }))).into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct PowerRequest {
    pub action: String,
    #[serde(default)]
    pub wait_seconds: Option<i64>,
}

pub async fn post_server_power(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    Json(req): Json<PowerRequest>,
) -> Response {
    let action = match req.action.as_str() {
        "start" => PowerAction::Start,
        "stop" => PowerAction::Stop,
        "restart" => PowerAction::Restart,
        "kill" => PowerAction::Kill,
        _ => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error": "The power action provided was not valid, should be one of \"stop\", \"start\", \"restart\", \"kill\""
                })),
            )
                .into_response();
        }
    };

    if matches!(action, PowerAction::Start | PowerAction::Restart)
        && state.backend.is_suspended(&server_id).await.unwrap_or(false)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Cannot start or restart a server that is suspended." })),
        )
            .into_response();
    }

    let wait = match req.wait_seconds.unwrap_or_default() {
        seconds @ 0..=300 => seconds as u64,
        _ => 30,
    };
    let backend = state.backend.clone();
    let sid = server_id.clone();
    tokio::spawn(async move {
        if let Err(e) = backend.power_action(&sid, action, wait).await {
            tracing::warn!(server = %sid, error = %e, "background power action failed");
        }
    });

    StatusCode::ACCEPTED.into_response()
}

#[derive(Deserialize)]
pub struct CommandsRequest {
    pub commands: Vec<String>,
}

pub async fn post_server_commands(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    req: Request,
) -> Response {
    let request_id = request_id_from(req.extensions());
    match state.backend.is_server_running(&server_id).await {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": "Cannot send commands to a stopped server instance." })),
            )
                .into_response();
        }
        Err(e) => return map_backend_err_with_id(e, request_id),
    }

    let Json(payload) = match Json::<CommandsRequest>::from_request(req, &state).await {
        Ok(v) => v,
        Err(rejection) => return rejection.into_response(),
    };

    if payload.commands.len() > MAX_BATCH_FILE_ENTRIES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Cannot send more than the maximum allowed number of commands in a single request."
            })),
        )
            .into_response();
    }

    for command in payload.commands {
        if let Err(err) = state
            .backend
            .send_commands(&server_id, vec![command.clone()])
            .await
        {
            tracing::warn!(
                server = %server_id,
                command = %command,
                error = %err,
                "failed to send command to server instance"
            );
        }
    }

    StatusCode::NO_CONTENT.into_response()
}

pub async fn post_server_sync(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
) -> Response {
    match state.backend.sync_server(&server_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

pub async fn post_server_install(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
) -> Response {
    let backend = state.backend.clone();
    let sid = server_id.clone();
    tokio::spawn(async move {
        if let Err(err) = backend.sync_server(&sid).await {
            tracing::error!(server = %sid, %err, "pre-install sync failed");
        } else if let Err(err) = backend.install_server(&sid).await {
            tracing::error!(server = %sid, %err, "installation failed");
        }
    });
    StatusCode::ACCEPTED.into_response()
}

pub async fn post_server_reinstall(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
) -> Response {
    if state.backend.executing_power_action(&server_id).await {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "Cannot execute server reinstall event while another power action is running."})),
        )
            .into_response();
    }
    let backend = state.backend.clone();
    let sid = server_id.clone();
    tokio::spawn(async move {
        if let Err(error) = backend.reinstall_server(&sid).await {
            tracing::error!(server = %sid, %error, "reinstallation failed");
        }
    });
    StatusCode::ACCEPTED.into_response()
}

#[derive(Deserialize)]
pub struct DenyTokensRequest {
    #[serde(default)]
    jtis: Vec<String>,
}

pub async fn post_server_deny_ws_tokens(
    Path(_server_id): Path<String>,
    Json(request): Json<DenyTokensRequest>,
) -> Response {
    if request.jtis.len() > MAX_BATCH_FILE_ENTRIES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Cannot deny more than the maximum allowed number of tokens in a single request."})),
        )
            .into_response();
    }
    for jti in request.jtis {
        deny_jti(&jti);
    }
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// Filesystem Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct FileContentQuery {
    pub file: String,
    #[serde(default)]
    pub download: Option<String>,
}

pub async fn get_server_file_contents(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Query(q): Query<FileContentQuery>,
) -> Response {
    let path = q.file.trim_start_matches('/');
    let download_requested = q.download.is_some_and(|value| !value.is_empty());

    match state.backend.open_file_read_or_bytes(&server_id, path).await {
        Ok((content, stat)) => {
            let mut headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&stat.mime) {
                headers.insert("X-Mime-Type", v);
            }
            if let Ok(v) = HeaderValue::from_str(&stat.size.to_string()) {
                headers.insert(header::CONTENT_LENGTH, v);
            }
            if download_requested {
                let cd = format!(
                    "attachment; filename={}",
                    quote_content_disposition_filename(&stat.name)
                );
                if let Ok(v) = HeaderValue::from_str(&cd) {
                    headers.insert(header::CONTENT_DISPOSITION, v);
                }
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
            }
            match content {
                super::state::FileReadContent::Bytes(bytes) => {
                    (StatusCode::OK, headers, bytes).into_response()
                }
                super::state::FileReadContent::Stream(file) => {
                    let stream = ReaderStream::new(file.take(stat.size));
                    (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
                }
            }
        }
        Err(ref e) if is_streaming_unsupported(e) => {
            match state.backend.read_file(&server_id, path).await {
                Ok((bytes, stat)) => {
                    let mut headers = HeaderMap::new();
                    if let Ok(v) = HeaderValue::from_str(&stat.mime) {
                        headers.insert("X-Mime-Type", v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&bytes.len().to_string()) {
                        headers.insert(header::CONTENT_LENGTH, v);
                    }
                    if download_requested {
                        let cd = format!(
                            "attachment; filename={}",
                            quote_content_disposition_filename(&stat.name)
                        );
                        if let Ok(v) = HeaderValue::from_str(&cd) {
                            headers.insert(header::CONTENT_DISPOSITION, v);
                        }
                        headers.insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/octet-stream"),
                        );
                    }
                    (StatusCode::OK, headers, bytes).into_response()
                }
                Err(BackendError::FileNotFound) => unexpected_error(request_id),
                Err(e) => map_backend_err_with_id(e, request_id),
            }
        }
        // Wings returns its generic 500 error for a failed open on /contents.
        Err(BackendError::FileNotFound) => unexpected_error(request_id),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct ListDirQuery {
    #[serde(default)]
    pub directory: String,
}

pub async fn get_server_list_directory(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Query(q): Query<ListDirQuery>,
) -> Response {
    match state.backend.list_directory(&server_id, &q.directory).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct RenameFilesRequest {
    #[serde(default)]
    pub root: String,
    pub files: Vec<RenameFileEntry>,
}

pub async fn put_server_rename_files(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<RenameFilesRequest>,
) -> Response {
    if req.files.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "No files to move or rename were provided." })),
        )
            .into_response();
    }
    if req.files.len() > MAX_BATCH_FILE_ENTRIES {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "Too many files were provided in a single request." })),
        )
            .into_response();
    }
    match state
        .backend
        .rename_files(&server_id, &req.root, req.files)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct CopyFileRequest {
    pub location: String,
}

pub async fn post_server_copy_file(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<CopyFileRequest>,
) -> Response {
    match state.backend.copy_file(&server_id, &req.location).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct WriteFileQuery {
    pub file: String,
}

pub async fn post_server_write_file(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    Query(q): Query<WriteFileQuery>,
    req: Request,
) -> Response {
    use axum::body::HttpBody;

    let request_id = request_id_from(req.extensions());
    let file_path = format!("/{}", q.file.trim_start_matches('/'));

    if let Err(e) = state
        .backend
        .check_file_upload_allowed(&server_id, &file_path)
        .await
    {
        return map_backend_err_with_id(e, request_id);
    }

    let content_length = match req.headers().get(header::CONTENT_LENGTH) {
        Some(val) => match val.to_str().ok().and_then(|s| s.parse::<u64>().ok()) {
            Some(n) => n,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Missing Content-Length" })),
                )
                    .into_response();
            }
        },
        None => match req.body().size_hint().exact() {
            Some(n) => n,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Missing Content-Length" })),
                )
                    .into_response();
            }
        },
    };

    const INLINE_WRITE_LIMIT: usize = 256 * 1024;
    let write_res = if content_length <= INLINE_WRITE_LIMIT as u64 {
        match axum::body::to_bytes(req.into_body(), INLINE_WRITE_LIMIT).await {
            Ok(bytes) if bytes.len() as u64 == content_length => {
                state
                    .backend
                    .write_file_bytes(&server_id, &file_path, content_length, bytes)
                    .await
            }
            Ok(_) => Err(BackendError::RequestCanceled),
            Err(err) => Err(BackendError::Internal(err.to_string())),
        }
    } else {
        let stream = req
            .into_body()
            .into_data_stream()
            .map(|res| res.map_err(|e| io::Error::other(e.to_string())))
            .boxed();
        state
            .backend
            .write_file_from_stream(&server_id, &file_path, Some(content_length), stream)
            .await
    };

    match write_res {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(BackendError::IsADirectory) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Cannot write file, name conflicts with an existing directory by the same name."
            })),
        )
            .into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct CreateDirectoryRequest {
    pub name: String,
    #[serde(default)]
    pub path: String,
}

pub async fn post_server_create_directory(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<CreateDirectoryRequest>,
) -> Response {
    match state
        .backend
        .create_directory(&server_id, &req.name, &req.path)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct DeleteFilesRequest {
    #[serde(default)]
    pub root: String,
    pub files: Vec<String>,
}

pub async fn post_server_delete_files(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<DeleteFilesRequest>,
) -> Response {
    if req.files.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "No files were specified for deletion." })),
        )
            .into_response();
    }
    if req.files.len() > MAX_BATCH_FILE_ENTRIES {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "Too many files were provided in a single request." })),
        )
            .into_response();
    }
    match state
        .backend
        .delete_files(&server_id, &req.root, req.files)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct CompressFilesRequest {
    #[serde(default)]
    pub root: String,
    pub files: Vec<String>,
}

pub async fn post_server_compress_files(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<CompressFilesRequest>,
) -> Response {
    if req.files.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "No files were passed through to be compressed." })),
        )
            .into_response();
    }
    if req.files.len() > MAX_BATCH_FILE_ENTRIES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Cannot compress more than the maximum allowed number of files in a single request."
            })),
        )
            .into_response();
    }
    if !state
        .backend
        .check_disk_space_available(&server_id, true)
        .await
        .unwrap_or(true)
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "This server does not have enough available disk space to generate a compressed archive."
            })),
        )
            .into_response();
    }
    match state
        .backend
        .compress_files(&server_id, &req.root, req.files)
        .await
    {
        Ok(stat) => (StatusCode::OK, Json(stat)).into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct DecompressFilesRequest {
    #[serde(default)]
    pub root: String,
    pub file: String,
}

pub async fn post_server_decompress_files(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<DecompressFilesRequest>,
) -> Response {
    match state
        .backend
        .decompress_file(&server_id, &req.root, &req.file)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

#[derive(Deserialize)]
pub struct ChmodFilesRequest {
    #[serde(default)]
    pub root: String,
    pub files: Vec<ChmodFileEntry>,
}

pub async fn post_server_chmod_file(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<ChmodFilesRequest>,
) -> Response {
    if req.files.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "No files to chmod were provided." })),
        )
            .into_response();
    }
    if req.files.len() > MAX_BATCH_FILE_ENTRIES {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": "Too many files were provided in a single request." })),
        )
            .into_response();
    }
    match state
        .backend
        .chmod_files(&server_id, &req.root, req.files)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

// ============================================================================
// Remote File Pull Endpoints
// ============================================================================

pub async fn get_server_pulling_files(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
) -> Response {
    let downloads = state.downloads.by_server(&server_id).await;
    (StatusCode::OK, Json(json!({ "downloads": downloads }))).into_response()
}

#[derive(Deserialize)]
pub struct PullRemoteFileRequest {
    #[serde(default)]
    pub directory: String,
    #[serde(default)]
    pub root: String,
    pub url: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub foreground: bool,
    #[serde(default)]
    pub use_header: bool,
}

pub async fn post_server_pull_remote_file(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Json(req): Json<PullRemoteFileRequest>,
) -> Response {
    let root_path = if !req.root.is_empty() {
        req.root
    } else {
        req.directory
    };

    if root_path.is_empty() || req.url.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let parsed = match url::Url::parse(&req.url) {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("An error occurred while parsing that URL: {e}") })),
            )
                .into_response();
        }
    };

    if !state
        .backend
        .check_disk_space_available(&server_id, true)
        .await
        .unwrap_or(true)
    {
        return map_backend_err_with_id(
            BackendError::DiskSpace("not enough disk space".to_string()),
            request_id,
        );
    }

    let allowed = state
        .config
        .read()
        .await
        .api
        .remote_download_allowlist
        .clone();

    let default_file_name = if !req.file_name.is_empty() {
        req.file_name
    } else {
        parsed
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.is_empty())
            .unwrap_or("download")
            .to_string()
    };

    let (id, cancel, progress, total) = match state.downloads.register(&server_id).await {
        Ok(v) => v,
        Err(DownloadError::LimitReached) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "This server has reached its limit of 3 simultaneous remote file downloads at once. Please wait for one to complete before trying again."
                })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let backend = state.backend.clone();
    let downloads = state.downloads.clone();
    let sid = server_id.clone();
    let url_str = req.url.clone();
    let dl_id = id.clone();

    let fut = async move {
        let res = tokio::select! {
            _ = cancel.cancelled() => Err(DownloadError::Cancelled),
            _ = tokio::time::sleep(std::time::Duration::from_secs(12 * 3600)) => Err(DownloadError::Cancelled),
            result = async {
                let r = super::downloader::fetch(&url_str, &allowed).await?;
                let size = r
                    .content_length()
                    .filter(|&n| n > 0 && r.status() == StatusCode::OK)
                    .ok_or(DownloadError::InvalidResponse)?;
                let mut name = default_file_name;
                if req.use_header
                    && let Some(hdr) = r.headers().get(header::CONTENT_DISPOSITION)
                {
                    let value = hdr.to_str().map_err(|_| DownloadError::InvalidResponse)?;
                    if let Some(from_header) = super::downloader::header_filename(value)? {
                        name = from_header;
                    }
                }
                let path = format!(
                    "{}/{}",
                    root_path.trim_end_matches('/'),
                    name.trim_start_matches('/')
                );
                backend.check_file_upload_allowed(&sid, &path).await?;
                total.store(size, Ordering::Release);
                // Stream directly into server filesystem (zero OS /tmp tempfile).
                let stat = backend
                    .pull_stream_to_server(
                        &sid,
                        &root_path,
                        &name,
                        size,
                        cancel.clone(),
                        Arc::clone(&progress),
                        r,
                    )
                    .await?;
                Ok(stat)
            } => result,
        };
        downloads.remove(&dl_id).await;
        res
    };

    if !req.foreground {
        tokio::spawn(fut);
        return (StatusCode::ACCEPTED, Json(json!({ "identifier": id }))).into_response();
    }

    match fut.await {
        Ok(stat) => Json(stat).into_response(),
        Err(DownloadError::Backend(e)) => map_backend_err_with_id(e, request_id),
        Err(DownloadError::InvalidResponse | DownloadError::Io(_) | DownloadError::Cancelled) => {
            unexpected_error(request_id)
        }
        Err(e) => {
            let message = if matches!(e, DownloadError::BlockedAddress | DownloadError::InvalidUrl(_))
            {
                "The URL or IP address provided could not be resolved to a valid destination."
            } else {
                "An error was encountered while trying to download this file. Please try again later."
            };
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "identifier": id, "message": message })),
            )
                .into_response()
        }
    }
}

pub async fn delete_server_pull_remote_file(
    State(state): State<RouterState>,
    Path((server_id, download_id)): Path<(String, String)>,
) -> Response {
    state
        .downloads
        .cancel_for_server(&server_id, &download_id)
        .await;
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// Backup Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct CreateBackupRequest {
    pub adapter: String,
    pub uuid: String,
    #[serde(default)]
    pub ignore: String,
}

pub async fn post_server_backup(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    Json(req): Json<CreateBackupRequest>,
) -> Response {
    let Some(backup_uuid) = parse_canonical_uuid(&req.uuid) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "The backup identifier must be a valid UUID." })),
        )
            .into_response();
    };
    if let Err(msg) = crate::server::filesystem::validate_ignore(&req.ignore) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }
    if req.adapter != "wings" && req.adapter != "s3" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("provided adapter is not valid: {}", req.adapter) })),
        )
            .into_response();
    }
    let backend = state.backend.clone();
    tokio::spawn(async move {
        if let Err(err) = backend
            .create_backup(&server_id, &req.adapter, &backup_uuid, &req.ignore)
            .await
        {
            tracing::error!(server = %server_id, backup = %backup_uuid, %err, "backup failed");
        }
    });
    StatusCode::ACCEPTED.into_response()
}

#[derive(Deserialize)]
pub struct RestoreBackupRequest {
    pub adapter: String,
    #[serde(default)]
    pub truncate_directory: bool,
    #[serde(default)]
    pub download_url: Option<String>,
}

pub async fn post_server_restore_backup(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path((server_id, raw_backup_uuid)): Path<(String, String)>,
    Json(req): Json<RestoreBackupRequest>,
) -> Response {
    let Some(backup_uuid) = parse_canonical_uuid(&raw_backup_uuid) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "The backup identifier must be a valid UUID." })),
        )
            .into_response();
    };
    if req.adapter != "wings" && req.adapter != "s3" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("provided adapter is not valid: {}", req.adapter) })),
        )
            .into_response();
    }
    if req.adapter == "s3" {
        let url = req.download_url.as_deref().unwrap_or("");
        if url.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "The download_url field is required when the backup adapter is set to S3." })),
            )
                .into_response();
        }
        let allowlist = state
            .config
            .read()
            .await
            .system
            .backups
            .restore_host_allowlist
            .clone();
        if let Err(err) = DownloadManager::validate_destination(url, &allowlist) {
            let msg = match err {
                DownloadError::BlockedAddress => {
                    "The provided backup link resolves to a blocked address."
                }
                _ => "The provided backup link is not a valid URL.",
            };
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    }
    match state
        .backend
        .restore_backup(
            &server_id,
            &req.adapter,
            &backup_uuid,
            req.truncate_directory,
            req.download_url,
        )
        .await
    {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

pub async fn delete_server_backup(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path((_server_id, raw_backup_uuid)): Path<(String, String)>,
) -> Response {
    let Some(backup_uuid) = parse_canonical_uuid(&raw_backup_uuid) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "The backup identifier must be a valid UUID." })),
        )
            .into_response();
    };
    match state.backend.delete_backup(&backup_uuid).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(BackendError::FileNotFound) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested backup was not found on this server." })),
        )
            .into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

// ============================================================================
// Transfer Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct ServerTransferRequest {
    pub url: String,
    pub token: String,
}

pub async fn post_server_transfer(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
    Json(req): Json<ServerTransferRequest>,
) -> Response {
    match state
        .backend
        .start_transfer(&server_id, &req.url, &req.token)
        .await
    {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

fn no_active_transfer() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({"error": "Server is not currently being transferred."})),
    )
        .into_response()
}

pub async fn delete_server_transfer(
    State(state): State<RouterState>,
    Extension(RequestId(request_id)): Extension<RequestId>,
    Path(server_id): Path<String>,
) -> Response {
    match state.backend.cancel_transfer(&server_id).await {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(BackendError::InProgress) => no_active_transfer(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

/// Bridges async multipart chunks into a synchronous `std::io::Read` for zero-`/tmp`
/// streaming extraction of incoming server transfers.
struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, io::Error>>,
    current: Bytes,
    offset: usize,
}

impl ChannelReader {
    fn new(rx: tokio::sync::mpsc::Receiver<Result<Bytes, io::Error>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.offset < self.current.len() {
                let avail = &self.current[self.offset..];
                let n = avail.len().min(buf.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.offset += n;
                return Ok(n);
            }
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(err)) => return Err(err),
                None => return Ok(0),
            }
        }
    }
}

pub async fn post_transfers(State(state): State<RouterState>, req: Request) -> Response {
    let request_id = request_id_from(req.extensions());
    let Some(auth_raw) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({ "error": "The required authorization headers were not present in the request." })),
        )
            .into_response();
    };
    let mut parts = auth_raw.splitn(2, ' ');
    let scheme = parts.next().unwrap_or("");
    let token_str = parts.next().unwrap_or("");
    if scheme != "Bearer" || token_str.is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({ "error": "The required authorization headers were not present in the request." })),
        )
            .into_response();
    }

    let secret = state.daemon_token();
    let Ok(payload) = parse_token::<TransferPayload>(token_str, &secret) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Forbidden." })),
        )
            .into_response();
    };
    if !payload.has_scope(JwtScope::ServerTransfer) || payload.is_denylisted() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Forbidden." })),
        )
            .into_response();
    }
    clear_deadlines(req.extensions());

    if Uuid::parse_str(&payload.sub).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid transfer subject UUID." })),
        )
            .into_response();
    }

    let mut multipart = match Multipart::from_request(req, &state).await {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Expected multipart/form-data request body." })),
            )
                .into_response();
        }
    };

    use crate::server::transfer::Transfer;
    let id = payload.sub.clone();
    let transfer = Arc::new(Transfer::new(&id, Default::default()));
    if state.backend.server_exists(&id).await {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "A server with this identifier already exists on this instance."
            })),
        )
            .into_response();
    }
    if !state.incoming.add(transfer.clone()) {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "A transfer is already in progress for this server."
            })),
        )
            .into_response();
    }

    let cancel = transfer.cancellation_token();
    let stream_res = stream_incoming_transfer(&state, &id, &mut multipart, cancel.clone()).await;

    state.incoming.remove(&transfer);

    let final_res = match stream_res {
        Ok(()) => state.backend.finish_incoming_transfer(&id, true).await,
        Err(err) => {
            let _ = state.backend.finish_incoming_transfer(&id, false).await;
            Err(err)
        }
    };

    match final_res {
        Ok(()) => StatusCode::OK.into_response(),
        Err(BackendError::Internal(_)) => unexpected_error(request_id),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

async fn stream_incoming_transfer(
    state: &RouterState,
    server_id: &str,
    multipart: &mut Multipart,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<(), BackendError> {
    use sha2::{Digest, Sha256};

    let invalid = || BackendError::Internal("invalid transfer archive or checksum".into());
    let mut hash = Sha256::new();
    let mut has_archive = false;
    let mut checksum_verified = false;

    loop {
        let next_field = tokio::select! {
            _ = cancel.cancelled() => return Err(BackendError::Conflict),
            res = multipart.next_field() => res.map_err(|_| invalid())?,
        };
        let Some(mut field) = next_field else {
            break;
        };

        match field.name() {
            Some("archive") if !has_archive => {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(16);
                let backend = state.backend.clone();
                let sid = server_id.to_string();
                let extract_cancel = cancel.clone();
                let extract_task = tokio::spawn(async move {
                    backend
                        .accept_incoming_transfer_stream(
                            &sid,
                            Box::new(ChannelReader::new(rx)),
                            extract_cancel,
                        )
                        .await
                });

                let mut pump_err: Option<BackendError> = None;
                loop {
                    let chunk_res = tokio::select! {
                        _ = cancel.cancelled() => {
                            pump_err = Some(BackendError::Conflict);
                            break;
                        }
                        res = field.chunk() => res,
                    };
                    match chunk_res {
                        Ok(Some(chunk)) => {
                            hash.update(&chunk);
                            let send_res = tokio::select! {
                                _ = cancel.cancelled() => {
                                    pump_err = Some(BackendError::Conflict);
                                    break;
                                }
                                res = tx.send(Ok(chunk)) => res,
                            };
                            if send_res.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            let _ = tx
                                .send(Err(io::Error::other("multipart archive read failed")))
                                .await;
                            pump_err = Some(invalid());
                            break;
                        }
                    }
                }
                drop(tx);

                let extract_res = extract_task
                    .await
                    .map_err(|e| BackendError::Internal(e.to_string()))?;

                if let Some(err) = pump_err {
                    return Err(err);
                }
                extract_res?;
                has_archive = true;
            }
            Some("checksum") => {
                if !has_archive {
                    return Err(BackendError::Internal(
                        "archive must be sent before the checksum".into(),
                    ));
                }
                let mut checksum = Vec::with_capacity(64);
                loop {
                    let chunk = tokio::select! {
                        _ = cancel.cancelled() => return Err(BackendError::Conflict),
                        res = field.chunk() => res.map_err(|_| invalid())?,
                    };
                    let Some(chunk) = chunk else {
                        break;
                    };
                    if checksum.len() + chunk.len() > 128 {
                        return Err(invalid());
                    }
                    checksum.extend_from_slice(&chunk);
                }
                let expected_bytes = hex::decode(&checksum).map_err(|_| invalid())?;
                let actual = hash.clone().finalize();
                if expected_bytes.as_slice() != actual.as_slice() {
                    return Err(BackendError::Internal("checksums don't match".into()));
                }
                checksum_verified = true;
            }
            // Matches Go `router_transfer.go:222-224`: ignore unknown multipart fields.
            _ => continue,
        }
    }

    if !has_archive || !checksum_verified {
        return Err(invalid());
    }
    Ok(())
}

pub async fn delete_transfer(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
) -> Response {
    if let Some(transfer) = state.incoming.get(&server_id) {
        transfer.cancel();
        StatusCode::ACCEPTED.into_response()
    } else {
        no_active_transfer()
    }
}

// ============================================================================
// Signed Download & Upload Endpoints
// ============================================================================

#[derive(Deserialize)]
pub struct TokenQuery {
    pub token: String,
    #[serde(default)]
    pub directory: String,
}

pub async fn get_download_backup(
    State(state): State<RouterState>,
    extensions: Extensions,
    Query(q): Query<TokenQuery>,
) -> Response {
    let request_id = request_id_from(&extensions);
    let secret = state.daemon_token();
    let Ok(payload) = parse_token::<BackupPayload>(&q.token, &secret) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response();
    };
    if !state.backend.server_exists(&payload.server_uuid).await
        || payload.is_denylisted()
        || !payload.is_unique_request()
        || !payload.has_scope(JwtScope::BackupDownload)
        || Uuid::parse_str(&payload.backup_uuid).is_err()
    {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response();
    }
    clear_deadlines(&extensions);

    match state
        .backend
        .open_local_backup_read(&payload.server_uuid, &payload.backup_uuid)
        .await
    {
        Ok((file, size, name)) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            let cd = format!(
                "attachment; filename={}",
                quote_content_disposition_filename(&name)
            );
            if let Ok(v) = HeaderValue::from_str(&cd) {
                headers.insert(header::CONTENT_DISPOSITION, v);
            }
            if let Ok(v) = HeaderValue::from_str(&size.to_string()) {
                headers.insert(header::CONTENT_LENGTH, v);
            }
            let stream = ReaderStream::new(file.take(size));
            (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
        }
        Err(ref e) if is_streaming_unsupported(e) => {
            match state.backend.read_local_backup(&payload.backup_uuid).await {
                Ok((bytes, name)) => {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/octet-stream"),
                    );
                    let cd = format!(
                        "attachment; filename={}",
                        quote_content_disposition_filename(&name)
                    );
                    if let Ok(v) = HeaderValue::from_str(&cd) {
                        headers.insert(header::CONTENT_DISPOSITION, v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&bytes.len().to_string()) {
                        headers.insert(header::CONTENT_LENGTH, v);
                    }
                    (StatusCode::OK, headers, bytes).into_response()
                }
                Err(BackendError::FileNotFound) => (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "The requested backup was not found on this server." })),
                )
                    .into_response(),
                Err(e) => map_backend_err_with_id(e, request_id),
            }
        }
        Err(BackendError::FileNotFound) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested backup was not found on this server." })),
        )
            .into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

pub async fn get_download_file(
    State(state): State<RouterState>,
    extensions: Extensions,
    Query(q): Query<TokenQuery>,
) -> Response {
    let request_id = request_id_from(&extensions);
    let secret = state.daemon_token();
    let Ok(payload) = parse_token::<FilePayload>(&q.token, &secret) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response();
    };
    if !state.backend.server_exists(&payload.server_uuid).await
        || payload.is_denylisted()
        || !payload.is_unique_request()
        || !payload.has_scope(JwtScope::FileDownload)
    {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response();
    }
    clear_deadlines(&extensions);

    match state
        .backend
        .open_file_read(&payload.server_uuid, &payload.file_path)
        .await
    {
        Ok((file, stat)) => {
            if stat.directory {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "The requested resource was not found on this server." })),
                )
                    .into_response();
            }
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            let cd = format!(
                "attachment; filename={}",
                quote_content_disposition_filename(&stat.name)
            );
            if let Ok(v) = HeaderValue::from_str(&cd) {
                headers.insert(header::CONTENT_DISPOSITION, v);
            }
            if let Ok(v) = HeaderValue::from_str(&stat.size.to_string()) {
                headers.insert(header::CONTENT_LENGTH, v);
            }
            let stream = ReaderStream::new(file.take(stat.size));
            (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
        }
        Err(ref e) if is_streaming_unsupported(e) => {
            match state
                .backend
                .read_file(&payload.server_uuid, &payload.file_path)
                .await
            {
                Ok((bytes, stat)) => {
                    if stat.directory {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "error": "The requested resource was not found on this server." })),
                        )
                            .into_response();
                    }
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/octet-stream"),
                    );
                    let cd = format!(
                        "attachment; filename={}",
                        quote_content_disposition_filename(&stat.name)
                    );
                    if let Ok(v) = HeaderValue::from_str(&cd) {
                        headers.insert(header::CONTENT_DISPOSITION, v);
                    }
                    if let Ok(v) = HeaderValue::from_str(&bytes.len().to_string()) {
                        headers.insert(header::CONTENT_LENGTH, v);
                    }
                    (StatusCode::OK, headers, bytes).into_response()
                }
                Err(BackendError::IsADirectory) => (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "The requested resource was not found on this server." })),
                )
                    .into_response(),
                Err(e) => map_backend_err_with_id(e, request_id),
            }
        }
        Err(BackendError::IsADirectory) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response(),
        Err(e) => map_backend_err_with_id(e, request_id),
    }
}

pub async fn post_server_upload_files(
    State(state): State<RouterState>,
    Query(q): Query<TokenQuery>,
    req: Request,
) -> Response {
    let request_id = request_id_from(req.extensions());
    let trusted_proxies = state
        .config
        .try_read()
        .map(|c| c.api.trusted_proxies.clone())
        .unwrap_or_default();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let client_ip = extract_client_ip(req.headers(), peer, &trusted_proxies);

    // Validate JWT ?token= BEFORE reading multipart body!
    let secret = state.daemon_token();
    let Ok(payload) = parse_token::<UploadPayload>(&q.token, &secret) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response();
    };
    let authorized = || async {
        !payload.is_denylisted()
            && payload
                .exp
                .is_none_or(|exp| exp > chrono::Utc::now().timestamp())
            && state.backend.can_upload(&payload.server_uuid).await
    };
    if !authorized().await
        || !payload.is_unique_request()
        || !payload.has_scope(JwtScope::FileUpload)
    {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource was not found on this server." })),
        )
            .into_response();
    }
    clear_deadlines(req.extensions());

    let mut multipart = match Multipart::from_request(req, &state).await {
        Ok(m) => m,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Failed to get multipart form data from request." })),
            )
                .into_response();
        }
    };

    let limit = state.config.read().await.api.upload_limit;
    let max_bytes = limit.saturating_mul(1024 * 1024);
    let mut remaining = max_bytes.checked_mul(10).unwrap_or(max_bytes);
    let lifetime = payload.exp.map_or(3600, |exp| {
        exp.saturating_sub(chrono::Utc::now().timestamp())
            .clamp(0, 3600) as u64
    });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(lifetime);
    let forbidden = || {
        (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Upload authorization is no longer valid."})),
        )
            .into_response()
    };
    let bad_request = |message: &str| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": message})),
        )
            .into_response()
    };

    let clean_dir = clean_virtual_dir(&q.directory);
    let mut found = false;
    let mut parts = 0;

    loop {
        if !authorized().await {
            return forbidden();
        }
        let mut field = match tokio::time::timeout_at(deadline, multipart.next_field()).await {
            Ok(Ok(Some(field))) => field,
            Ok(Ok(None)) => break,
            Ok(Err(_)) => return bad_request("Failed to get multipart form data from request."),
            Err(_) => return forbidden(),
        };
        parts += 1;
        if parts > 1000 {
            return bad_request("Too many files were included in a single upload request.");
        }
        if field.name() != Some("files") {
            continue;
        }
        let Some(file_name) = field
            .file_name()
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
        else {
            continue;
        };
        found = true;

        let dest = format!(
            "{}/{}",
            q.directory.trim_end_matches('/'),
            file_name.trim_start_matches('/')
        );

        // Pre-check denylist / path safety BEFORE streaming body!
        if let Err(e) = state
            .backend
            .check_file_upload_allowed(&payload.server_uuid, &dest)
            .await
        {
            return map_backend_err_with_id(e, request_id);
        }

        // Stream chunks directly into `write_file_from_stream` while enforcing
        // per-file limit, batch limit, deadline, and mid-stream revocation checks.
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(16);
        let stream = async_stream_from_rx(rx).boxed();
        let backend = state.backend.clone();
        let srv_uuid = payload.server_uuid.clone();
        let dest_clone = dest.clone();
        let writer_task = tokio::spawn(async move {
            backend
                .write_file_from_stream(&srv_uuid, &dest_clone, None, stream)
                .await
        });

        let mut file_written = 0u64;
        let mut abort_response: Option<Response> = None;

        loop {
            if !authorized().await {
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "upload unauthorized",
                    )))
                    .await;
                abort_response = Some(forbidden());
                break;
            }
            let chunk = tokio::time::timeout_at(deadline, field.chunk()).await;
            if !authorized().await {
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "upload unauthorized",
                    )))
                    .await;
                abort_response = Some(forbidden());
                break;
            }
            let chunk = match chunk {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => break,
                Ok(Err(_)) => {
                    let _ = tx
                        .send(Err(io::Error::other("failed to read uploaded file")))
                        .await;
                    abort_response = Some(bad_request("Failed to read uploaded file."));
                    break;
                }
                Err(_) => {
                    let _ = tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "upload deadline exceeded",
                        )))
                        .await;
                    abort_response = Some(forbidden());
                    break;
                }
            };

            let len = chunk.len() as u64;
            if max_bytes > 0 && (len > remaining || len > max_bytes.saturating_sub(file_written)) {
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "upload too large",
                    )))
                    .await;
                abort_response = Some(bad_request(&format!(
                    "File {file_name} is larger than the maximum file upload size of {limit} MB."
                )));
                break;
            }
            if max_bytes > 0 {
                remaining -= len;
            }
            file_written += len;
            if tx.send(Ok(chunk)).await.is_err() {
                break;
            }
        }
        drop(tx);

        let write_result = writer_task
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))
            .and_then(|r| r);

        if let Some(resp) = abort_response {
            // Clean up any partial file if it was created.
            let _ = state
                .backend
                .delete_files(&payload.server_uuid, "", vec![dest])
                .await;
            return resp;
        }
        if let Err(e) = write_result {
            return map_backend_err_with_id(e, request_id);
        }

        // Record `server:file.uploaded` activity (matching Go router_server_files.go:783-786).
        let base_name = StdPath::new(&file_name)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| file_name.clone());
        state
            .backend
            .record_activity(
                &payload.server_uuid,
                Some(payload.user_uuid.clone()),
                client_ip.clone(),
                "server:file.uploaded",
                json!({
                    "file": base_name,
                    "directory": clean_dir,
                }),
            )
            .await;
    }

    if !found {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "No files were found on the request body." })),
        )
            .into_response();
    }

    StatusCode::OK.into_response()
}

fn async_stream_from_rx(
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, io::Error>>,
) -> impl futures_util::Stream<Item = Result<Bytes, io::Error>> + Send + 'static {
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Configuration;
    use crate::router::build_router_with_state;
    use crate::router::state::InMemoryServerBackend;
    use crate::router::tokens::sign_token;
    use axum::http::Method;
    use http_body_util::BodyExt;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[test]
    fn quote_content_disposition_escapes_quotes_and_control_chars() {
        assert_eq!(quote_content_disposition_filename("hello.txt"), "\"hello.txt\"");
        assert_eq!(
            quote_content_disposition_filename("a\"b\\c\r\nd.txt"),
            "\"a\\\"b\\\\c\\r\\nd.txt\""
        );
    }

    #[test]
    fn canonical_uuid_rejects_non_canonical_formats() {
        let id = Uuid::new_v4();
        assert_eq!(parse_canonical_uuid(&id.to_string()), Some(id.to_string()));
        assert_eq!(
            parse_canonical_uuid(&id.to_string().to_uppercase()),
            Some(id.to_string())
        );
        // Simple (no hyphens) or braced UUIDs are rejected matching Go parseBackupUuid.
        assert_eq!(parse_canonical_uuid(&id.simple().to_string()), None);
        assert_eq!(parse_canonical_uuid(&format!("{{{id}}}")), None);
        assert_eq!(parse_canonical_uuid("not-a-uuid"), None);
    }

    #[tokio::test]
    async fn logs_non_numeric_and_zero_size_default_to_100_and_backup_validates_ignore() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.token = "tok".into();
        let backend = Arc::new(InMemoryServerBackend::new(
            dir.path().join("vol"),
            dir.path().join("bak"),
        ));
        backend.insert_server("srv-h", false, vec![]).await;
        let state = RouterState::new(cfg, backend);
        let app = build_router_with_state(state);

        // Non-numeric / 0 / negative log sizes default to 100 (no 400 error!)
        for q in ["size=0", "size=-5", "size=abc"] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/servers/srv-h/logs?{q}"))
                        .header(header::AUTHORIZATION, "Bearer tok")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "query={q}");
        }

        // Backup with >256 ignore patterns fails synchronously with 400
        let too_many_patterns = (0..260).map(|i| format!("f{i}.log")).collect::<Vec<_>>().join("\n");
        let bk_id = Uuid::new_v4().to_string();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/servers/srv-h/backup")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"adapter": "wings", "uuid": bk_id, "ignore": too_many_patterns})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Upload with invalid JWT token must fail with 404 BEFORE reading non-multipart body
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/upload/file?token=invalid.jwt.token&directory=/")
                    .body(Body::from("not-multipart"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Download directory returns 404 (not 400)
        std::fs::create_dir_all(dir.path().join("vol").join("srv-h").join("adir")).unwrap();
        let now = now_secs();
        let dl_jwt = sign_token(
            &FilePayload {
                jti: "jti-dir".into(),
                iat: Some(now + 1),
                exp: Some(now + 300),
                scope: "file-download".into(),
                file_path: "adir".into(),
                server_uuid: "srv-h".into(),
                user_uuid: "usr-1".into(),
                unique_id: Uuid::new_v4().to_string(),
            },
            "tok",
        )
        .unwrap();
        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/download/file?token={dl_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("not found"));
    }

    #[tokio::test]
    async fn write_file_rejects_missing_content_length_on_streaming_body() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.token = "tok".into();
        let backend = Arc::new(InMemoryServerBackend::new(
            dir.path().join("vol"),
            dir.path().join("bak"),
        ));
        backend.insert_server("srv-w", false, vec![]).await;
        let state = RouterState::new(cfg, backend);
        let app = build_router_with_state(state);

        let stream = futures_util::stream::once(async { Ok::<_, io::Error>(Bytes::from_static(b"abc")) });
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/servers/srv-w/files/write?file=/x.txt")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .body(Body::from_stream(stream))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn transfer_ignores_unknown_multipart_fields() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.token = "tok".into();
        let backend = Arc::new(InMemoryServerBackend::new(
            dir.path().join("vol"),
            dir.path().join("bak"),
        ));
        let state = RouterState::new(cfg, backend);
        let app = build_router_with_state(state);

        let id = Uuid::new_v4().to_string();
        let jwt = sign_token(
            &TransferPayload {
                sub: id.clone(),
                iat: Some(now_secs() + 1),
                exp: Some(now_secs() + 300),
                scope: "transfer".into(),
            },
            "tok",
        )
        .unwrap();
        let checksum = crate::server::transfer::sha256_hex(b"payload");
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"extra\"\r\n\r\nignored\r\n\
             --b\r\nContent-Disposition: form-data; name=\"archive\"\r\n\r\npayload\r\n\
             --b\r\nContent-Disposition: form-data; name=\"checksum\"\r\n\r\n{checksum}\r\n\
             --b--\r\n"
        );
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/transfers")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(header::CONTENT_TYPE, "multipart/form-data; boundary=b")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
