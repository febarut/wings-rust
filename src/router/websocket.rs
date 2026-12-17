//! WebSocket console, power control, stats, and JWT authentication handler.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    extract::{
        ConnectInfo, Path, State,
        ws::{CloseFrame, Message as WsMessage, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{RwLock, mpsc, watch};
use uuid::Uuid;

use crate::events::ServerEvent;

use super::middleware::extract_client_ip;
use super::state::{BackendError, PowerAction, RouterState};
use super::tokens::{JwtScope, WebsocketPayload, parse_token};

pub const MAX_WEBSOCKET_CONNECTIONS: usize = 30;
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_WEBSOCKET_MESSAGE_SIZE: usize = 32_768;
/// Matches Go `conn.SetReadLimit(4096)` (`router/websocket/websocket.go:122`).
pub const MAX_WEBSOCKET_READ_LIMIT: usize = 4_096;
/// Matches Go `writeTimeout = 10 * time.Second` (`router/websocket/websocket.go:43`).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub const PERM_CONNECT: &str = "websocket.connect";
pub const PERM_SEND_COMMAND: &str = "control.console";
pub const PERM_SEND_POWER_START: &str = "control.start";
pub const PERM_SEND_POWER_STOP: &str = "control.stop";
pub const PERM_SEND_POWER_RESTART: &str = "control.restart";
pub const PERM_RECEIVE_ERRORS: &str = "admin.websocket.errors";
pub const PERM_RECEIVE_INSTALL: &str = "admin.websocket.install";
pub const PERM_RECEIVE_TRANSFER: &str = "admin.websocket.transfer";
pub const PERM_RECEIVE_BACKUPS: &str = "backup.read";

/// Activity event emitted by WebSocket power actions (`server:power.*`) and
/// console commands (`server:console.command`), wired to the activity log by Wave 2.
#[derive(Debug, Clone)]
pub struct WsActivityEvent {
    pub server_id: String,
    pub user_uuid: String,
    pub client_ip: String,
    pub event: String,
    pub metadata: Option<serde_json::Value>,
}

pub type WsActivityCallback = Arc<dyn Fn(WsActivityEvent) + Send + Sync>;
pub type WsAttachedChecker = Arc<dyn Fn(&str) -> bool + Send + Sync>;

static ACTIVITY_CALLBACK: OnceLock<StdRwLock<Option<WsActivityCallback>>> = OnceLock::new();
static ATTACHED_CHECKER: OnceLock<StdRwLock<Option<WsAttachedChecker>>> = OnceLock::new();

/// Registers a callback invoked when WebSocket power actions or console commands succeed.
pub fn set_activity_callback(cb: Option<WsActivityCallback>) {
    let lock = ACTIVITY_CALLBACK.get_or_init(|| StdRwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = cb;
    }
}

/// Registers an optional predicate reporting whether a `starting` server's container
/// is attached and ready to accept stdin commands (matching Go `docker.Environment.IsAttached()`).
pub fn set_attached_checker(checker: Option<WsAttachedChecker>) {
    let lock = ATTACHED_CHECKER.get_or_init(|| StdRwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = checker;
    }
}

fn emit_activity(ev: WsActivityEvent) {
    if let Some(lock) = ACTIVITY_CALLBACK.get()
        && let Ok(guard) = lock.read()
        && let Some(ref cb) = *guard
    {
        cb(ev);
    }
}

fn is_container_attached(server_id: &str) -> bool {
    if let Some(lock) = ATTACHED_CHECKER.get()
        && let Ok(guard) = lock.read()
        && let Some(ref check) = *guard
    {
        return check(server_id);
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEventMessage {
    pub event: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

impl WsEventMessage {
    pub fn new(event: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            event: event.into(),
            args,
        }
    }
}

/// Formats an error message with a correlation UUID matching Go `Handler.GetErrorMessage`:
/// `"Error Event [<uuid>]: <msg>"`.
pub fn format_error_message(msg: &str) -> (String, Uuid) {
    let u = Uuid::new_v4();
    (format!("Error Event [{u}]: {msg}"), u)
}

fn check_origin(headers: &HeaderMap, state: &RouterState) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return state.panel_location().is_empty()
            || state.allowed_origins().iter().any(|o| o == "*");
    };
    if origin == state.panel_location() {
        return true;
    }
    state
        .allowed_origins()
        .iter()
        .any(|o| o == "*" || o == origin)
}

pub async fn get_server_websocket(
    State(state): State<RouterState>,
    Path(server_id): Path<String>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    ws: WebSocketUpgrade,
) -> Response {
    if !state.backend.server_exists(&server_id).await {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource does not exist on this instance." })),
        )
            .into_response();
    }

    if state.ws_registry.len_for_server(&server_id).await >= MAX_WEBSOCKET_CONNECTIONS {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Too many open websocket connections." })),
        )
            .into_response();
    }

    if !check_origin(&headers, &state) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Origin not allowed." })),
        )
            .into_response();
    }

    let trusted_proxies = state
        .config
        .try_read()
        .map(|c| c.api.trusted_proxies.clone())
        .unwrap_or_default();
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let client_ip = extract_client_ip(&headers, peer, &trusted_proxies);

    let mut res = ws
        .max_message_size(MAX_WEBSOCKET_READ_LIMIT)
        .on_upgrade(move |socket| handle_socket(socket, state, server_id, client_ip));
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'"),
    );
    res.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    res
}

struct MessageLimit {
    remaining: f64,
    last: tokio::time::Instant,
    notified: bool,
}

impl MessageLimit {
    fn new(capacity: u32) -> Self {
        Self {
            remaining: capacity.into(),
            last: tokio::time::Instant::now(),
            notified: false,
        }
    }

    fn allow(&mut self, capacity: u32, seconds: f64) -> bool {
        let now = tokio::time::Instant::now();
        self.remaining =
            (self.remaining + (now - self.last).as_secs_f64() / seconds).min(capacity.into());
        self.last = now;
        if self.remaining < 1.0 {
            return false;
        }
        self.remaining -= 1.0;
        self.notified = false;
        true
    }
}

enum InboundError {
    Suspended,
    LockBusy,
    Generic(String),
}

async fn handle_socket(socket: WebSocket, state: RouterState, server_id: String, client_ip: String) {
    let conn_id = Uuid::new_v4().to_string();
    let (mut ws_tx, mut ws_rx) = socket.split();

    if state
        .backend
        .is_suspended(&server_id)
        .await
        .unwrap_or(false)
    {
        let _ = tokio::time::timeout(
            WRITE_TIMEOUT,
            ws_tx.send(WsMessage::Close(Some(CloseFrame {
                code: 4409,
                reason: "server is suspended".into(),
            }))),
        )
        .await;
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<WsMessage>(128);

    // Writer task with 10-second write timeout per frame (matching Go writeTimeout).
    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let is_close = matches!(msg, WsMessage::Close(_));
            match tokio::time::timeout(WRITE_TIMEOUT, ws_tx.send(msg)).await {
                Ok(Ok(())) => {
                    if is_close {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    });

    // Global flood limiter (10 burst, 1 per 200ms) checked BEFORE JSON parsing,
    // matching Go `router/router_server_ws.go:193`.
    let mut global_limit = MessageLimit::new(10);
    // Per-event rate limiters matching Go `router/websocket/limiter.go:76-97`.
    let mut limits = [2, 2, 10, 4].map(MessageLimit::new);

    let mut expiry = tokio::time::interval(Duration::from_secs(30));
    expiry.tick().await;

    let current_jwt: Arc<RwLock<Option<WebsocketPayload>>> = Arc::new(RwLock::new(None));
    let mut is_authenticated = false;
    let mut cancel_rx: Option<watch::Receiver<bool>> = None;
    let (close_tx, mut close_rx) = watch::channel(false);

    let mut event_rx = state
        .backend
        .event_bus(&server_id)
        .await
        .ok()
        .map(|b| b.subscribe());

    let auth_deadline = tokio::time::sleep(AUTH_TIMEOUT);
    tokio::pin!(auth_deadline);

    loop {
        tokio::select! {
            _ = expiry.tick(), if is_authenticated => {
                let jwt_opt = current_jwt.read().await.clone();
                if let Some(jwt) = jwt_opt {
                    if let Err(err) = validate_active_jwt(&jwt, &server_id) {
                        let _ = send_ws_json(&out_tx, WsEventMessage::new("jwt error", vec![err])).await;
                    } else if let Some(exp) = jwt.exp {
                        let remaining = exp.saturating_sub(chrono::Utc::now().timestamp());
                        if remaining <= 60 {
                            let _ = send_ws_json(&out_tx, WsEventMessage::new("token expiring", vec![])).await;
                        }
                    }
                }
            }
            _ = &mut auth_deadline, if !is_authenticated => {
                // Silently close unauthenticated connections on timeout (matching Go router_server_ws.go:130).
                let _ = out_tx.send(WsMessage::Close(None)).await;
                break;
            }
            recv_res = async {
                match event_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let ev = match recv_res {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        let _ = out_tx.send(WsMessage::Close(None)).await;
                        break;
                    }
                };

                let is_deleted = matches!(ev, ServerEvent::Deleted(_));
                let jwt_opt = current_jwt.read().await.clone();
                if let Some(jwt) = jwt_opt {
                    if let Err(err) = validate_active_jwt(&jwt, &server_id) {
                        let _ = send_ws_json(&out_tx, WsEventMessage::new("jwt error", vec![err])).await;
                        if is_deleted {
                            let _ = out_tx.send(WsMessage::Close(None)).await;
                            break;
                        }
                        continue;
                    }

                    let msg = match ev {
                        ServerEvent::Status(s) => Some(WsEventMessage::new("status", vec![s])),
                        ServerEvent::ConsoleOutput(line) => {
                            Some(WsEventMessage::new("console output", vec![line]))
                        }
                        ServerEvent::Stats(stats) => Some(WsEventMessage::new("stats", vec![stats])),
                        ServerEvent::DaemonMessage(m) => {
                            Some(WsEventMessage::new("daemon message", vec![m]))
                        }
                        ServerEvent::InstallOutput(line) => {
                            if jwt.has_permission(PERM_RECEIVE_INSTALL) {
                                Some(WsEventMessage::new("install output", vec![line]))
                            } else {
                                None
                            }
                        }
                        ServerEvent::InstallStarted(s) => {
                            Some(WsEventMessage::new("install started", vec![s]))
                        }
                        ServerEvent::InstallCompleted(s) => {
                            Some(WsEventMessage::new("install completed", vec![s]))
                        }
                        ServerEvent::BackupRestoreCompleted(s) => {
                            Some(WsEventMessage::new("backup restore completed", vec![s]))
                        }
                        ServerEvent::BackupCompleted(payload) => {
                            if jwt.has_permission(PERM_RECEIVE_BACKUPS) {
                                let json = serde_json::to_string(&payload).unwrap_or_default();
                                // Matches Go `BackupCompletedEvent + ":" + b.Identifier()`.
                                Some(WsEventMessage::new(
                                    format!("backup completed:{}", payload.uuid),
                                    vec![json],
                                ))
                            } else {
                                None
                            }
                        }
                        ServerEvent::TransferLogs(line) => {
                            if jwt.has_permission(PERM_RECEIVE_TRANSFER) {
                                Some(WsEventMessage::new("transfer logs", vec![line]))
                            } else {
                                None
                            }
                        }
                        ServerEvent::TransferStatus(s) => {
                            Some(WsEventMessage::new("transfer status", vec![s]))
                        }
                        ServerEvent::Deleted(_) => {
                            // Matches Go `s.Events().Publish(DeletedEvent, nil)` -> `args: ["null"]`.
                            Some(WsEventMessage::new("deleted", vec!["null".to_string()]))
                        }
                    };
                    if let Some(msg) = msg {
                        let _ = send_ws_json(&out_tx, msg).await;
                    }
                }
                if is_deleted {
                    let _ = out_tx.send(WsMessage::Close(None)).await;
                    break;
                }
            }
            _ = async {
                match cancel_rx.as_mut() {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                let _ = out_tx.send(WsMessage::Close(None)).await;
                break;
            }
            _ = close_rx.changed() => {
                break;
            }
            inbound = ws_rx.next() => {
                let Some(Ok(frame)) = inbound else {
                    break;
                };

                // Global flood protection before JSON parsing (matching Go router_server_ws.go:208-216).
                if !global_limit.allow(10, 0.2) {
                    if !global_limit.notified {
                        global_limit.notified = true;
                        let _ = send_ws_json(
                            &out_tx,
                            WsEventMessage::new("throttled", vec!["global".to_string()]),
                        )
                        .await;
                    }
                    continue;
                }

                match frame {
                    WsMessage::Text(text) => {
                        let Ok(msg) = serde_json::from_str::<WsEventMessage>(&text) else {
                            continue;
                        };
                        let (index, burst, seconds) = match msg.event.as_str() {
                            "auth" => (0, 2, 5.0),
                            "send logs" => (1, 2, 5.0),
                            "send command" => (2, 10, 1.0),
                            "set state" | "send stats" => (3, 4, 1.0),
                            _ => continue,
                        };
                        let limit = &mut limits[index];
                        if !limit.allow(burst, seconds) {
                            if !limit.notified {
                                limit.notified = true;
                                let _ = send_ws_json(
                                    &out_tx,
                                    WsEventMessage::new("throttled", vec![msg.event]),
                                )
                                .await;
                            }
                            continue;
                        }

                        if msg.event == "auth" {
                            // Handle auth inline so connection registration & JWT updates are atomic
                            // and immediately visible to subsequent frames.
                            match handle_auth_message(
                                &msg,
                                &state,
                                &server_id,
                                &conn_id,
                                &current_jwt,
                                &mut cancel_rx,
                                &out_tx,
                                &close_tx,
                            )
                            .await
                            {
                                Ok(authed) => {
                                    if authed {
                                        is_authenticated = true;
                                    }
                                }
                                Err(InboundError::Suspended) => {
                                    let _ = out_tx
                                        .send(WsMessage::Close(Some(CloseFrame {
                                            code: 4409,
                                            reason: "server is suspended".into(),
                                        })))
                                        .await;
                                    break;
                                }
                                Err(InboundError::LockBusy) => {
                                    send_formatted_error(
                                        &out_tx,
                                        &server_id,
                                        &msg.event,
                                        "another power action is currently being processed for this server, please try again later",
                                        true,
                                        false,
                                    )
                                    .await;
                                }
                                Err(InboundError::Generic(err_msg)) => {
                                    let can_see = current_jwt
                                        .read()
                                        .await
                                        .as_ref()
                                        .is_some_and(|j| j.has_permission(PERM_RECEIVE_ERRORS));
                                    send_formatted_error(
                                        &out_tx,
                                        &server_id,
                                        &msg.event,
                                        &err_msg,
                                        can_see,
                                        false,
                                    )
                                    .await;
                                }
                            }
                            continue;
                        }

                        // Spawn non-auth inbound messages so slow operations (e.g. `set state`,
                        // `send logs`) NEVER block console/status/stats event forwarding or reads.
                        let state = state.clone();
                        let server_id = server_id.clone();
                        let client_ip = client_ip.clone();
                        let current_jwt = Arc::clone(&current_jwt);
                        let out_tx = out_tx.clone();
                        let close_tx = close_tx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_inbound_message(
                                &msg,
                                &state,
                                &server_id,
                                &client_ip,
                                &current_jwt,
                                &out_tx,
                            )
                            .await
                            {
                                match err {
                                    InboundError::Suspended => {
                                        let _ = out_tx
                                            .send(WsMessage::Close(Some(CloseFrame {
                                                code: 4409,
                                                reason: "server is suspended".into(),
                                            })))
                                            .await;
                                        let _ = close_tx.send(true);
                                    }
                                    InboundError::LockBusy => {
                                        send_formatted_error(
                                            &out_tx,
                                            &server_id,
                                            &msg.event,
                                            "another power action is currently being processed for this server, please try again later",
                                            true,
                                            false,
                                        )
                                        .await;
                                    }
                                    InboundError::Generic(err_msg) => {
                                        let can_see = current_jwt
                                            .read()
                                            .await
                                            .as_ref()
                                            .is_some_and(|j| j.has_permission(PERM_RECEIVE_ERRORS));
                                        send_formatted_error(
                                            &out_tx,
                                            &server_id,
                                            &msg.event,
                                            &err_msg,
                                            can_see,
                                            false,
                                        )
                                        .await;
                                    }
                                }
                            }
                        });
                    }
                    WsMessage::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    state.ws_registry.remove(&server_id, &conn_id).await;
    drop(out_tx);
    let _ = writer_handle.await;
}

async fn send_ws_json(tx: &mpsc::Sender<WsMessage>, msg: WsEventMessage) -> Result<(), ()> {
    let raw = serde_json::to_string(&msg).map_err(|_| ())?;
    tx.send(WsMessage::Text(raw.into())).await.map_err(|_| ())
}

async fn send_formatted_error(
    out_tx: &mpsc::Sender<WsMessage>,
    server_id: &str,
    event_name: &str,
    raw_err: &str,
    expose_detail: bool,
    is_jwt: bool,
) {
    let visible = if is_jwt || expose_detail {
        raw_err
    } else {
        "an unexpected error was encountered while handling this request"
    };
    let (formatted, err_id) = format_error_message(visible);
    if !is_jwt {
        tracing::error!(
            server = %server_id,
            event = %event_name,
            error_identifier = %err_id,
            error = %raw_err,
            "error processing websocket event"
        );
    }
    let out_event = if is_jwt { "jwt error" } else { "daemon error" };
    let _ = send_ws_json(out_tx, WsEventMessage::new(out_event, vec![formatted])).await;
}

fn validate_active_jwt(jwt: &WebsocketPayload, server_id: &str) -> Result<(), String> {
    if let Some(exp) = jwt.exp {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if now >= exp {
            return Err("jwt: exp claim is invalid".to_string());
        }
    }
    if jwt.is_denylisted() {
        return Err("jwt: created too far in past (denylist)".to_string());
    }
    if !jwt.has_scope(JwtScope::Websocket) || !jwt.has_permission(PERM_CONNECT) {
        return Err("jwt: missing connect permission".to_string());
    }
    if jwt.server_uuid != server_id {
        return Err("jwt: server uuid mismatch".to_string());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_auth_message(
    msg: &WsEventMessage,
    state: &RouterState,
    server_id: &str,
    conn_id: &str,
    current_jwt: &Arc<RwLock<Option<WebsocketPayload>>>,
    cancel_rx: &mut Option<watch::Receiver<bool>>,
    out_tx: &mpsc::Sender<WsMessage>,
    close_tx: &watch::Sender<bool>,
) -> Result<bool, InboundError> {
    if state.backend.is_suspended(server_id).await.unwrap_or(true) {
        return Err(InboundError::Suspended);
    }

    // Matches Go `strings.Join(m.Args, "")`.
    let token_str = msg.args.concat();
    let secret = state.daemon_token();
    let payload: WebsocketPayload = match parse_token(&token_str, &secret) {
        Ok(p) => p,
        Err(e) => {
            send_formatted_error(out_tx, server_id, &msg.event, &e.to_string(), true, true).await;
            return Ok(false);
        }
    };

    if let Err(err) = validate_active_jwt(&payload, server_id) {
        send_formatted_error(out_tx, server_id, &msg.event, &err, true, true).await;
        return Ok(false);
    }

    let existing_user = current_jwt.read().await.as_ref().map(|c| c.user_uuid.clone());
    if let Some(ref existing) = existing_user
        && existing != &payload.user_uuid
    {
        send_formatted_error(
            out_tx,
            server_id,
            &msg.event,
            "jwt: user mismatch",
            true,
            true,
        )
        .await;
        return Ok(false);
    }

    let initial = existing_user.is_none();
    let auth_at = std::time::Instant::now();
    if initial {
        let Some(rx) = state
            .ws_registry
            .try_push(
                server_id,
                conn_id,
                &payload.user_uuid,
                MAX_WEBSOCKET_CONNECTIONS,
            )
            .await
        else {
            let _ = out_tx.send(WsMessage::Close(None)).await;
            let _ = close_tx.send(true);
            return Err(InboundError::Generic(
                "too many open websocket connections".to_string(),
            ));
        };
        if state
            .ws_registry
            .is_revoked_since(&payload.user_uuid, server_id, auth_at)
        {
            state.ws_registry.remove(server_id, conn_id).await;
            let _ = out_tx.send(WsMessage::Close(None)).await;
            let _ = close_tx.send(true);
            return Ok(false);
        }
        *cancel_rx = Some(rx);
    }

    *current_jwt.write().await = Some(payload);
    let _ = send_ws_json(out_tx, WsEventMessage::new("auth success", vec![])).await;
    if initial {
        let usage = state
            .backend
            .get_utilization(server_id)
            .await
            .map_err(|e| InboundError::Generic(e.to_string()))?;
        let _ = send_ws_json(
            out_tx,
            WsEventMessage::new("status", vec![usage.state.clone()]),
        )
        .await;
        // Only send offline disk/stats when server is not installing/transferring/restoring
        // (`can_upload` verifies `!is_suspended && !is_in_protected_state()`).
        if usage.state == "offline" && state.backend.can_upload(server_id).await {
            let stats = serde_json::to_string(&usage)
                .map_err(|e| InboundError::Generic(e.to_string()))?;
            let _ = send_ws_json(out_tx, WsEventMessage::new("stats", vec![stats])).await;
        }
    }
    Ok(true)
}

async fn handle_inbound_message(
    msg: &WsEventMessage,
    state: &RouterState,
    server_id: &str,
    client_ip: &str,
    current_jwt: &Arc<RwLock<Option<WebsocketPayload>>>,
    out_tx: &mpsc::Sender<WsMessage>,
) -> Result<(), InboundError> {
    if state.backend.is_suspended(server_id).await.unwrap_or(true) {
        return Err(InboundError::Suspended);
    }

    let Some(jwt) = current_jwt.read().await.clone() else {
        let _ = send_ws_json(
            out_tx,
            WsEventMessage::new("jwt error", vec!["jwt: no jwt present".to_string()]),
        )
        .await;
        return Ok(());
    };
    if let Err(err) = validate_active_jwt(&jwt, server_id) {
        let _ = send_ws_json(out_tx, WsEventMessage::new("jwt error", vec![err])).await;
        return Ok(());
    }

    match msg.event.as_str() {
        "set state" => {
            let action_str = msg.args.concat();
            let (action, perm) = match action_str.as_str() {
                "start" => (PowerAction::Start, PERM_SEND_POWER_START),
                "stop" => (PowerAction::Stop, PERM_SEND_POWER_STOP),
                "restart" => (PowerAction::Restart, PERM_SEND_POWER_RESTART),
                "kill" => (PowerAction::Kill, PERM_SEND_POWER_STOP),
                other => {
                    return Err(InboundError::Generic(format!(
                        "invalid power action: {other}"
                    )));
                }
            };
            // Matches Go `websocket.go:459-463`: silently ignore if user lacks permission.
            if !jwt.has_permission(perm) {
                return Ok(());
            }
            match state.backend.power_action(server_id, action, 30).await {
                Ok(()) => {
                    let event_name = format!("server:power.{action_str}");
                    state
                        .backend
                        .record_activity(
                            server_id,
                            Some(jwt.user_uuid.clone()),
                            client_ip.to_string(),
                            &event_name,
                            serde_json::Value::Null,
                        )
                        .await;
                    emit_activity(WsActivityEvent {
                        server_id: server_id.to_string(),
                        user_uuid: jwt.user_uuid.clone(),
                        client_ip: client_ip.to_string(),
                        event: event_name,
                        metadata: None,
                    });
                }
                Err(BackendError::Suspended) => return Err(InboundError::Suspended),
                Err(BackendError::InProgress) => return Err(InboundError::LockBusy),
                Err(e) => return Err(InboundError::Generic(e.to_string())),
            }
        }
        "send logs" => {
            if !state.backend.is_running(server_id).await.unwrap_or(false) {
                return Ok(());
            }
            let count = state.config.read().await.system.websocket_log_count;
            let lines = state
                .backend
                .read_logs(server_id, count)
                .await
                .map_err(|e| InboundError::Generic(e.to_string()))?;
            for line in lines {
                let _ = send_ws_json(out_tx, WsEventMessage::new("console output", vec![line]))
                    .await;
            }
        }
        "send command" => {
            if !jwt.has_permission(PERM_SEND_COMMAND)
                || !state.backend.is_running(server_id).await.unwrap_or(false)
            {
                return Ok(());
            }
            if let Ok(usage) = state.backend.get_utilization(server_id).await
                && usage.state == "starting"
                && (!state.backend.is_server_attached(server_id).await
                    || !is_container_attached(server_id))
            {
                return Ok(());
            }
            let cmd = msg.args.concat();
            state
                .backend
                .send_commands(server_id, vec![cmd.clone()])
                .await
                .map_err(|e| InboundError::Generic(e.to_string()))?;
            let meta = json!({ "command": cmd });
            state
                .backend
                .record_activity(
                    server_id,
                    Some(jwt.user_uuid.clone()),
                    client_ip.to_string(),
                    "server:console.command",
                    meta.clone(),
                )
                .await;
            emit_activity(WsActivityEvent {
                server_id: server_id.to_string(),
                user_uuid: jwt.user_uuid.clone(),
                client_ip: client_ip.to_string(),
                event: "server:console.command".to_string(),
                metadata: Some(meta),
            });
        }
        "send stats" => {
            let util = state
                .backend
                .get_utilization(server_id)
                .await
                .map_err(|e| InboundError::Generic(e.to_string()))?;
            let stats_json = serde_json::to_string(&util).unwrap_or_else(|_| "{}".to_string());
            let _ = send_ws_json(out_tx, WsEventMessage::new("stats", vec![stats_json])).await;
        }
        _ => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Configuration;
    use crate::events::BackupCompletedPayload;
    use crate::router::build_router_with_state;
    use crate::router::state::{InMemoryServerBackend, ServerBackend};
    use crate::router::tokens::{deny_for_server, sign_token};
    use tokio_tungstenite::tungstenite::Message as ClientMsg;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    async fn spawn_ws_server() -> (
        tempfile::TempDir,
        SocketAddr,
        Arc<InMemoryServerBackend>,
        RouterState,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.token = "ws-secret".to_string();
        cfg.remote = "https://panel.example.com".to_string();
        let backend = Arc::new(InMemoryServerBackend::new(
            dir.path().join("vol"),
            dir.path().join("bak"),
        ));
        backend.insert_server("srv-ws", false, vec![]).await;
        let state = RouterState::new(cfg, backend.clone());
        let app = build_router_with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (dir, addr, backend, state)
    }

    async fn connect_ws(
        addr: SocketAddr,
        server_id: &str,
    ) -> (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>,
    ) {
        let mut req = format!("ws://{addr}/api/servers/{server_id}/ws")
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            "Origin",
            "https://panel.example.com".parse().unwrap(),
        );
        tokio_tungstenite::connect_async(req).await.unwrap()
    }

    fn make_ws_jwt(server: &str, user: &str, perms: Vec<&str>) -> String {
        let now = now_secs();
        sign_token(
            &WebsocketPayload {
                jti: Uuid::new_v4().to_string(),
                sub: user.to_string(),
                iat: Some(now + 1),
                exp: Some(now + 600),
                scope: "websocket".to_string(),
                user_uuid: user.to_string(),
                server_uuid: server.to_string(),
                permissions: perms.into_iter().map(String::from).collect(),
            },
            "ws-secret",
        )
        .unwrap()
    }

    async fn next_json(
        stream: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> WsEventMessage {
        let msg = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timed out waiting for ws frame")
            .expect("stream ended")
            .expect("ws read error");
        let ClientMsg::Text(txt) = msg else {
            panic!("expected text frame, got {msg:?}");
        };
        serde_json::from_str(&txt).unwrap()
    }

    #[tokio::test]
    async fn backup_completed_has_uuid_suffix_and_wildcard_blocks_admin_events() {
        let (_dir, addr, backend, _state) = spawn_ws_server().await;
        let (mut ws, resp) = connect_ws(addr, "srv-ws").await;

        assert_eq!(
            resp.headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'self'")
        );
        assert_eq!(
            resp.headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );

        // Authenticate as server owner with wildcard "*" (must NOT get admin.* events!)
        let jwt = make_ws_jwt("srv-ws", "usr-owner", vec!["*"]);
        ws.send(ClientMsg::Text(
            serde_json::to_string(&WsEventMessage::new("auth", vec![jwt]))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

        assert_eq!(next_json(&mut ws).await.event, "auth success");
        assert_eq!(next_json(&mut ws).await.event, "status");
        assert_eq!(next_json(&mut ws).await.event, "stats");

        let bus = backend.event_bus("srv-ws").await.unwrap();
        // Admin-only events must be suppressed for wildcard "*"
        bus.publish(ServerEvent::InstallOutput("secret install".into()));
        bus.publish(ServerEvent::TransferLogs("secret transfer".into()));
        // Backup completed MUST include ":<uuid>"
        bus.publish(ServerEvent::BackupCompleted(BackupCompletedPayload {
            uuid: "bk-123".into(),
            is_successful: true,
            checksum: "abc".into(),
            checksum_type: "sha1".into(),
            file_size: 42,
        }));

        let ev = next_json(&mut ws).await;
        assert_eq!(ev.event, "backup completed:bk-123");
        assert!(ev.args[0].contains("\"uuid\":\"bk-123\""));
    }

    #[tokio::test]
    async fn global_flood_limiter_throttles_invalid_json_and_revoked_jwt_emits_jwt_error() {
        let (_dir, addr, backend, _state) = spawn_ws_server().await;
        let (mut ws, _) = connect_ws(addr, "srv-ws").await;

        // Send 15 invalid JSON frames rapidly -> 11th triggers "throttled": ["global"]
        for _ in 0..15 {
            ws.send(ClientMsg::Text("not-json".into())).await.unwrap();
        }
        let throttled = next_json(&mut ws).await;
        assert_eq!(throttled.event, "throttled");
        assert_eq!(throttled.args, vec!["global"]);

        // Wait for global bucket to refill, then auth and revoke user
        tokio::time::sleep(Duration::from_millis(250)).await;
        let jwt = make_ws_jwt("srv-ws", "usr-revoked", vec!["websocket.connect"]);
        ws.send(ClientMsg::Text(
            serde_json::to_string(&WsEventMessage::new("auth", vec![jwt]))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_json(&mut ws).await.event, "auth success");
        assert_eq!(next_json(&mut ws).await.event, "status");
        assert_eq!(next_json(&mut ws).await.event, "stats");

        // Wait for the drained global bucket to replenish 1 token before sending `set state`.
        tokio::time::sleep(Duration::from_millis(250)).await;

        // `set state` without permission must be silently ignored (no daemon error!)
        ws.send(ClientMsg::Text(
            serde_json::to_string(&WsEventMessage::new("set state", vec!["start".into()]))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Revoke user -> next server event must emit "jwt error" instead of silent drop
        tokio::time::sleep(Duration::from_secs(2)).await;
        deny_for_server("srv-ws", "usr-revoked");
        let bus = backend.event_bus("srv-ws").await.unwrap();
        bus.publish(ServerEvent::ConsoleOutput("hello".into()));
        let ev = next_json(&mut ws).await;
        assert_eq!(ev.event, "jwt error");
        assert!(ev.args[0].contains("denylist"));
    }

    #[tokio::test]
    async fn deleted_event_emits_null_and_closes_connection() {
        let (_dir, addr, backend, _state) = spawn_ws_server().await;
        let (mut ws, _) = connect_ws(addr, "srv-ws").await;
        let jwt = make_ws_jwt("srv-ws", "usr-del", vec!["websocket.connect"]);
        ws.send(ClientMsg::Text(
            serde_json::to_string(&WsEventMessage::new("auth", vec![jwt]))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_json(&mut ws).await.event, "auth success");
        assert_eq!(next_json(&mut ws).await.event, "status");
        assert_eq!(next_json(&mut ws).await.event, "stats");

        let bus = backend.event_bus("srv-ws").await.unwrap();
        bus.publish(ServerEvent::Deleted("srv-ws".into()));

        let ev = next_json(&mut ws).await;
        assert_eq!(ev.event, "deleted");
        assert_eq!(ev.args, vec!["null"]);

        // Connection closes right after deleted event
        let next = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap();
        assert!(matches!(next, None | Some(Ok(ClientMsg::Close(_)))));
    }

    #[tokio::test]
    async fn unknown_server_ws_route_returns_404_before_upgrade() {
        let (_dir, addr, _backend, _state) = spawn_ws_server().await;
        let res = reqwest::get(format!("http://{addr}/api/servers/does-not-exist/ws"))
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn cancel_all_disconnects_open_websockets() {
        let (_dir, addr, _backend, state) = spawn_ws_server().await;
        let (mut ws, _) = connect_ws(addr, "srv-ws").await;
        let jwt = make_ws_jwt("srv-ws", "usr-cancel", vec!["websocket.connect"]);
        ws.send(ClientMsg::Text(
            serde_json::to_string(&WsEventMessage::new("auth", vec![jwt]))
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_json(&mut ws).await.event, "auth success");
        assert_eq!(next_json(&mut ws).await.event, "status");
        assert_eq!(next_json(&mut ws).await.event, "stats");

        state.ws_registry.cancel_all("srv-ws");
        let next = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap();
        assert!(matches!(next, None | Some(Ok(ClientMsg::Close(_)))));
    }

    #[tokio::test]
    async fn blocked_set_state_start_does_not_block_console_reauth_or_kill() {
        let (_dir, addr, backend, _state) = spawn_ws_server().await;
        let (mut ws, _) = connect_ws(addr, "srv-ws").await;

        let message = |event: &str, arg: &str| {
            ClientMsg::Text(serde_json::json!({"event": event, "args": [arg]}).to_string().into())
        };
        let jwt = make_ws_jwt("srv-ws", "usr-25", vec![PERM_CONNECT, PERM_SEND_POWER_START]);
        ws.send(message("auth", &jwt)).await.unwrap();
        assert_eq!(next_json(&mut ws).await.event, "auth success");
        assert_eq!(next_json(&mut ws).await.event, "status");
        assert_eq!(next_json(&mut ws).await.event, "stats");

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        backend.set_start_hook(entered_tx, release_rx);
        ws.send(message("set state", "start")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("start did not reach power_action")
            .unwrap();

        let bus = backend.event_bus("srv-ws").await.unwrap();
        bus.publish(ServerEvent::ConsoleOutput("live output".into()));
        let console = next_json(&mut ws).await;
        assert_eq!(console.event, "console output");
        assert_eq!(console.args, vec!["live output"]);

        // Only the replacement token permits kill.
        let jwt = make_ws_jwt("srv-ws", "usr-25", vec![PERM_CONNECT, PERM_SEND_POWER_STOP]);
        ws.send(message("auth", &jwt)).await.unwrap();
        assert_eq!(next_json(&mut ws).await.event, "auth success");
        ws.send(message("set state", "kill")).await.unwrap();
        let kill_status = next_json(&mut ws).await;
        assert_eq!(kill_status.event, "status");
        assert_eq!(kill_status.args, vec!["offline"]);

        release_tx.send(()).unwrap();
        let start_status = next_json(&mut ws).await;
        assert_eq!(start_status.event, "status");
        assert_eq!(start_status.args, vec!["running"]);
    }
}
