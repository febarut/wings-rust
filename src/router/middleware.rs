//! Axum HTTP middleware for request IDs, CORS, Bearer authentication, and server lookup.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use regex::Regex;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use uuid::Uuid;

use super::state::RouterState;

pub static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
pub const UNAUTHENTICATED_TIMEOUT: Duration = Duration::from_secs(30);

/// Constant-time byte slice comparison via `subtle::ConstantTimeEq` to prevent
/// timing attacks on daemon token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Request extension tracking the unauthenticated request deadline (30s).
/// Calling `clear()` (via `clear_deadlines`) lifts the deadline once a request
/// has authenticated, matching Go `middleware.ClearDeadlines`.
#[derive(Clone)]
pub struct UnauthenticatedDeadline {
    cleared: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl UnauthenticatedDeadline {
    pub fn new() -> Self {
        Self {
            cleared: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn clear(&self) {
        if !self.cleared.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub fn is_cleared(&self) -> bool {
        self.cleared.load(Ordering::Acquire)
    }
}

impl Default for UnauthenticatedDeadline {
    fn default() -> Self {
        Self::new()
    }
}

/// Lifts the unauthenticated request deadline on the current request, if present.
pub fn clear_deadlines(extensions: &Extensions) {
    if let Some(deadline) = extensions.get::<UnauthenticatedDeadline>() {
        deadline.clear();
    }
}

/// Enforces the 30-second unauthenticated request timeout until `clear_deadlines` is called.
pub async fn limit_unauthenticated(req: Request<Body>, next: Next) -> Response {
    limit_unauthenticated_with_timeout(req, next, UNAUTHENTICATED_TIMEOUT).await
}

pub async fn limit_unauthenticated_with_timeout(
    mut req: Request<Body>,
    next: Next,
    timeout: Duration,
) -> Response {
    let deadline = UnauthenticatedDeadline::new();
    req.extensions_mut().insert(deadline.clone());

    let fut = next.run(req);
    tokio::pin!(fut);
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);

    let cleared = deadline.notify.notified();
    tokio::pin!(cleared);

    tokio::select! {
        res = &mut fut => res,
        _ = &mut cleared => fut.await,
        _ = &mut sleep, if !deadline.is_cleared() => {
            (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({ "error": "Request timed out before authentication." })),
            )
                .into_response()
        }
    }
}

/// Redacts `token=...` query parameters in request paths/URIs matching Go `router/router.go:19,95`.
pub fn redact_token_query(path_and_query: &str) -> String {
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let re = TOKEN_RE.get_or_init(|| {
        Regex::new(r"([?&]token=)([^&]+)($|&)").expect("valid token redaction regex")
    });
    re.replace_all(path_and_query, "${1}***${3}").into_owned()
}

fn ip_matches_trusted(ip: IpAddr, trusted_proxies: &[String]) -> bool {
    let canonical = ip.to_canonical();
    trusted_proxies.iter().any(|raw| {
        let entry = raw.trim();
        if entry.is_empty() {
            return false;
        }
        if entry == "*" {
            return true;
        }
        if let Ok(addr) = entry.parse::<IpAddr>() {
            return addr.to_canonical() == canonical;
        }
        if let Ok(net) = entry.parse::<ipnet::IpNet>() {
            return net.contains(&canonical);
        }
        false
    })
}

/// Extracts the effective client IP honoring `api.trusted_proxies` (matching Gin `ClientIP`).
/// Proxy forwarding headers (`X-Forwarded-For`, `X-Real-IP`) are only consulted when the
/// direct peer address matches an entry in `trusted_proxies`.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[String],
) -> String {
    let peer_ip = peer_addr.map(|a| a.ip().to_canonical());
    let Some(peer) = peer_ip else {
        if !trusted_proxies.is_empty() {
            if let Some(forwarded) = extract_forwarded_ip(headers, trusted_proxies) {
                return forwarded.to_string();
            }
        }
        return "127.0.0.1".to_string();
    };

    if trusted_proxies.is_empty() || !ip_matches_trusted(peer, trusted_proxies) {
        return peer.to_string();
    }

    extract_forwarded_ip(headers, trusted_proxies)
        .unwrap_or(peer)
        .to_string()
}

fn extract_forwarded_ip(headers: &HeaderMap, trusted_proxies: &[String]) -> Option<IpAddr> {
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        let mut last_valid = None;
        for part in xff.rsplit(',') {
            let trimmed = part.trim();
            let ip = trimmed
                .parse::<IpAddr>()
                .or_else(|_| trimmed.parse::<SocketAddr>().map(|s| s.ip()))
                .ok()?
                .to_canonical();
            last_valid = Some(ip);
            if !ip_matches_trusted(ip, trusted_proxies) {
                return Some(ip);
            }
        }
        if let Some(ip) = last_valid {
            return Some(ip);
        }
    }

    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if let Ok(ip) = trimmed
            .parse::<IpAddr>()
            .or_else(|_| trimmed.parse::<SocketAddr>().map(|s| s.ip()))
        {
            return Some(ip.to_canonical());
        }
    }

    None
}

/// Logs incoming HTTP requests at `DEBUG` level with query `token` parameters redacted,
/// matching Go `router/router.go:89-98`.
pub async fn log_requests(
    State(state): State<RouterState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| req.uri().path().to_owned());
    let redacted = redact_token_query(&path_and_query);
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_default();
    let peer_addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let trusted_proxies = state
        .config
        .try_read()
        .map(|c| c.api.trusted_proxies.clone())
        .unwrap_or_default();
    let client_ip = extract_client_ip(req.headers(), peer_addr, &trusted_proxies);

    let res = next.run(req).await;
    let latency_ms = start.elapsed().as_millis();
    tracing::debug!(
        client_ip = %client_ip,
        status = res.status().as_u16(),
        latency_ms = %latency_ms,
        request_id = %request_id,
        "{method} {redacted}"
    );
    res
}

#[derive(Clone)]
pub struct RequestId(pub String);

/// Attaches a unique `X-Request-Id` header to every request/response.
pub async fn attach_request_id(mut req: Request<Body>, next: Next) -> Response {
    let id = Uuid::new_v4().to_string();
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut res = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&id) {
        res.headers_mut().insert(X_REQUEST_ID.clone(), val);
    }
    res
}

/// Sets CORS / Access-Control headers matching Wings' `SetAccessControlHeaders`.
pub async fn set_access_control_headers(
    State(state): State<RouterState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let origin_header = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let is_options = req.method() == Method::OPTIONS;

    let panel_location = state.panel_location();
    let allowed_origins = state.allowed_origins();
    let allow_private = state.allow_cors_private_network();

    let origin = origin_header.as_deref().unwrap_or("");
    let mut allow_origin = panel_location.clone();
    if origin != panel_location {
        for o in &allowed_origins {
            if o == "*" || o == origin {
                allow_origin = o.clone();
                break;
            }
        }
    }

    let mut res = if is_options {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let headers = res.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&allow_origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PATCH, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Accept, Accept-Encoding, Authorization, Cache-Control, Content-Type, Content-Length, Origin, X-Real-IP, X-CSRF-Token",
        ),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("7200"),
    );
    if allow_private {
        headers.insert(
            HeaderName::from_static("access-control-allow-private-network"),
            HeaderValue::from_static("true"),
        );
    }

    res
}

/// Validates the `Authorization: Bearer <token>` header against the daemon token.
pub async fn require_authorization(
    State(state): State<RouterState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let Some(raw) = auth_header else {
        return unauthorized_response();
    };

    let mut parts = raw.splitn(2, ' ');
    let scheme = parts.next().unwrap_or("");
    let Some(token) = parts.next() else {
        return unauthorized_response();
    };
    if scheme != "Bearer" {
        return unauthorized_response();
    }

    let expected = state.daemon_token();
    if expected.is_empty() || !constant_time_eq(token.as_bytes(), expected.as_bytes()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "You are not authorized to access this endpoint." })),
        )
            .into_response();
    }

    clear_deadlines(req.extensions());
    next.run(req).await
}

fn unauthorized_response() -> Response {
    let mut res = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "The required authorization heads were not present in the request." })),
    )
        .into_response();
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    res
}

/// Ensures `:server` path parameter refers to an existing server; returns 404 otherwise.
pub async fn server_exists(
    State(state): State<RouterState>,
    Path(params): Path<HashMap<String, String>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let server_id = params.get("server").map(String::as_str).unwrap_or("");
    if server_id.is_empty() || !state.backend.server_exists(server_id).await {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "The requested resource does not exist on this instance." })),
        )
            .into_response();
    }
    next.run(req).await
}

/// Rejects remote download requests if disabled in configuration.
pub async fn remote_download_enabled(
    State(state): State<RouterState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if state.disable_remote_download() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "This functionality is not currently enabled on this instance." })),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use tower::ServiceExt;

    use crate::config::Configuration;
    use crate::router::state::InMemoryServerBackend;

    #[test]
    fn constant_time_eq_compares_accurately() {
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret", b"secret-123"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn redacts_token_query_parameters() {
        assert_eq!(
            redact_token_query("/download/file?token=abc.def.ghi"),
            "/download/file?token=***"
        );
        assert_eq!(
            redact_token_query("/upload/file?directory=/&token=secret123&foo=bar"),
            "/upload/file?directory=/&token=***&foo=bar"
        );
        assert_eq!(
            redact_token_query("/api/system?v=2"),
            "/api/system?v=2"
        );
    }

    #[test]
    fn extract_client_ip_respects_trusted_proxies() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 10.0.0.5"));
        let peer: SocketAddr = "10.0.0.1:54321".parse().unwrap();

        // Untrusted peer: ignore XFF
        assert_eq!(extract_client_ip(&headers, Some(peer), &[]), "10.0.0.1");
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &["192.168.0.0/16".into()]),
            "10.0.0.1"
        );

        // Trusted proxy CIDR: skips 10.0.0.5 (trusted) and returns 1.2.3.4
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &["10.0.0.0/8".into()]),
            "1.2.3.4"
        );

        // Only 10.0.0.1 trusted: stops at 10.0.0.5
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &["10.0.0.1".into()]),
            "10.0.0.5"
        );

        // X-Real-IP fallback when trusted
        let mut real_headers = HeaderMap::new();
        real_headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            extract_client_ip(&real_headers, Some(peer), &["10.0.0.0/8".into()]),
            "203.0.113.9"
        );
    }

    #[tokio::test]
    async fn empty_bearer_token_returns_403_not_401() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.token = "secret".into();
        let backend = Arc::new(InMemoryServerBackend::new(
            dir.path().join("vol"),
            dir.path().join("bak"),
        ));
        let state = RouterState::new(cfg, backend);
        let app = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                require_authorization,
            ))
            .with_state(state);

        // "Bearer " has 2 parts ("Bearer", "") -> 403 matching Go
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ok")
                    .header(header::AUTHORIZATION, "Bearer ")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // "Bearer" without space -> 401
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/ok")
                    .header(header::AUTHORIZATION, "Bearer")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cors_wildcard_applies_even_when_origin_header_absent() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = Configuration::default();
        cfg.remote = "https://panel.example.com".into();
        cfg.allowed_origins = vec!["*".into()];
        let backend = Arc::new(InMemoryServerBackend::new(
            dir.path().join("vol"),
            dir.path().join("bak"),
        ));
        let state = RouterState::new(cfg, backend);
        let app = Router::new()
            .route("/ping", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                set_access_control_headers,
            ))
            .with_state(state);

        let res = app
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            res.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
    }

    #[tokio::test]
    async fn unauthenticated_deadline_aborts_slow_requests_unless_cleared() {
        let app = Router::new()
            .route(
                "/slow-unauth",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    StatusCode::OK
                }),
            )
            .route(
                "/slow-auth",
                get(|req: Request<Body>| async move {
                    clear_deadlines(req.extensions());
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    StatusCode::OK
                }),
            )
            .layer(axum::middleware::from_fn(|req, next| {
                limit_unauthenticated_with_timeout(req, next, Duration::from_millis(40))
            }));

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/slow-unauth")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/slow-auth")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
