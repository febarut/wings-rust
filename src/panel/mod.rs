//! Pterodactyl Panel HTTP client (equivalent to Go `remote/`).

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use futures_util::future::join_all;
use rand::Rng;
use regex::Regex;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::database::Activity;
use crate::system::{WingsError, VERSION};

pub const PROCESS_STOP_COMMAND: &str = "command";
pub const PROCESS_STOP_SIGNAL: &str = "signal";
pub const PROCESS_STOP_NATIVE_STOP: &str = "stop";

/// Maximum Panel HTTP response body size (16 MiB, matching Go `remote/http.go:maxResponseBodySize`).
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 << 20;

/// Maximum concurrent pagination requests in [`PanelClient::get_servers`] (matching Go `errgroup.SetLimit(8)`).
pub const MAX_CONCURRENT_SERVER_PAGES: usize = 8;

/// Returns whether a Panel API error represents a permanent content refusal
/// (`400 Bad Request`, `413 Payload Too Large`, or `422 Unprocessable Entity`),
/// matching Go `internal/cron/delivery.go:isRefused`.
pub fn is_refused_error(err: &WingsError) -> bool {
    matches!(err.panel_status_code(), Some(400 | 413 | 422))
}

mod base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(Vec::new()),
            Some(s) if s.is_empty() => Ok(Vec::new()),
            Some(s) => base64::engine::general_purpose::STANDARD
                .decode(s.as_bytes())
                .map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pagination {
    pub current_page: u32,
    pub from: Option<u32>,
    pub last_page: u32,
    pub per_page: u32,
    pub to: Option<u32>,
    pub total: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfigurationResponse {
    pub settings: Value,
    pub process_configuration: Option<ProcessConfiguration>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallationScript {
    pub container_image: String,
    pub entrypoint: String,
    pub script: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawServerData {
    pub uuid: String,
    pub settings: Value,
    pub process_configuration: Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SftpAuthRequestType {
    Password,
    PublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpAuthRequest {
    #[serde(rename = "type")]
    pub auth_type: SftpAuthRequestType,
    pub username: String,
    pub password: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "base64_bytes")]
    pub session_id: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "base64_bytes")]
    pub client_version: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SftpAuthResponse {
    pub server: String,
    pub user: String,
    pub permissions: Vec<String>,
}

/// Matches server console output lines against literal substrings or `regex:<pattern>`.
#[derive(Debug, Clone)]
pub struct OutputLineMatcher {
    raw: String,
    regex: Option<Regex>,
    literal: String,
}

impl OutputLineMatcher {
    pub fn new(raw: impl Into<String>) -> Self {
        let raw = raw.into();
        let mut literal = raw.clone();
        let mut compiled = None;
        if let Some(pattern) = raw.strip_prefix("regex:") {
            if !pattern.is_empty() {
                match Regex::new(pattern) {
                    Ok(re) => compiled = Some(re),
                    Err(err) => {
                        tracing::warn!(%err, %raw, "failed to compile output line regex, matching as literal text");
                        literal = pattern.to_string();
                    }
                }
            }
        }
        Self {
            raw,
            regex: compiled,
            literal,
        }
    }

    pub fn matches(&self, line: &str) -> bool {
        match &self.regex {
            Some(re) => re.is_match(line),
            None => line.contains(&self.literal),
        }
    }

    pub fn matches_bytes(&self, bytes: &[u8]) -> bool {
        let s = String::from_utf8_lossy(bytes);
        self.matches(&s)
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl<'de> Deserialize<'de> for OutputLineMatcher {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

impl Serialize for OutputLineMatcher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.raw)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessStopConfiguration {
    #[serde(rename = "type")]
    pub stop_type: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupConfiguration {
    pub done: Vec<OutputLineMatcher>,
    pub user_interaction: Vec<String>,
    pub strip_ansi: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessConfiguration {
    pub startup: StartupConfiguration,
    pub stop: ProcessStopConfiguration,
    pub configs: Vec<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupRemoteUploadResponse {
    pub parts: Vec<String>,
    pub part_size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupPart {
    pub etag: String,
    pub part_number: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupRequest {
    pub checksum: String,
    pub checksum_type: String,
    pub size: i64,
    pub successful: bool,
    pub parts: Vec<BackupPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallStatusRequest {
    pub successful: bool,
    pub reinstall: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RequestErrors {
    #[serde(default)]
    errors: Vec<RequestErrorItem>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RequestErrorItem {
    #[serde(default)]
    code: String,
    #[serde(default)]
    detail: String,
}

#[derive(Debug, Clone)]
struct Credentials {
    token_id: String,
    token: String,
}

/// HTTP client for communicating with the Pterodactyl Panel `/api/remote` endpoints.
#[derive(Clone)]
pub struct PanelClient {
    base_url: String,
    creds: Arc<RwLock<Credentials>>,
    http: reqwest::Client,
    max_retry_elapsed: Duration,
    cancel: CancellationToken,
}

impl PanelClient {
    pub fn new(
        base_url: impl Into<String>,
        token_id: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        Self::with_options(base_url, token_id, token, Duration::from_secs(15), false)
    }

    pub fn with_options(
        base_url: impl Into<String>,
        token_id: impl Into<String>,
        token: impl Into<String>,
        timeout: Duration,
        ignore_cert_errors: bool,
    ) -> Self {
        let raw_base = base_url.into();
        let trimmed = raw_base.trim_end_matches('/');
        let base_url = if trimmed.is_empty() {
            String::new()
        } else if trimmed.ends_with("/api/remote") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/api/remote")
        };

        let http = reqwest::Client::builder()
            .timeout(timeout)
            .danger_accept_invalid_certs(ignore_cert_errors)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            base_url,
            creds: Arc::new(RwLock::new(Credentials {
                token_id: token_id.into(),
                token: token.into(),
            })),
            http,
            max_retry_elapsed: Duration::from_secs(30),
            cancel: CancellationToken::new(),
        }
    }

    pub fn with_max_retry_elapsed(mut self, duration: Duration) -> Self {
        self.max_retry_elapsed = duration;
        self
    }

    pub fn with_cancel_token(mut self, token: CancellationToken) -> Self {
        self.cancel = token;
        self
    }

    pub fn set_credentials(&self, token_id: impl Into<String>, token: impl Into<String>) {
        if let Ok(mut guard) = self.creds.write() {
            guard.token_id = token_id.into();
            guard.token = token.into();
        }
    }

    fn credentials(&self) -> (String, String) {
        self.creds
            .read()
            .map(|g| (g.token_id.clone(), g.token.clone()))
            .unwrap_or_default()
    }

    pub fn auth_header(&self) -> String {
        let (id, tok) = self.credentials();
        format!("Bearer {id}.{tok}")
    }

    pub fn endpoint(&self, path: &str) -> Result<String, WingsError> {
        let base = self.base_url.trim_end_matches('/');
        if base.is_empty() {
            return Err(WingsError::Panel("panel remote URL is empty".to_string()));
        }
        let trimmed_path = path.trim_start_matches('/');
        let rel = if base.ends_with("/api/remote") {
            trimmed_path
                .strip_prefix("api/remote/")
                .unwrap_or(trimmed_path)
        } else {
            trimmed_path
        };
        Ok(format!("{base}/{rel}"))
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.http
    }

    async fn request_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        body: Option<&Value>,
    ) -> Result<T, WingsError> {
        let bytes = self.request_raw(method, path, query, body).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| WingsError::Panel(format!("failed to decode panel response: {e}")))
    }

    async fn request_empty(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(), WingsError> {
        let _ = self.request_raw(method, path, None, body).await?;
        Ok(())
    }

    async fn read_bounded_body(mut resp: reqwest::Response) -> Result<Vec<u8>, WingsError> {
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_RESPONSE_BODY_BYTES {
                return Err(WingsError::Panel(
                    "remote: response body exceeds maximum allowed size".to_string(),
                ));
            }
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| WingsError::Panel(format!("failed reading panel response body: {e}")))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                return Err(WingsError::Panel(
                    "remote: response body exceeds maximum allowed size".to_string(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    fn jittered_backoff(current: Duration) -> Duration {
        let secs = current.as_secs_f64();
        let delta = secs * 0.5; // cenkalti/backoff DefaultRandomizationFactor = 0.5
        let min_s = (secs - delta).max(0.0);
        let max_s = secs + delta;
        let jittered = if max_s > min_s {
            rand::thread_rng().gen_range(min_s..=max_s)
        } else {
            secs
        };
        Duration::from_secs_f64(jittered)
    }

    async fn request_raw(
        &self,
        method: Method,
        path: &str,
        query: Option<&[(&str, String)]>,
        body: Option<&Value>,
    ) -> Result<Vec<u8>, WingsError> {
        let url = self.endpoint(path)?;
        let start = Instant::now();
        let mut current_interval = Duration::from_millis(500);
        let max_interval = Duration::from_secs(12);

        loop {
            if self.cancel.is_cancelled() {
                return Err(WingsError::Panel("panel request cancelled".to_string()));
            }

            let (token_id, token) = self.credentials();
            let user_agent = format!("Pterodactyl Wings/v{VERSION} (id:{token_id})");
            tracing::debug!(
                method = %method,
                endpoint = %url,
                user_agent = %user_agent,
                accept = "application/vnd.pterodactyl.v1+json",
                authorization = "(redacted)",
                "making request to external HTTP endpoint"
            );

            let mut req = self
                .http
                .request(method.clone(), &url)
                .header(USER_AGENT, user_agent)
                .header(ACCEPT, "application/vnd.pterodactyl.v1+json")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {token_id}.{token}"));

            if let Some(q) = query {
                req = req.query(q);
            }
            if let Some(b) = body {
                req = req.json(b);
            }

            let send_res = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    return Err(WingsError::Panel("panel request cancelled".to_string()));
                }
                res = req.send() => res,
            };

            match send_res {
                Ok(resp) => {
                    let status = resp.status();
                    let bytes = Self::read_bounded_body(resp).await?;

                    if status.is_success() {
                        return Ok(bytes);
                    }

                    let parsed = serde_json::from_slice::<RequestErrors>(&bytes).unwrap_or_default();
                    let first = parsed.errors.into_iter().next();
                    let (code, detail) = match first {
                        Some(item) => (
                            if item.code.is_empty() {
                                "_MissingResponseCode".to_string()
                            } else {
                                item.code
                            },
                            if item.detail.is_empty() {
                                "No error response returned from API endpoint.".to_string()
                            } else {
                                item.detail
                            },
                        ),
                        None => (
                            "_MissingResponseCode".to_string(),
                            "No error response returned from API endpoint.".to_string(),
                        ),
                    };

                    let err = WingsError::PanelRequest {
                        status: status.as_u16(),
                        code,
                        detail,
                    };

                    // Do not retry 4xx client errors.
                    if status.is_client_error() {
                        return Err(err);
                    }

                    if start.elapsed() >= self.max_retry_elapsed {
                        return Err(err);
                    }
                }
                Err(e) => {
                    if start.elapsed() >= self.max_retry_elapsed {
                        return Err(WingsError::Panel(format!("panel request failed: {e}")));
                    }
                }
            }

            let sleep_for = Self::jittered_backoff(current_interval);
            let next_secs = (current_interval.as_secs_f64() * 1.5).min(max_interval.as_secs_f64());
            current_interval = Duration::from_secs_f64(next_secs);

            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    return Err(WingsError::Panel("panel request cancelled".to_string()));
                }
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    }

    /// Fetch all servers assigned to this node across all pages (at most 8 concurrent page requests).
    pub async fn get_servers(&self, per_page: usize) -> Result<Vec<RawServerData>, WingsError> {
        #[derive(Deserialize)]
        struct PagedServers {
            data: Vec<RawServerData>,
            meta: Pagination,
        }

        let first: PagedServers = self
            .request_json(
                Method::GET,
                "/servers",
                Some(&[
                    ("page", "0".to_string()),
                    ("per_page", per_page.to_string()),
                ]),
                None,
            )
            .await?;

        let mut servers = first.data;
        if first.meta.last_page > 1 {
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SERVER_PAGES));
            let pages: Vec<u32> = ((first.meta.current_page + 1)..=first.meta.last_page).collect();
            let futures = pages.into_iter().map(|page| {
                let sem = Arc::clone(&sem);
                async move {
                    let _permit = sem
                        .acquire_owned()
                        .await
                        .map_err(|e| WingsError::Panel(format!("pagination semaphore closed: {e}")))?;
                    self.request_json::<PagedServers>(
                        Method::GET,
                        "/servers",
                        Some(&[
                            ("page", page.to_string()),
                            ("per_page", per_page.to_string()),
                        ]),
                        None,
                    )
                    .await
                }
            });
            for res in join_all(futures).await {
                servers.extend(res?.data);
            }
        }
        Ok(servers)
    }

    pub async fn reset_servers_state(&self) -> Result<(), WingsError> {
        self.request_empty(Method::POST, "/servers/reset", None)
            .await
    }

    pub async fn get_server_configuration(
        &self,
        uuid: &str,
    ) -> Result<ServerConfigurationResponse, WingsError> {
        self.request_json(Method::GET, &format!("/servers/{uuid}"), None, None)
            .await
    }

    pub async fn get_installation_script(
        &self,
        uuid: &str,
    ) -> Result<InstallationScript, WingsError> {
        self.request_json(Method::GET, &format!("/servers/{uuid}/install"), None, None)
            .await
    }

    pub async fn set_installation_status(
        &self,
        uuid: &str,
        data: &InstallStatusRequest,
    ) -> Result<(), WingsError> {
        let body = serde_json::to_value(data)
            .map_err(|e| WingsError::Panel(format!("failed to serialize install status: {e}")))?;
        self.request_empty(
            Method::POST,
            &format!("/servers/{uuid}/install"),
            Some(&body),
        )
        .await
    }

    pub async fn set_archive_status(
        &self,
        uuid: &str,
        successful: bool,
    ) -> Result<(), WingsError> {
        self.request_empty(
            Method::POST,
            &format!("/servers/{uuid}/archive"),
            Some(&json!({ "successful": successful })),
        )
        .await
    }

    pub async fn set_transfer_status(
        &self,
        uuid: &str,
        successful: bool,
    ) -> Result<(), WingsError> {
        let state = if successful { "success" } else { "failure" };
        self.request_empty(
            Method::POST,
            &format!("/servers/{uuid}/transfer/{state}"),
            None,
        )
        .await
    }

    pub async fn validate_sftp_credentials(
        &self,
        request: &SftpAuthRequest,
    ) -> Result<SftpAuthResponse, WingsError> {
        let body = serde_json::to_value(request)
            .map_err(|e| WingsError::Panel(format!("failed to serialize sftp auth: {e}")))?;
        match self
            .request_json::<SftpAuthResponse>(Method::POST, "/sftp/auth", None, Some(&body))
            .await
        {
            Ok(resp) => Ok(resp),
            Err(WingsError::PanelRequest { status, .. })
                if (StatusCode::BAD_REQUEST.as_u16()..StatusCode::INTERNAL_SERVER_ERROR.as_u16())
                    .contains(&status) =>
            {
                Err(WingsError::Unauthorized)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn get_backup_remote_upload_urls(
        &self,
        backup: &str,
        size: i64,
    ) -> Result<BackupRemoteUploadResponse, WingsError> {
        self.request_json(
            Method::GET,
            &format!("/backups/{backup}"),
            Some(&[("size", size.to_string())]),
            None,
        )
        .await
    }

    pub async fn set_backup_status(
        &self,
        backup: &str,
        data: &BackupRequest,
    ) -> Result<(), WingsError> {
        let body = serde_json::to_value(data)
            .map_err(|e| WingsError::Panel(format!("failed to serialize backup status: {e}")))?;
        self.request_empty(Method::POST, &format!("/backups/{backup}"), Some(&body))
            .await
    }

    pub async fn send_restoration_status(
        &self,
        backup: &str,
        successful: bool,
    ) -> Result<(), WingsError> {
        self.request_empty(
            Method::POST,
            &format!("/backups/{backup}/restore"),
            Some(&json!({ "successful": successful })),
        )
        .await
    }

    pub async fn send_activity_logs(&self, activity: &[Activity]) -> Result<(), WingsError> {
        self.request_empty(
            Method::POST,
            "/activity",
            Some(&json!({ "data": activity })),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State,
        http::{HeaderMap, StatusCode as AxumStatus},
        routing::{get, post},
        Json, Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn output_line_matcher_literal_and_regex() {
        let lit = OutputLineMatcher::new("Done (1.234s)! For help, type \"help\"");
        assert!(lit.matches("[Server thread/INFO]: Done (1.234s)! For help, type \"help\""));
        assert!(!lit.matches("Starting minecraft server"));

        let re = OutputLineMatcher::new(r"regex:Done \([0-9.]+s\)!");
        assert!(re.matches("Done (2.5s)!"));
        assert!(!re.matches("Done (abc)!"));

        // Invalid regex falls back to literal text match
        let bad = OutputLineMatcher::new("regex:[unclosed");
        assert!(bad.matches("[unclosed"));
    }

    #[test]
    fn endpoint_normalization() {
        let client = PanelClient::new("https://panel.example.com/", "tid", "tok");
        assert_eq!(client.auth_header(), "Bearer tid.tok");
        assert_eq!(
            client.endpoint("/servers").unwrap(),
            "https://panel.example.com/api/remote/servers"
        );
    }

    #[tokio::test]
    async fn panel_client_fetches_server_config_and_handles_401_without_retry() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/api/remote/servers/{uuid}",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert_eq!(auth, "Bearer id1.secret1");
                    Json(json!({
                        "settings": { "uuid": "srv-1" },
                        "process_configuration": {
                            "startup": {
                                "done": ["Done!"],
                                "user_interaction": [],
                                "strip_ansi": true
                            },
                            "stop": { "type": "command", "value": "stop" },
                            "configs": []
                        }
                    }))
                }),
            )
            .route(
                "/api/remote/sftp/auth",
                post({
                    let attempts = attempts.clone();
                    move |State(_): State<()>| {
                        let attempts = attempts.clone();
                        async move {
                            attempts.fetch_add(1, Ordering::SeqCst);
                            (
                                AxumStatus::UNAUTHORIZED,
                                Json(json!({
                                    "errors": [{
                                        "code": "HttpException",
                                        "detail": "Invalid credentials"
                                    }]
                                })),
                            )
                        }
                    }
                }),
            )
            .with_state(());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = PanelClient::new(format!("http://{addr}"), "id1", "secret1");
        let cfg = client
            .get_server_configuration("srv-1")
            .await
            .expect("server config");
        assert_eq!(cfg.settings["uuid"], "srv-1");
        let proc_cfg = cfg.process_configuration.expect("process config");
        assert!(proc_cfg.startup.done[0].matches("Server Done!"));

        let auth_res = client
            .validate_sftp_credentials(&SftpAuthRequest {
                auth_type: SftpAuthRequestType::Password,
                username: "user".to_string(),
                password: "bad".to_string(),
                ip: "127.0.0.1".to_string(),
                session_id: vec![],
                client_version: vec![],
            })
            .await;
        assert!(matches!(auth_res, Err(WingsError::Unauthorized)));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn sftp_auth_request_serializes_bytes_as_base64_strings() {
        let req = SftpAuthRequest {
            auth_type: SftpAuthRequestType::Password,
            username: "user.abcd".to_string(),
            password: "pw".to_string(),
            ip: "127.0.0.1".to_string(),
            session_id: b"sess-123".to_vec(),
            client_version: b"SSH-2.0-OpenSSH".to_vec(),
        };
        let val = serde_json::to_value(&req).expect("serialize");
        assert_eq!(
            val["session_id"],
            base64::engine::general_purpose::STANDARD.encode(b"sess-123")
        );
        assert_eq!(
            val["client_version"],
            base64::engine::general_purpose::STANDARD.encode(b"SSH-2.0-OpenSSH")
        );
        let roundtrip: SftpAuthRequest = serde_json::from_value(val).expect("deserialize");
        assert_eq!(roundtrip.session_id, b"sess-123");
        assert_eq!(roundtrip.client_version, b"SSH-2.0-OpenSSH");

        // Empty slices are omitted
        let empty = SftpAuthRequest {
            session_id: vec![],
            client_version: vec![],
            ..req
        };
        let empty_val = serde_json::to_value(&empty).expect("serialize empty");
        assert!(empty_val.get("session_id").is_none());
        assert!(empty_val.get("client_version").is_none());
    }

    #[test]
    fn refused_error_detection_matches_400_413_422() {
        for status in [400u16, 413, 422] {
            let err = WingsError::PanelRequest {
                status,
                code: "ValidationException".into(),
                detail: "bad".into(),
            };
            assert!(is_refused_error(&err));
        }
        for status in [401u16, 403, 404, 429, 500, 502] {
            let err = WingsError::PanelRequest {
                status,
                code: "Err".into(),
                detail: "err".into(),
            };
            assert!(!is_refused_error(&err));
        }
    }

    #[tokio::test]
    async fn panel_client_enforces_response_size_cap_and_fallback_error_detail() {
        let app = Router::new()
            .route(
                "/api/remote/servers/huge",
                get(|| async { vec![b'x'; MAX_RESPONSE_BODY_BYTES + 128] }),
            )
            .route(
                "/api/remote/activity",
                post(|| async { (AxumStatus::UNPROCESSABLE_ENTITY, "") }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = PanelClient::new(format!("http://{addr}"), "id", "tok");
        let huge_err = client.get_server_configuration("huge").await.unwrap_err();
        assert!(
            huge_err.to_string().contains("exceeds maximum allowed size"),
            "unexpected error: {huge_err}"
        );

        let act_err = client.send_activity_logs(&[]).await.unwrap_err();
        assert!(is_refused_error(&act_err));
        assert!(
            act_err
                .to_string()
                .contains("No error response returned from API endpoint."),
            "unexpected detail: {act_err}"
        );

        // Cancelled token aborts immediately
        let cancel = CancellationToken::new();
        cancel.cancel();
        let cancelled_client = client.with_cancel_token(cancel);
        let cancel_err = cancelled_client.reset_servers_state().await.unwrap_err();
        assert!(cancel_err.to_string().contains("cancelled"));
    }
}
