//! SFTP username validation and Panel authentication provider.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::panel::{
    PanelClient, SftpAuthRequest as PanelSftpAuthRequest,
    SftpAuthRequestType as PanelSftpAuthRequestType,
};
use crate::system::WingsError;

pub const MAX_USERNAME_LEN: usize = 256;
pub const MAX_LOGGED_USERNAME_LEN: usize = 64;

/// Truncates a string to at most `max_len` bytes on a UTF-8 char boundary, matching Go `truncateLogValue`.
pub fn truncate_log_value(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_string();
    }
    let mut n = max_len;
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    format!("{}...", &s[..n])
}

#[derive(Debug, Error)]
pub enum SftpAuthError {
    #[error("invalid SFTP username format")]
    InvalidUsername,
    #[error("authentication failed")]
    Unauthorized,
    #[error("panel communication error: {0}")]
    Panel(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpAuthType {
    Password,
    PublicKey,
}

impl From<SftpAuthType> for PanelSftpAuthRequestType {
    fn from(value: SftpAuthType) -> Self {
        match value {
            SftpAuthType::Password => PanelSftpAuthRequestType::Password,
            SftpAuthType::PublicKey => PanelSftpAuthRequestType::PublicKey,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpAuthRequest {
    #[serde(rename = "type")]
    pub auth_type: SftpAuthType,
    pub username: String,
    pub password: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_id: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_version: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SftpAuthResponse {
    pub server: String,
    pub user: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSftpUser {
    pub user_uuid: String,
    pub server_uuid: String,
    pub server_root: PathBuf,
    pub permissions: Vec<String>,
    pub denylist: Vec<String>,
}

fn username_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(.+)\.([a-z0-9]{8})$").expect("valid SFTP username regex"))
}

/// Validates that an SFTP username matches `<username>.<8-char-server-id>` and is within length bounds.
pub fn is_valid_sftp_username(username: &str) -> bool {
    if username.is_empty() || username.len() > MAX_USERNAME_LEN {
        return false;
    }
    username_regex().is_match(username)
}

#[async_trait]
pub trait SftpAuthProvider: Send + Sync {
    async fn authenticate(&self, req: SftpAuthRequest) -> Result<AuthenticatedSftpUser, SftpAuthError>;
}

/// Authenticates SFTP users against the Pterodactyl Panel remote SFTP endpoint via `PanelClient`.
pub struct PanelSftpAuthProvider {
    panel: PanelClient,
    data_root: PathBuf,
}

impl PanelSftpAuthProvider {
    pub fn new(panel: PanelClient, data_root: PathBuf) -> Self {
        Self { panel, data_root }
    }
}

#[async_trait]
impl SftpAuthProvider for PanelSftpAuthProvider {
    async fn authenticate(&self, req: SftpAuthRequest) -> Result<AuthenticatedSftpUser, SftpAuthError> {
        let logged_user = truncate_log_value(&req.username, MAX_LOGGED_USERNAME_LEN);
        tracing::debug!(
            subsystem = "sftp",
            method = ?req.auth_type,
            username = %logged_user,
            ip = %req.ip,
            "validating credentials for SFTP connection"
        );

        if !is_valid_sftp_username(&req.username) {
            tracing::warn!(
                subsystem = "sftp",
                method = ?req.auth_type,
                username = %logged_user,
                ip = %req.ip,
                "failed to validate user credentials (invalid format)"
            );
            return Err(SftpAuthError::InvalidUsername);
        }

        let panel_req = PanelSftpAuthRequest {
            auth_type: req.auth_type.into(),
            username: req.username,
            password: req.password,
            ip: req.ip.clone(),
            session_id: req.session_id,
            client_version: req.client_version,
        };

        let body = match self.panel.validate_sftp_credentials(&panel_req).await {
            Ok(resp) => resp,
            Err(WingsError::Unauthorized) => {
                tracing::warn!(
                    subsystem = "sftp",
                    method = ?req.auth_type,
                    username = %logged_user,
                    ip = %req.ip,
                    "failed to validate user credentials (invalid username or password)"
                );
                return Err(SftpAuthError::Unauthorized);
            }
            Err(err) => {
                tracing::error!(
                    subsystem = "sftp",
                    method = ?req.auth_type,
                    username = %logged_user,
                    ip = %req.ip,
                    error = %err,
                    "encountered an error while trying to validate user credentials"
                );
                return Err(SftpAuthError::Panel(err.to_string()));
            }
        };

        tracing::debug!(
            subsystem = "sftp",
            method = ?req.auth_type,
            username = %logged_user,
            ip = %req.ip,
            server = %body.server,
            "credentials validated and matched to server instance"
        );

        Ok(AuthenticatedSftpUser {
            user_uuid: body.user,
            server_uuid: body.server.clone(),
            server_root: self.data_root.join(&body.server),
            permissions: body.permissions,
            denylist: Vec::new(),
        })
    }
}

/// In-memory SFTP auth provider for testing.
#[derive(Default)]
pub struct StaticSftpAuthProvider {
    users: RwLock<HashMap<(String, String), AuthenticatedSftpUser>>,
}

impl StaticSftpAuthProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_user(&self, username: &str, password: &str, user: AuthenticatedSftpUser) {
        self.users
            .write()
            .unwrap()
            .insert((username.to_string(), password.to_string()), user);
    }
}

#[async_trait]
impl SftpAuthProvider for StaticSftpAuthProvider {
    async fn authenticate(&self, req: SftpAuthRequest) -> Result<AuthenticatedSftpUser, SftpAuthError> {
        if !is_valid_sftp_username(&req.username) {
            return Err(SftpAuthError::InvalidUsername);
        }
        self.users
            .read()
            .unwrap()
            .get(&(req.username, req.password))
            .cloned()
            .ok_or(SftpAuthError::Unauthorized)
    }
}
