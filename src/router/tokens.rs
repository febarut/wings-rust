//! JWT token parsing, one-time token store, and revocation denylists.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use parking_lot_or_std::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod parking_lot_or_std {
    pub use std::sync::Mutex;
}

const TOKEN_MIN_TTL: Duration = Duration::from_secs(60 * 60);
const TOKEN_EXPIRY_SKEW: Duration = Duration::from_secs(60);
const DENYLIST_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const DENYLIST_SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Error)]
pub enum TokenError {
    #[error("invalid or expired jwt: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
    #[error("token has been denylisted")]
    Denylisted,
    #[error("token missing required scope")]
    MissingScope,
    #[error("token has already been used")]
    AlreadyUsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtScope {
    Websocket,
    FileUpload,
    FileDownload,
    BackupDownload,
    ServerTransfer,
}

impl JwtScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Websocket => "websocket",
            Self::FileUpload => "file-upload",
            Self::FileDownload => "file-download",
            Self::BackupDownload => "backup-download",
            Self::ServerTransfer => "transfer",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopedClaims {
    #[serde(default)]
    pub scope: String,
}

impl ScopedClaims {
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope.split(' ').filter(|s| !s.is_empty())
    }

    pub fn has_scope(&self, scope: JwtScope) -> bool {
        let target = scope.as_str();
        self.scopes().any(|s| s == target)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebsocketPayload {
    #[serde(default)]
    pub jti: String,
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub user_uuid: String,
    #[serde(default)]
    pub server_uuid: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

impl WebsocketPayload {
    pub fn has_scope(&self, scope: JwtScope) -> bool {
        ScopedClaims {
            scope: self.scope.clone(),
        }
        .has_scope(scope)
    }

    /// Checks whether the token grants `perm` and is not denylisted.
    /// Wildcard `"*"` never grants permissions starting with `"admin"` (matching Go `WebsocketPayload.HasPermission`).
    pub fn has_permission(&self, perm: &str) -> bool {
        self.has_permission_unchecked(perm) && !self.is_denylisted()
    }

    /// Checks whether the token's permission list matches `perm` (excluding `"admin*"` from `"*"`),
    /// without re-checking the revocation denylist.
    pub fn has_permission_unchecked(&self, perm: &str) -> bool {
        self.permissions
            .iter()
            .any(|p| p == perm || (!perm.starts_with("admin") && p == "*"))
    }

    /// Explicitly checks both permission match (excluding `"admin*"` from `"*"`) and revocation status.
    pub fn has_permission_checked(&self, perm: &str) -> bool {
        self.has_permission(perm)
    }

    pub fn is_denylisted(&self) -> bool {
        is_denylisted(
            &self.jti,
            self.iat,
            &self.server_uuid,
            &self.user_uuid,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilePayload {
    #[serde(default)]
    pub jti: String,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub server_uuid: String,
    #[serde(default)]
    pub user_uuid: String,
    #[serde(default)]
    pub unique_id: String,
}

impl FilePayload {
    pub fn has_scope(&self, scope: JwtScope) -> bool {
        ScopedClaims {
            scope: self.scope.clone(),
        }
        .has_scope(scope)
    }

    pub fn is_unique_request(&self) -> bool {
        token_store().is_valid_token_until(&self.unique_id, self.exp)
    }

    pub fn is_denylisted(&self) -> bool {
        is_denylisted(&self.jti, self.iat, &self.server_uuid, &self.user_uuid)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    #[serde(default)]
    pub jti: String,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub server_uuid: String,
    #[serde(default)]
    pub user_uuid: String,
    #[serde(default)]
    pub backup_uuid: String,
    #[serde(default)]
    pub unique_id: String,
}

impl BackupPayload {
    pub fn has_scope(&self, scope: JwtScope) -> bool {
        ScopedClaims {
            scope: self.scope.clone(),
        }
        .has_scope(scope)
    }

    pub fn is_unique_request(&self) -> bool {
        token_store().is_valid_token_until(&self.unique_id, self.exp)
    }

    pub fn is_denylisted(&self) -> bool {
        is_denylisted(&self.jti, self.iat, &self.server_uuid, &self.user_uuid)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadPayload {
    #[serde(default)]
    pub jti: String,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub server_uuid: String,
    #[serde(default)]
    pub user_uuid: String,
    #[serde(default)]
    pub unique_id: String,
}

impl UploadPayload {
    pub fn has_scope(&self, scope: JwtScope) -> bool {
        ScopedClaims {
            scope: self.scope.clone(),
        }
        .has_scope(scope)
    }

    pub fn is_unique_request(&self) -> bool {
        token_store().is_valid_token_until(&self.unique_id, self.exp)
    }

    pub fn is_denylisted(&self) -> bool {
        is_denylisted(&self.jti, self.iat, &self.server_uuid, &self.user_uuid)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferPayload {
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub scope: String,
}

impl TransferPayload {
    pub fn has_scope(&self, scope: JwtScope) -> bool {
        ScopedClaims {
            scope: self.scope.clone(),
        }
        .has_scope(scope)
    }

    pub fn is_denylisted(&self) -> bool {
        match self.iat {
            Some(iat) => iat < boot_time_secs(),
            None => false,
        }
    }
}

/// Parse and verify an HS256 JWT using the daemon token as secret.
pub fn parse_token<T: for<'de> Deserialize<'de>>(
    token: &str,
    secret: &str,
) -> Result<T, TokenError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    validation.leeway = 0;
    validation.required_spec_claims = HashSet::new();
    let data = decode::<T>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )?;
    Ok(data.claims)
}

/// Sign a JWT payload with HS256 (useful for tests and internal token generation).
pub fn sign_token<T: Serialize>(claims: &T, secret: &str) -> Result<String, TokenError> {
    let token = encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?;
    Ok(token)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

static BOOT_TIME: OnceLock<i64> = OnceLock::new();

pub fn boot_time_secs() -> i64 {
    // JWT iat is an integer second. Its start precedes a boot within that second.
    *BOOT_TIME.get_or_init(|| {
        let now = chrono::Utc::now();
        now.timestamp() + i64::from(now.timestamp_subsec_nanos() != 0)
    })
}

#[derive(Default)]
struct DenylistState {
    jti: HashMap<String, i64>,
    user: HashMap<String, i64>,
}

static DENYLIST: OnceLock<Mutex<DenylistState>> = OnceLock::new();
static DENYLIST_LAST_SWEEP: AtomicI64 = AtomicI64::new(0);

fn denylist() -> &'static Mutex<DenylistState> {
    DENYLIST.get_or_init(|| Mutex::new(DenylistState::default()))
}

fn sweep_denylist(state: &mut DenylistState, now: i64) {
    let last = DENYLIST_LAST_SWEEP.load(Ordering::Relaxed);
    if now.saturating_sub(last) < DENYLIST_SWEEP_INTERVAL.as_secs() as i64 {
        return;
    }
    if DENYLIST_LAST_SWEEP
        .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let cutoff = now - DENYLIST_RETENTION.as_secs() as i64;
    state.jti.retain(|_, ts| *ts >= cutoff);
    state.user.retain(|_, ts| *ts >= cutoff);
}

/// Mark a JTI as denied from the current timestamp onward.
pub fn deny_jti(jti: &str) {
    let now = now_secs();
    let mut guard = denylist().lock().expect("denylist lock poisoned");
    guard.jti.insert(jti.to_string(), now);
    sweep_denylist(&mut guard, now);
}

/// Mark all JWTs issued at or before the current timestamp for `(server_uuid, user_uuid)` as invalid.
pub fn deny_for_server(server_uuid: &str, user_uuid: &str) {
    let now = now_secs();
    let mut guard = denylist().lock().expect("denylist lock poisoned");
    guard
        .user
        .insert(format!("{server_uuid}:{user_uuid}"), now);
    sweep_denylist(&mut guard, now);
}

pub fn is_denylisted(
    jti: &str,
    iat: Option<i64>,
    server_uuid: &str,
    user_uuid: &str,
) -> bool {
    let Some(iat) = iat else {
        return true;
    };
    if server_uuid.is_empty() || user_uuid.is_empty() {
        return true;
    }
    if iat < boot_time_secs() {
        return true;
    }

    let guard = denylist().lock().expect("denylist lock poisoned");
    if !jti.is_empty()
        && let Some(&denied_at) = guard.jti.get(jti)
        && iat <= denied_at
    {
        return true;
    }
    if let Some(&denied_at) = guard.user.get(&format!("{server_uuid}:{user_uuid}"))
        && iat <= denied_at
    {
        return true;
    }
    false
}

/// One-time token store to prevent replay of signed download/upload URLs.
pub struct TokenStore {
    seen: Mutex<HashMap<String, i64>>,
}

impl TokenStore {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_valid_token_until(&self, token_id: &str, exp: Option<i64>) -> bool {
        if token_id.is_empty() {
            return false;
        }
        let now = now_secs();
        let min_until = now + TOKEN_MIN_TTL.as_secs() as i64;
        let until = match exp {
            Some(e) if e + (TOKEN_EXPIRY_SKEW.as_secs() as i64) > min_until => {
                e + (TOKEN_EXPIRY_SKEW.as_secs() as i64)
            }
            _ => min_until,
        };

        let mut guard = self.seen.lock().expect("token store lock poisoned");
        guard.retain(|_, expiry| *expiry > now);
        if guard.contains_key(token_id) {
            return false;
        }
        guard.insert(token_id.to_string(), until);
        true
    }
}

impl Default for TokenStore {
    fn default() -> Self {
        Self::new()
    }
}

static TOKEN_STORE: OnceLock<Arc<TokenStore>> = OnceLock::new();

pub fn token_store() -> &'static Arc<TokenStore> {
    TOKEN_STORE.get_or_init(|| Arc::new(TokenStore::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_verifies_websocket_jwt() {
        let now = now_secs();
        let payload = WebsocketPayload {
            jti: "jti-1".to_string(),
            sub: "user-1".to_string(),
            iat: Some(now + 1),
            exp: Some(now + 600),
            scope: "websocket".to_string(),
            user_uuid: "u-1".to_string(),
            server_uuid: "s-1".to_string(),
            permissions: vec!["websocket.connect".to_string(), "control.console".to_string()],
        };
        let jwt = sign_token(&payload, "super-secret").expect("sign jwt");
        let decoded: WebsocketPayload = parse_token(&jwt, "super-secret").expect("parse jwt");
        assert_eq!(decoded.server_uuid, "s-1");
        assert!(decoded.has_scope(JwtScope::Websocket));
        assert!(decoded.has_permission("websocket.connect"));
        assert!(!decoded.is_denylisted());
    }

    #[test]
    fn rejects_expired_and_wrong_secret_jwt() {
        let now = now_secs();
        let payload = WebsocketPayload {
            jti: "jti-2".to_string(),
            sub: "user-1".to_string(),
            iat: Some(now - 200),
            exp: Some(now - 120),
            scope: "websocket".to_string(),
            user_uuid: "u-1".to_string(),
            server_uuid: "s-1".to_string(),
            permissions: vec!["websocket.connect".to_string()],
        };
        let jwt = sign_token(&payload, "secret-a").expect("sign jwt");
        assert!(parse_token::<WebsocketPayload>(&jwt, "secret-a").is_err());
        assert!(parse_token::<WebsocketPayload>(&jwt, "secret-b").is_err());
    }

    #[test]
    fn one_time_token_store_blocks_replay() {
        let store = TokenStore::new();
        let id = uuid::Uuid::new_v4().to_string();
        assert!(store.is_valid_token_until(&id, Some(now_secs() + 60)));
        assert!(!store.is_valid_token_until(&id, Some(now_secs() + 60)));
    }

    #[test]
    fn denylist_blocks_revoked_user_tokens() {
        let now = now_secs();
        deny_for_server("srv-deny", "usr-deny");
        let payload = WebsocketPayload {
            jti: "jti-deny".to_string(),
            sub: "usr-deny".to_string(),
            iat: Some(now),
            exp: Some(now + 600),
            scope: "websocket".to_string(),
            user_uuid: "usr-deny".to_string(),
            server_uuid: "srv-deny".to_string(),
            permissions: vec!["websocket.connect".to_string()],
        };
        assert!(payload.is_denylisted());
        assert!(!payload.has_permission("websocket.connect"));
        assert!(!payload.has_permission_checked("websocket.connect"));
    }

    #[test]
    fn wildcard_never_grants_admin_permissions() {
        let now = now_secs();
        let owner = WebsocketPayload {
            jti: "jti-owner".to_string(),
            sub: "usr-owner".to_string(),
            iat: Some(now + 2),
            exp: Some(now + 600),
            scope: "websocket".to_string(),
            user_uuid: "usr-owner".to_string(),
            server_uuid: "srv-owner".to_string(),
            permissions: vec!["*".to_string()],
        };
        assert!(owner.has_permission("websocket.connect"));
        assert!(owner.has_permission("control.console"));
        assert!(owner.has_permission("backup.read"));
        assert!(!owner.has_permission("admin.websocket.errors"));
        assert!(!owner.has_permission("admin.websocket.install"));
        assert!(!owner.has_permission("admin.websocket.transfer"));
        assert!(!owner.has_permission("admin"));

        let admin = WebsocketPayload {
            permissions: vec![
                "*".to_string(),
                "admin.websocket.errors".to_string(),
                "admin.websocket.install".to_string(),
                "admin.websocket.transfer".to_string(),
            ],
            ..owner
        };
        assert!(admin.has_permission("admin.websocket.errors"));
        assert!(admin.has_permission("admin.websocket.install"));
        assert!(admin.has_permission("admin.websocket.transfer"));
    }

    #[test]
    fn parse_token_enforces_zero_exp_leeway() {
        let now = now_secs();
        let make = |exp: i64| FilePayload {
            jti: "jti-exp".to_string(),
            iat: Some(now + 2),
            exp: Some(exp),
            scope: "file-download".to_string(),
            file_path: "a.txt".to_string(),
            server_uuid: "srv-1".to_string(),
            user_uuid: "usr-1".to_string(),
            unique_id: "uid-1".to_string(),
        };
        // Expired by 1 second must fail immediately (no 60s leeway).
        let expired_1s = sign_token(&make(now - 1), "secret").unwrap();
        assert!(parse_token::<FilePayload>(&expired_1s, "secret").is_err());

        // Expired by 30 seconds (would pass with default 60s leeway) must also fail.
        let expired_30s = sign_token(&make(now - 30), "secret").unwrap();
        assert!(parse_token::<FilePayload>(&expired_30s, "secret").is_err());

        // Future exp succeeds.
        let valid = sign_token(&make(now + 30), "secret").unwrap();
        assert!(parse_token::<FilePayload>(&valid, "secret").is_ok());
    }
}
