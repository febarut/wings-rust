//! Embedded SSH/SFTP server powered by `russh` and `russh-sftp`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, ChannelOpenHandle, Config, Handle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Preferred, Pty,
    cipher, compression, kex, mac,
};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

use crate::database::Database;
use crate::router::state::SftpCanceller;
use crate::server::ServerManager;

use super::auth::{
    AuthenticatedSftpUser, MAX_LOGGED_USERNAME_LEN, SftpAuthProvider, SftpAuthRequest,
    SftpAuthType, is_valid_sftp_username, truncate_log_value,
};
use super::handler::SftpHandler;
use super::permissions::SftpSessionContext;

pub const MAX_PENDING_CONNECTIONS: usize = 128;
pub const MAX_PENDING_PER_IP: usize = 16;
pub const MAX_CONNECTIONS_PER_USER: usize = 32;
pub const MAX_CHANNELS_PER_CONNECTION: usize = 4;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_AUTH_ATTEMPTS: usize = 6;
/// Retention period for revocation timestamps to catch in-flight handshakes (matches Go `system/context_bag.go:11`).
pub const REVOCATION_RETENTION: Duration = Duration::from_secs(600);

/// Returns the connection-limiting key for a peer address.
/// Unmaps IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x` -> `x.x.x.x`) and collapses
/// IPv6 addresses into their `/64` prefix, matching Go `sftp/server.go:176-192`.
pub fn connection_key(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            let segs = v6.segments();
            let prefix = Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
    }
}

/// Returns the per-user session limiting key (`<user_uuid>:<server_uuid>`), matching Go `sftp/server.go:338-345`.
pub fn session_key(user_uuid: &str, server_uuid: &str) -> String {
    format!("{user_uuid}:{server_uuid}")
}

/// Thread-safe connection counter enforcing global and per-key limits.
#[derive(Default)]
pub struct ConnectionCounter {
    inner: Mutex<CounterInner>,
}

#[derive(Default)]
struct CounterInner {
    total: usize,
    by_key: HashMap<String, usize>,
}

impl ConnectionCounter {
    pub fn acquire(&self, key: &str, max_total: usize, max_per_key: usize) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if max_total > 0 && guard.total >= max_total {
            return false;
        }
        let current_key = guard.by_key.get(key).copied().unwrap_or(0);
        if max_per_key > 0 && current_key >= max_per_key {
            return false;
        }
        guard.total += 1;
        *guard.by_key.entry(key.to_string()).or_insert(0) += 1;
        true
    }

    pub fn release(&self, key: &str) {
        let mut guard = self.inner.lock().unwrap();
        guard.total = guard.total.saturating_sub(1);
        if let Some(count) = guard.by_key.get_mut(key) {
            if *count <= 1 {
                guard.by_key.remove(key);
            } else {
                *count -= 1;
            }
        }
    }

    pub fn total(&self) -> usize {
        self.inner.lock().unwrap().total
    }
}

struct ActiveSshSession {
    user_uuid: String,
    server_uuid: String,
    handle: Handle,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct RevocationState {
    next_conn_id: u64,
    active_sessions: HashMap<u64, ActiveSshSession>,
    /// `(server_uuid, user_uuid) -> revoked_at` (per-server user revocation).
    revoked_user_server: HashMap<(String, String), Instant>,
    /// `user_uuid -> revoked_at` (global user revocation across all servers).
    revoked_user_global: HashMap<String, Instant>,
    /// `server_uuid -> revoked_at` (all users on a server).
    revoked_server: HashMap<String, Instant>,
}

impl RevocationState {
    fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(REVOCATION_RETENTION);
        let Some(cutoff) = cutoff else {
            return;
        };
        self.revoked_user_server.retain(|_, ts| *ts >= cutoff);
        self.revoked_user_global.retain(|_, ts| *ts >= cutoff);
        self.revoked_server.retain(|_, ts| *ts >= cutoff);
    }

    fn is_revoked_since(&self, user_uuid: &str, server_uuid: &str, since: Instant) -> bool {
        if let Some(ts) = self.revoked_user_global.get(user_uuid)
            && *ts >= since
        {
            return true;
        }
        if let Some(ts) = self.revoked_server.get(server_uuid)
            && *ts >= since
        {
            return true;
        }
        if let Some(ts) = self
            .revoked_user_server
            .get(&(server_uuid.to_string(), user_uuid.to_string()))
            && *ts >= since
        {
            return true;
        }
        false
    }
}

/// Builds the hardened `russh::server::Config` matching Go `sftp/server.go:241-266`.
pub fn build_ssh_config(key: PrivateKey) -> Arc<Config> {
    let preferred = Preferred {
        kex: Cow::Borrowed(&[
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
            kex::DH_G14_SHA256,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        cipher: Cow::Borrowed(&[
            cipher::AES_128_GCM,
            cipher::CHACHA20_POLY1305,
            cipher::AES_128_CTR,
            cipher::AES_192_CTR,
            cipher::AES_256_CTR,
        ]),
        mac: Cow::Borrowed(&[mac::HMAC_SHA256_ETM, mac::HMAC_SHA256]),
        compression: Cow::Borrowed(&[compression::NONE]),
        ..Preferred::DEFAULT
    };

    Arc::new(Config {
        // No idle disconnect for authenticated sessions; HANDSHAKE_TIMEOUT is enforced separately.
        inactivity_timeout: None,
        max_auth_attempts: MAX_AUTH_ATTEMPTS,
        methods: MethodSet::from([MethodKind::Password, MethodKind::PublicKey].as_slice()),
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::from_secs(0)),
        preferred,
        keys: vec![key],
        ..Default::default()
    })
}

#[derive(Clone)]
pub struct SftpServerState {
    pub auth_provider: Arc<dyn SftpAuthProvider>,
    pub read_only: bool,
    pub max_connections: usize,
    max_per_user: usize,
    max_pending_per_ip: usize,
    handshake_timeout: Duration,
    pub host_key_path: Option<PathBuf>,
    pub manager: Option<Arc<ServerManager>>,
    pub db: Option<Arc<Database>>,
    pub pending: Arc<ConnectionCounter>,
    pub sessions: Arc<ConnectionCounter>,
    total_connections: Arc<ConnectionCounter>,
    revocations: Arc<Mutex<RevocationState>>,
    dropped_counter: Arc<AtomicU64>,
}

impl SftpServerState {
    pub fn new(auth_provider: Arc<dyn SftpAuthProvider>, read_only: bool) -> Self {
        Self {
            auth_provider,
            read_only,
            max_connections: 0,
            max_per_user: MAX_CONNECTIONS_PER_USER,
            max_pending_per_ip: MAX_PENDING_PER_IP,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            host_key_path: None,
            manager: None,
            db: None,
            pending: Arc::new(ConnectionCounter::default()),
            sessions: Arc::new(ConnectionCounter::default()),
            total_connections: Arc::new(ConnectionCounter::default()),
            revocations: Arc::new(Mutex::new(RevocationState::default())),
            dropped_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Global pending handshake cap: always at least `max_pending_per_ip` so proxy setups work.
    pub fn max_pending(&self) -> usize {
        MAX_PENDING_CONNECTIONS.max(self.max_pending_per_ip)
    }

    pub fn is_revoked_since(&self, user_uuid: &str, server_uuid: &str, since: Instant) -> bool {
        self.revocations
            .lock()
            .unwrap()
            .is_revoked_since(user_uuid, server_uuid, since)
    }

    fn register_ssh_session(
        &self,
        user_uuid: &str,
        server_uuid: &str,
        auth_at: Instant,
        handle: Handle,
    ) -> Option<(u64, watch::Receiver<bool>)> {
        let mut guard = self.revocations.lock().unwrap();
        if guard.is_revoked_since(user_uuid, server_uuid, auth_at) {
            return None;
        }
        guard.next_conn_id = guard.next_conn_id.wrapping_add(1);
        let id = guard.next_conn_id;
        let (tx, rx) = watch::channel(false);
        guard.active_sessions.insert(
            id,
            ActiveSshSession {
                user_uuid: user_uuid.to_string(),
                server_uuid: server_uuid.to_string(),
                handle,
                cancel_tx: tx,
            },
        );
        Some((id, rx))
    }

    fn unregister_ssh_session(&self, conn_id: u64) {
        self.revocations
            .lock()
            .unwrap()
            .active_sessions
            .remove(&conn_id);
    }

    async fn disconnect_sessions(sessions: Vec<ActiveSshSession>) {
        for sess in sessions {
            let _ = sess.cancel_tx.send(true);
            let _ = sess
                .handle
                .disconnect(
                    Disconnect::ByApplication,
                    "access revoked".to_string(),
                    String::new(),
                )
                .await;
        }
    }

    /// Disconnects all active SSH connections for `user_uuid` on `server_uuid` and records revocation.
    pub async fn cancel_user_for_server(&self, user_uuid: &str, server_uuid: &str) {
        let to_disconnect: Vec<ActiveSshSession> = {
            let now = Instant::now();
            let mut guard = self.revocations.lock().unwrap();
            guard.prune(now);
            guard
                .revoked_user_server
                .insert((server_uuid.to_string(), user_uuid.to_string()), now);
            let matching_ids: Vec<u64> = guard
                .active_sessions
                .iter()
                .filter(|(_, s)| s.user_uuid == user_uuid && s.server_uuid == server_uuid)
                .map(|(id, _)| *id)
                .collect();
            matching_ids
                .into_iter()
                .filter_map(|id| guard.active_sessions.remove(&id))
                .collect()
        };
        Self::disconnect_sessions(to_disconnect).await;
    }

    /// Disconnects all active SSH connections for `server_uuid` and records server-wide revocation.
    pub async fn cancel_server(&self, server_uuid: &str) {
        let to_disconnect: Vec<ActiveSshSession> = {
            let now = Instant::now();
            let mut guard = self.revocations.lock().unwrap();
            guard.prune(now);
            guard.revoked_server.insert(server_uuid.to_string(), now);
            let matching_ids: Vec<u64> = guard
                .active_sessions
                .iter()
                .filter(|(_, s)| s.server_uuid == server_uuid)
                .map(|(id, _)| *id)
                .collect();
            matching_ids
                .into_iter()
                .filter_map(|id| guard.active_sessions.remove(&id))
                .collect()
        };
        Self::disconnect_sessions(to_disconnect).await;
    }

    /// Disconnects all active SSH connections for `user_uuid` across all servers.
    pub async fn cancel_user_all(&self, user_uuid: &str) {
        let to_disconnect: Vec<ActiveSshSession> = {
            let now = Instant::now();
            let mut guard = self.revocations.lock().unwrap();
            guard.prune(now);
            guard.revoked_user_global.insert(user_uuid.to_string(), now);
            let matching_ids: Vec<u64> = guard
                .active_sessions
                .iter()
                .filter(|(_, s)| s.user_uuid == user_uuid)
                .map(|(id, _)| *id)
                .collect();
            matching_ids
                .into_iter()
                .filter_map(|id| guard.active_sessions.remove(&id))
                .collect()
        };
        Self::disconnect_sessions(to_disconnect).await;
    }
}

#[async_trait]
impl SftpCanceller for SftpServerState {
    async fn cancel_user(&self, user_uuid: &str) {
        self.cancel_user_all(user_uuid).await;
    }

    async fn cancel_user_for_server(&self, user_uuid: &str, server_uuid: &str) {
        SftpServerState::cancel_user_for_server(self, user_uuid, server_uuid).await;
    }

    async fn cancel_server(&self, server_uuid: &str) {
        SftpServerState::cancel_server(self, server_uuid).await;
    }
}

struct TotalConnGuard {
    counter: Arc<ConnectionCounter>,
    key: String,
    active: bool,
}

impl Drop for TotalConnGuard {
    fn drop(&mut self) {
        if self.active {
            self.counter.release(&self.key);
        }
    }
}

pub struct SftpServer {
    pub state: SftpServerState,
}

impl SftpServer {
    pub fn new(auth_provider: Arc<dyn SftpAuthProvider>, read_only: bool) -> Self {
        Self {
            state: SftpServerState::new(auth_provider, read_only),
        }
    }

    pub fn with_limits(mut self, cfg: &crate::config::SftpConfig) -> Self {
        if cfg.max_connections_per_user > 0 {
            self.state.max_per_user = cfg.max_connections_per_user;
        }
        if cfg.max_authenticating_connections_per_ip > 0 {
            self.state.max_pending_per_ip = cfg.max_authenticating_connections_per_ip;
        }
        self
    }

    pub fn set_max_connections(&mut self, max: usize) {
        self.state.max_connections = max;
    }

    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.state.max_connections = max;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.state.handshake_timeout = timeout;
        self
    }

    pub fn with_host_key_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.state.host_key_path = Some(path.into());
        self
    }

    pub fn with_server_manager(mut self, manager: Arc<ServerManager>) -> Self {
        self.state.manager = Some(manager);
        self
    }

    pub fn with_database(mut self, db: Arc<Database>) -> Self {
        self.state.db = Some(db);
        self
    }

    pub fn canceller(&self) -> Arc<dyn SftpCanceller> {
        Arc::new(self.state.clone())
    }

    pub fn state(&self) -> &SftpServerState {
        &self.state
    }

    pub async fn run(self, addr: SocketAddr) -> anyhow::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        self.run_on_listener(listener).await
    }

    /// Runs the SFTP accept loop on an already-bound `TcpListener` with pre-handshake
    /// connection limits, exponential accept backoff, and per-connection handshake deadlines.
    pub async fn run_on_listener(&self, listener: TcpListener) -> anyhow::Result<()> {
        let key = load_or_generate_host_key(self.state.host_key_path.as_deref())?;
        let public_key = key.public_key().to_openssh().unwrap_or_default();
        let listen_addr = listener.local_addr()?;
        let config = build_ssh_config(key);

        tracing::info!(
            listen = %listen_addr,
            public_key = %public_key.trim(),
            "sftp server listening for connections"
        );

        let mut backoff = Duration::ZERO;
        loop {
            let (socket, peer_addr) = match listener.accept().await {
                Ok(pair) => {
                    backoff = Duration::ZERO;
                    pair
                }
                Err(err) => {
                    backoff = if backoff.is_zero() {
                        Duration::from_millis(5)
                    } else {
                        (backoff * 2).min(Duration::from_secs(1))
                    };
                    tracing::error!(
                        error = %err,
                        retry_in = ?backoff,
                        "sftp: failed to accept connection"
                    );
                    tokio::time::sleep(backoff).await;
                    continue;
                }
            };

            let conn_key = connection_key(peer_addr);
            if self.state.max_connections > 0
                && !self
                    .state
                    .total_connections
                    .acquire("__global__", self.state.max_connections, 0)
            {
                let dropped = self.state.dropped_counter.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(key = %conn_key, dropped, "sftp: max connections reached, dropping connection");
                drop(socket);
                continue;
            }
            let total_guard = TotalConnGuard {
                counter: Arc::clone(&self.state.total_connections),
                key: "__global__".to_string(),
                active: self.state.max_connections > 0,
            };

            if !self.state.pending.acquire(
                &conn_key,
                self.state.max_pending(),
                self.state.max_pending_per_ip,
            ) {
                let dropped = self.state.dropped_counter.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(key = %conn_key, dropped, "sftp: too many unauthenticated connections, dropping connection");
                drop(socket);
                drop(total_guard);
                continue;
            }

            let (auth_done_tx, auth_done_rx) = oneshot::channel::<()>();
            let handler = SftpConnectionHandler {
                state: self.state.clone(),
                peer_addr_str: peer_addr.to_string(),
                peer_ip: peer_addr.ip().to_string(),
                pending_key: conn_key,
                pending_acquired: true,
                authenticated_user: None,
                auth_at: None,
                session_key: None,
                session_acquired: false,
                conn_id: None,
                revoked: false,
                auth_done_tx: Some(auth_done_tx),
                conn_watcher: None,
                channels: HashMap::new(),
                watchers: HashMap::new(),
                open_channels: 0,
            };

            let cfg = Arc::clone(&config);
            let handshake_timeout = self.state.handshake_timeout;
            tokio::spawn(async move {
                let _total_guard = total_guard;
                let deadline = tokio::time::Instant::now() + handshake_timeout;

                let running = match tokio::time::timeout_at(
                    deadline,
                    russh::server::run_stream(cfg, socket, handler),
                )
                .await
                {
                    Ok(Ok(session)) => session,
                    Ok(Err(err)) => {
                        tracing::debug!(error = %err, "sftp: handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("sftp: handshake timed out before banner");
                        return;
                    }
                };

                let handle = running.handle();
                tokio::pin!(running);
                tokio::pin!(auth_done_rx);

                let mut authed = false;
                loop {
                    if authed {
                        if let Err(err) = running.await {
                            tracing::debug!(error = %err, "sftp: session ended with error");
                        }
                        break;
                    }
                    tokio::select! {
                        res = &mut running => {
                            if let Err(err) = res {
                                tracing::debug!(error = %err, "sftp: unauthenticated session ended");
                            }
                            break;
                        }
                        res = &mut auth_done_rx => {
                            if res.is_ok() {
                                authed = true;
                            } else {
                                // Handler dropped before auth succeeded.
                                break;
                            }
                        }
                        _ = tokio::time::sleep_until(deadline) => {
                            tracing::debug!("sftp: authentication handshake deadline exceeded");
                            let _ = handle
                                .disconnect(
                                    Disconnect::ByApplication,
                                    "handshake timeout".to_string(),
                                    String::new(),
                                )
                                .await;
                            break;
                        }
                    }
                }
            });
        }
    }
}

pub struct SftpConnectionHandler {
    state: SftpServerState,
    peer_addr_str: String,
    peer_ip: String,
    pending_key: String,
    pending_acquired: bool,
    authenticated_user: Option<AuthenticatedSftpUser>,
    auth_at: Option<Instant>,
    session_key: Option<String>,
    session_acquired: bool,
    conn_id: Option<u64>,
    revoked: bool,
    auth_done_tx: Option<oneshot::Sender<()>>,
    conn_watcher: Option<tokio::task::JoinHandle<()>>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    watchers: HashMap<ChannelId, tokio::task::JoinHandle<()>>,
    open_channels: usize,
}

impl Drop for SftpConnectionHandler {
    fn drop(&mut self) {
        if let Some(w) = self.conn_watcher.take() {
            w.abort();
        }
        for watcher in self.watchers.values() {
            watcher.abort();
        }
        if let Some(id) = self.conn_id.take() {
            self.state.unregister_ssh_session(id);
        }
        if self.pending_acquired {
            self.state.pending.release(&self.pending_key);
        }
        if self.session_acquired
            && let Some(ref key) = self.session_key
        {
            self.state.sessions.release(key);
        }
    }
}

impl SftpConnectionHandler {
    async fn finish_auth(
        &mut self,
        auth_type: SftpAuthType,
        user: &str,
        password: String,
    ) -> Result<Auth, anyhow::Error> {
        if !self.pending_acquired {
            return Ok(Auth::reject());
        }
        let auth_at = Instant::now();
        let req = SftpAuthRequest {
            auth_type,
            username: user.to_string(),
            password,
            ip: self.peer_addr_str.clone(),
            session_id: Vec::new(),
            client_version: Vec::new(),
        };
        match self.state.auth_provider.authenticate(req).await {
            Ok(authed) => {
                if self
                    .state
                    .is_revoked_since(&authed.user_uuid, &authed.server_uuid, auth_at)
                {
                    return Ok(Auth::reject());
                }
                let s_key = session_key(&authed.user_uuid, &authed.server_uuid);
                if !self
                    .state
                    .sessions
                    .acquire(&s_key, 0, self.state.max_per_user)
                {
                    tracing::warn!(
                        key = %s_key,
                        "sftp: too many connections for user, dropping connection"
                    );
                    return Ok(Auth::reject());
                }
                self.state.pending.release(&self.pending_key);
                self.pending_acquired = false;
                self.session_key = Some(s_key);
                self.session_acquired = true;
                self.auth_at = Some(auth_at);
                self.authenticated_user = Some(authed);
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::reject()),
        }
    }
}

impl russh::server::Handler for SftpConnectionHandler {
    type Error = anyhow::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        self.finish_auth(SftpAuthType::Password, user, password.to_string())
            .await
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        _offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if !self.pending_acquired || !is_valid_sftp_username(user) {
            return Ok(Auth::reject());
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let Ok(openssh_key) = key.public_key.to_openssh() else {
            return Ok(Auth::reject());
        };
        // Go `ssh.MarshalAuthorizedKey` includes a trailing newline.
        self.finish_auth(SftpAuthType::PublicKey, user, format!("{openssh_key}\n"))
            .await
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        if let Some(tx) = self.auth_done_tx.take() {
            let _ = tx.send(());
        }
        let Some(authed) = self.authenticated_user.clone() else {
            return Ok(());
        };
        let auth_at = self.auth_at.unwrap_or_else(Instant::now);
        let handle = session.handle();

        let Some((conn_id, mut cancel_rx)) = self.state.register_ssh_session(
            &authed.user_uuid,
            &authed.server_uuid,
            auth_at,
            handle.clone(),
        ) else {
            self.revoked = true;
            let _ = session.disconnect(Disconnect::ByApplication, "access revoked", "");
            return Ok(());
        };
        self.conn_id = Some(conn_id);

        // Connection-level watcher: terminates the ENTIRE SSH connection on server cancellation
        // or user revocation, preventing revoked clients from opening new channels.
        let server_cancel = if let Some(manager) = &self.state.manager {
            manager
                .get(&authed.server_uuid)
                .await
                .map(|s| s.sftp_cancellation_token())
        } else {
            None
        };
        let logged_user = truncate_log_value(&authed.user_uuid, MAX_LOGGED_USERNAME_LEN);
        self.conn_watcher = Some(tokio::spawn(async move {
            match server_cancel {
                Some(token) => {
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = cancel_rx.changed() => {}
                    }
                }
                None => {
                    let _ = cancel_rx.changed().await;
                }
            }
            tracing::warn!(user = %logged_user, "sftp: terminating active connection");
            let _ = handle
                .disconnect(
                    Disconnect::ByApplication,
                    "access revoked".to_string(),
                    String::new(),
                )
                .await;
        }));

        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(ref authed) = self.authenticated_user else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let auth_at = self.auth_at.unwrap_or_else(Instant::now);
        if self.revoked
            || self
                .state
                .is_revoked_since(&authed.user_uuid, &authed.server_uuid, auth_at)
        {
            self.revoked = true;
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        if let Some(manager) = &self.state.manager
            && manager.get(&authed.server_uuid).await.is_none()
        {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        if self.open_channels >= MAX_CHANNELS_PER_CONNECTION {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.open_channels += 1;
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::UnknownChannelType).await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::UnknownChannelType).await;
        Ok(())
    }

    async fn channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::UnknownChannelType).await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.reject(ChannelOpenFailure::UnknownChannelType).await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        if let Some(watcher) = self.watchers.remove(&channel) {
            watcher.abort();
        }
        self.open_channels = self.open_channels.saturating_sub(1);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" || self.revoked {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(authed) = self.authenticated_user.clone() else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        let auth_at = self.auth_at.unwrap_or_else(Instant::now);
        if self
            .state
            .is_revoked_since(&authed.user_uuid, &authed.server_uuid, auth_at)
        {
            self.revoked = true;
            session.channel_failure(channel_id)?;
            let _ = session.disconnect(Disconnect::ByApplication, "access revoked", "");
            return Ok(());
        }
        let Some(channel) = self.channels.remove(&channel_id) else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };

        let mut cancel = tokio_util::sync::CancellationToken::new();
        let mut filesystem = None;
        let mut protected_check: Option<Arc<dyn Fn() -> bool + Send + Sync>> = None;
        if let Some(manager) = &self.state.manager {
            let Some(server) = manager.get(&authed.server_uuid).await else {
                session.channel_failure(channel_id)?;
                return Ok(());
            };
            cancel = server.sftp_cancellation_token();
            if server.is_suspended() || server.is_in_protected_state() {
                session.channel_failure(channel_id)?;
                return Ok(());
            }
            filesystem = Some(server.filesystem().clone());
            protected_check =
                Some(Arc::new(move || server.is_suspended() || server.is_in_protected_state()));
        }
        session.channel_success(channel_id)?;
        let ctx = SftpSessionContext {
            user_uuid: authed.user_uuid.clone(),
            server_uuid: authed.server_uuid,
            server_root: authed.server_root,
            permissions: authed.permissions,
            read_only: self.state.read_only,
            protected_state: false,
            protected_check,
            denylist: authed.denylist,
        };
        let mut handler = SftpHandler::new_with_db(ctx, self.peer_ip.clone(), self.state.db.clone());
        if let Some(fs) = filesystem {
            handler = handler.with_filesystem(fs);
        }

        let handle = session.handle();
        russh_sftp::server::run(channel.into_stream(), handler).await;
        self.watchers.insert(
            channel_id,
            tokio::spawn(async move {
                cancel.cancelled().await;
                let _ = handle.close(channel_id).await;
            }),
        );

        Ok(())
    }
}

/// Loads an SSH host key from `path` if it exists (supporting both Go PKCS#8 PEM and OpenSSH PEM),
/// or generates a new Ed25519 key and saves it in PKCS#8 PEM format (`0o700` dir / `0o600` file on Unix).
pub fn load_or_generate_host_key(path: Option<&Path>) -> anyhow::Result<PrivateKey> {
    if let Some(p) = path
        && p.exists()
    {
        return Ok(russh::keys::load_secret_key(p, None)?);
    }

    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));

    if let Some(p) = path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                if !parent.exists() {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(parent)?;
            }
        }

        let mut pem_buf = Vec::new();
        russh::keys::encode_pkcs8_pem(&key, &mut pem_buf)?;

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(p)?;
            file.write_all(&pem_buf)?;
            file.sync_all()?;
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            std::fs::write(p, &pem_buf)?;
        }
    }

    Ok(key)
}
