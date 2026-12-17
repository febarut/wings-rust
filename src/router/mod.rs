//! HTTP and WebSocket API router (Axum).

pub mod backend;
pub mod downloader;
pub mod handlers;
pub mod middleware;
pub mod state;
pub mod tokens;
pub mod websocket;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock as StdRwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware as axum_mw,
    routing::{delete, get, post, put},
};
use axum_server::accept::{Accept, DefaultAcceptor};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::{ApiConfig, Configuration, DockerConfig, SftpConfig, SystemConfig};

use self::state::{InMemoryServerBackend, RouterState};

const MAX_JSON_BODY_BYTES: usize = 16 << 20;

/// Time a client has to send initial request headers (matches Go `router.ReadHeaderTimeout`).
pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle keep-alive timeout (matches Go `router.IdleTimeout`).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Unauthenticated request timeout (matches Go `router.unauthenticatedTimeout`).
pub const UNAUTHENTICATED_TIMEOUT: Duration = middleware::UNAUTHENTICATED_TIMEOUT;
/// Maximum duration to wait for active HTTP requests to drain on shutdown (matches Go `cmd/root.go:431`).
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

const LIMIT_WARN_INTERVAL_SECS: i64 = 60;

/// Returns `(http_connections, sftp_connections)` computed from `RLIMIT_NOFILE`,
/// matching Go `cmd/root.go:connectionLimits()`.
pub fn connection_limits() -> (usize, usize) {
    #[cfg(unix)]
    {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes into our initialized `rlimit` struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
            return (3072, 1024);
        }
        let limit = (rl.rlim_cur as usize).min(1 << 20);
        let available = limit.saturating_sub(1024).max(limit / 2);
        return ((available * 3 / 4).max(1), (available / 4).max(1));
    }
    #[cfg(not(unix))]
    {
        (3072, 1024)
    }
}

/// Semaphore-backed connection limiter matching Go `internal/network/limit_listener.go`,
/// logging a warning at most once per minute when the connection limit is reached.
#[derive(Clone)]
pub struct ConnectionLimiter {
    semaphore: Arc<Semaphore>,
    limit: usize,
    name: Arc<str>,
    last_warn: Arc<AtomicI64>,
}

impl ConnectionLimiter {
    pub fn new(limit: usize, name: impl Into<Arc<str>>) -> Self {
        let limit = limit.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(limit)),
            limit,
            name: name.into(),
            last_warn: Arc::new(AtomicI64::new(0)),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub async fn acquire(&self) -> OwnedSemaphorePermit {
        match self.semaphore.clone().try_acquire_owned() {
            Ok(permit) => {
                if self.semaphore.available_permits() == 0 {
                    self.warn_throttled();
                }
                permit
            }
            Err(_) => {
                self.warn_throttled();
                self.semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("connection limiter semaphore never closed")
            }
        }
    }

    fn warn_throttled(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let last = self.last_warn.load(Ordering::Relaxed);
        if (last != 0 && now.saturating_sub(last) < LIMIT_WARN_INTERVAL_SECS)
            || self
                .last_warn
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        tracing::warn!(
            limit = self.limit,
            "{}: reached the maximum number of open connections, new connections will wait until others close (raise the open file limit for Wings to allow more)",
            self.name
        );
    }
}

/// Connection wrapper holding a `ConnectionLimiter` permit until dropped and enforcing
/// `READ_HEADER_TIMEOUT` until initial request bytes arrive.
pub struct LimitStream<S> {
    inner: S,
    _permit: OwnedSemaphorePermit,
    initial_read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> LimitStream<S> {
    pub fn new(inner: S, permit: OwnedSemaphorePermit, read_header_timeout: Duration) -> Self {
        let deadline = if read_header_timeout.is_zero() {
            None
        } else {
            Some(Box::pin(tokio::time::sleep(read_header_timeout)))
        };
        Self {
            inner,
            _permit: permit,
            initial_read_deadline: deadline,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LimitStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.initial_read_deadline = None;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if let Some(sleep) = self.initial_read_deadline.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read header timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LimitStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Connection-limiting `axum::serve::Listener` wrapper around `TcpListener`.
pub struct LimitListener {
    inner: TcpListener,
    limiter: ConnectionLimiter,
    read_header_timeout: Duration,
}

impl LimitListener {
    pub fn new(inner: TcpListener, limit: usize, name: impl Into<Arc<str>>) -> Self {
        Self {
            inner,
            limiter: ConnectionLimiter::new(limit, name),
            read_header_timeout: READ_HEADER_TIMEOUT,
        }
    }

    pub fn with_read_header_timeout(mut self, timeout: Duration) -> Self {
        self.read_header_timeout = timeout;
        self
    }

    pub fn limiter(&self) -> &ConnectionLimiter {
        &self.limiter
    }
}

impl axum::serve::Listener for LimitListener {
    type Io = LimitStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let permit = self.limiter.acquire().await;
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    return (
                        LimitStream::new(stream, permit, self.read_header_timeout),
                        addr,
                    );
                }
                Err(err) => {
                    drop(permit);
                    tracing::warn!(%err, "failed to accept TCP connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Http1Phase {
    ReadingHeader,
    Active,
    Idle,
    Bypassed,
}

struct Http1TimeoutInner {
    phase: Http1Phase,
    deadline: Option<Instant>,
    active_count: usize,
    waker: Option<Waker>,
}

struct Http1TimeoutState {
    read_header_timeout: Duration,
    idle_timeout: Duration,
    inner: Mutex<Http1TimeoutInner>,
}

impl Http1TimeoutState {
    fn new(read_header_timeout: Duration, idle_timeout: Duration) -> Self {
        let deadline = if read_header_timeout.is_zero() {
            None
        } else {
            Some(Instant::now() + read_header_timeout)
        };
        Self {
            read_header_timeout,
            idle_timeout,
            inner: Mutex::new(Http1TimeoutInner {
                phase: Http1Phase::ReadingHeader,
                deadline,
                active_count: 0,
                waker: None,
            }),
        }
    }

    fn on_read_bytes(
        &self,
        data: &[u8],
        preface_buf: &mut [u8; 24],
        preface_len: &mut usize,
        preface_checked: &mut bool,
    ) {
        let mut guard = self.inner.lock().expect("http1 timeout lock poisoned");
        if !*preface_checked {
            if guard.phase == Http1Phase::ReadingHeader && guard.active_count == 0 {
                let take = (H2_PREFACE.len() - *preface_len).min(data.len());
                preface_buf[*preface_len..*preface_len + take].copy_from_slice(&data[..take]);
                *preface_len += take;
                if preface_buf[..*preface_len] != H2_PREFACE[..*preface_len] {
                    *preface_checked = true;
                } else if *preface_len == H2_PREFACE.len() {
                    *preface_checked = true;
                    guard.phase = Http1Phase::Bypassed;
                    guard.deadline = None;
                    guard.waker = None;
                    return;
                }
            } else {
                *preface_checked = true;
            }
        }

        if guard.phase == Http1Phase::Idle {
            guard.phase = Http1Phase::ReadingHeader;
            guard.deadline = if self.read_header_timeout.is_zero() {
                None
            } else {
                Some(Instant::now() + self.read_header_timeout)
            };
        }
    }

    fn on_write_progress(&self) {
        let mut guard = self.inner.lock().expect("http1 timeout lock poisoned");
        if guard.phase == Http1Phase::Idle && !self.idle_timeout.is_zero() {
            guard.deadline = Some(Instant::now() + self.idle_timeout);
        }
    }

    fn poll_pending_deadline(&self, cx: &mut Context<'_>) -> (Http1Phase, Option<Instant>) {
        let mut guard = self.inner.lock().expect("http1 timeout lock poisoned");
        if guard.phase == Http1Phase::Active {
            guard.waker = Some(cx.waker().clone());
        }
        (guard.phase, guard.deadline)
    }

    fn on_request_start(self: &Arc<Self>, is_h2: bool) -> Option<ActiveGuard> {
        let mut guard = self.inner.lock().expect("http1 timeout lock poisoned");
        if is_h2 || guard.phase == Http1Phase::Bypassed {
            guard.phase = Http1Phase::Bypassed;
            guard.deadline = None;
            guard.waker = None;
            return None;
        }
        guard.phase = Http1Phase::Active;
        guard.deadline = None;
        guard.active_count += 1;
        Some(ActiveGuard {
            state: Arc::clone(self),
            active: true,
        })
    }

    fn on_upgrade(&self) {
        let mut guard = self.inner.lock().expect("http1 timeout lock poisoned");
        guard.phase = Http1Phase::Bypassed;
        guard.deadline = None;
        guard.waker = None;
    }
}

struct ActiveGuard {
    state: Arc<Http1TimeoutState>,
    active: bool,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut guard = self
            .state
            .inner
            .lock()
            .expect("http1 timeout lock poisoned");
        guard.active_count = guard.active_count.saturating_sub(1);
        if guard.active_count == 0 && guard.phase == Http1Phase::Active {
            guard.phase = Http1Phase::Idle;
            guard.deadline = if self.state.idle_timeout.is_zero() {
                None
            } else {
                Some(Instant::now() + self.state.idle_timeout)
            };
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
        }
    }
}

/// Stream wrapper enforcing per-phase HTTP/1 timeouts: `read_header_timeout` while
/// reading request headers (including subsequent keep-alive requests) and `idle_timeout`
/// between requests, while bypassing active requests, upgrades, and HTTP/2 connections.
pub struct Http1TimeoutStream<S> {
    inner: S,
    state: Arc<Http1TimeoutState>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    armed_deadline: Option<Instant>,
    preface_buf: [u8; 24],
    preface_len: usize,
    preface_checked: bool,
}

impl<S> Http1TimeoutStream<S> {
    fn new(inner: S, state: Arc<Http1TimeoutState>) -> Self {
        Self {
            inner,
            state,
            sleep: None,
            armed_deadline: None,
            preface_buf: [0; 24],
            preface_len: 0,
            preface_checked: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Http1TimeoutStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                if filled.len() > before {
                    let newly_read = &filled[before..];
                    let this = &mut *self;
                    this.state.on_read_bytes(
                        newly_read,
                        &mut this.preface_buf,
                        &mut this.preface_len,
                        &mut this.preface_checked,
                    );
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                let (phase, deadline) = self.state.poll_pending_deadline(cx);
                let Some(target) = deadline else {
                    self.armed_deadline = None;
                    return Poll::Pending;
                };
                if self.armed_deadline != Some(target) {
                    self.armed_deadline = Some(target);
                    let tokio_deadline = tokio::time::Instant::from_std(target);
                    match self.sleep.as_mut() {
                        Some(sleep) => sleep.as_mut().reset(tokio_deadline),
                        None => {
                            self.sleep = Some(Box::pin(tokio::time::sleep_until(tokio_deadline)))
                        }
                    }
                }
                if let Some(sleep) = self.sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    let msg = match phase {
                        Http1Phase::Idle => "idle timeout",
                        _ => "read header timeout",
                    };
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, msg)));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Http1TimeoutStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.state.on_write_progress();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Service wrapper coordinating HTTP/1 active, idle, upgrade, and HTTP/2 state with
/// `Http1TimeoutStream`.
#[derive(Clone)]
pub struct Http1TimeoutService<S> {
    inner: S,
    state: Arc<Http1TimeoutState>,
}

impl<S> Http1TimeoutService<S> {
    fn new(inner: S, state: Arc<Http1TimeoutState>) -> Self {
        Self { inner, state }
    }
}

/// Future returned by `Http1TimeoutService`.
pub struct Http1TimeoutFuture<F> {
    inner: F,
    state: Arc<Http1TimeoutState>,
    guard: Option<ActiveGuard>,
}

impl<F, ResBody, E> Future for Http1TimeoutFuture<F>
where
    F: Future<Output = Result<axum::http::Response<ResBody>, E>>,
    ResBody: axum::body::HttpBody + Send + 'static,
{
    type Output = Result<
        axum::http::Response<
            http_body_util::combinators::UnsyncBoxBody<ResBody::Data, ResBody::Error>,
        >,
        E,
    >;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `inner` is structurally pinned while `state` and `guard` are never pinned.
        let this = unsafe { self.get_unchecked_mut() };
        let inner = unsafe { Pin::new_unchecked(&mut this.inner) };
        let res = match inner.poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(res) => res,
        };
        let guard = this.guard.take();
        let res = res.map(|response| {
            let is_upgrade = response.status() == axum::http::StatusCode::SWITCHING_PROTOCOLS;
            let guard = if is_upgrade {
                this.state.on_upgrade();
                drop(guard);
                None
            } else {
                guard
            };
            response.map(|body| {
                use http_body_util::BodyExt;
                // Keep ActiveGuard alive until the response body finishes or is dropped.
                body.map_frame(move |frame| {
                    let _ = &guard;
                    frame
                })
                .boxed_unsync()
            })
        });
        Poll::Ready(res)
    }
}

impl<S, ReqBody, ResBody> tower::Service<axum::http::Request<ReqBody>> for Http1TimeoutService<S>
where
    S: tower::Service<axum::http::Request<ReqBody>, Response = axum::http::Response<ResBody>>,
    ResBody: axum::body::HttpBody + Send + 'static,
{
    type Response = axum::http::Response<
        http_body_util::combinators::UnsyncBoxBody<ResBody::Data, ResBody::Error>,
    >;
    type Error = S::Error;
    type Future = Http1TimeoutFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<ReqBody>) -> Self::Future {
        let is_h2 = req.version() == axum::http::Version::HTTP_2;
        let guard = self.state.on_request_start(is_h2);
        Http1TimeoutFuture {
            inner: self.inner.call(req),
            state: Arc::clone(&self.state),
            guard,
        }
    }
}

/// `axum_server::accept::Accept` wrapper that enforces `ConnectionLimiter`,
/// `READ_HEADER_TIMEOUT`, and `IDLE_TIMEOUT` across plain HTTP, manual TLS, and auto-TLS servers.
#[derive(Clone)]
pub struct LimitAcceptor<A> {
    inner: A,
    limiter: ConnectionLimiter,
    read_header_timeout: Duration,
    idle_timeout: Duration,
}

impl<A> LimitAcceptor<A> {
    pub fn new(inner: A, limiter: ConnectionLimiter, read_header_timeout: Duration) -> Self {
        Self {
            inner,
            limiter,
            read_header_timeout,
            idle_timeout: IDLE_TIMEOUT,
        }
    }

    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }
}

impl<A, I, S> Accept<I, S> for LimitAcceptor<A>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
    A: Accept<LimitStream<I>, S> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A::Service: Send + 'static,
{
    type Stream = Http1TimeoutStream<A::Stream>;
    type Service = Http1TimeoutService<A::Service>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let limiter = self.limiter.clone();
        let inner = self.inner.clone();
        let read_header_timeout = self.read_header_timeout;
        let idle_timeout = self.idle_timeout;
        Box::pin(async move {
            let permit = limiter.acquire().await;
            let limited = LimitStream::new(stream, permit, read_header_timeout);
            let (accepted_stream, accepted_service) = inner.accept(limited, service).await?;
            let state = Arc::new(Http1TimeoutState::new(read_header_timeout, idle_timeout));
            Ok((
                Http1TimeoutStream::new(accepted_stream, Arc::clone(&state)),
                Http1TimeoutService::new(accepted_service, state),
            ))
        })
    }
}

/// `axum_server::accept::Accept` wrapper that disables Nagle's algorithm (`TCP_NODELAY`)
/// on accepted `TcpStream` connections to avoid 40 ms delayed-ACK stalls on streamed responses.
#[derive(Clone)]
pub struct NoDelayAcceptor<A> {
    inner: A,
}

impl<A> NoDelayAcceptor<A> {
    pub fn new(inner: A) -> Self {
        Self { inner }
    }
}

impl<A, S> Accept<TcpStream, S> for NoDelayAcceptor<A>
where
    A: Accept<TcpStream, S> + Clone + Send + Sync + 'static,
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future = A::Future;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let _ = stream.set_nodelay(true);
        self.inner.accept(stream, service)
    }
}

/// Acceptor wrapper for `auto_tls` that starts with the primary ACME acceptor and can
/// seamlessly swap to a TLS-ALPN-01 fallback acceptor if HTTP-01 validation fails.
#[derive(Clone)]
struct SwappableAcmeAcceptor {
    inner: Arc<StdRwLock<rustls_acme::axum::AxumAcceptor>>,
}

impl SwappableAcmeAcceptor {
    fn new(acceptor: rustls_acme::axum::AxumAcceptor) -> Self {
        Self {
            inner: Arc::new(StdRwLock::new(acceptor)),
        }
    }

    fn swap(&self, next: rustls_acme::axum::AxumAcceptor) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = next;
        }
    }
}

impl<I, S> Accept<I, S> for SwappableAcmeAcceptor
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = <rustls_acme::axum::AxumAcceptor as Accept<I, S>>::Stream;
    type Service = S;
    type Future = <rustls_acme::axum::AxumAcceptor as Accept<I, S>>::Future;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let acc = self.inner.read().expect("acme acceptor lock poisoned").clone();
        acc.accept(stream, service)
    }
}

/// Build a default Axum router backed by an empty in-memory server backend.
pub fn build_router() -> Router {
    let default_cfg = Configuration {
        api: ApiConfig {
            host: "0.0.0.0".to_string(),
            port: 8080,
            upload_limit: 100,
            ..Default::default()
        },
        system: SystemConfig {
            root_directory: "/var/lib/pterodactyl".into(),
            log_directory: "/var/log/pterodactyl".into(),
            data: "/var/lib/pterodactyl/volumes".into(),
            archive_directory: "/var/lib/pterodactyl/archives".into(),
            backup_directory: "/var/lib/pterodactyl/backups".into(),
            sftp: SftpConfig {
                bind_address: "0.0.0.0".to_string(),
                bind_port: 2022,
                read_only: false,
                ..Default::default()
            },
            ..Default::default()
        },
        docker: DockerConfig {
            socket: "/var/run/docker.sock".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let backend = Arc::new(InMemoryServerBackend::new(
        default_cfg.system.data.clone(),
        default_cfg.system.backup_directory.clone(),
    ));
    build_router_with_state(RouterState::new(default_cfg, backend))
}

/// Build the full Wings Axum router with the given `RouterState`.
pub fn build_router_with_state(state: RouterState) -> Router {
    tokens::boot_time_secs();
    let server_files_routes = Router::new()
        .route("/contents", get(handlers::get_server_file_contents))
        .route("/list-directory", get(handlers::get_server_list_directory))
        .route("/rename", put(handlers::put_server_rename_files))
        .route("/copy", post(handlers::post_server_copy_file))
        .route(
            "/write",
            post(handlers::post_server_write_file).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/create-directory",
            post(handlers::post_server_create_directory),
        )
        .route("/delete", post(handlers::post_server_delete_files))
        .route("/compress", post(handlers::post_server_compress_files))
        .route("/decompress", post(handlers::post_server_decompress_files))
        .route("/chmod", post(handlers::post_server_chmod_file))
        .route(
            "/pull",
            get(handlers::get_server_pulling_files)
                .post(handlers::post_server_pull_remote_file)
                .route_layer(axum_mw::from_fn_with_state(
                    state.clone(),
                    middleware::remote_download_enabled,
                )),
        )
        .route(
            "/pull/{download}",
            delete(handlers::delete_server_pull_remote_file).route_layer(
                axum_mw::from_fn_with_state(state.clone(), middleware::remote_download_enabled),
            ),
        );

    let server_backup_routes = Router::new()
        .route("/", post(handlers::post_server_backup))
        .route(
            "/{backup}/restore",
            post(handlers::post_server_restore_backup),
        )
        .route("/{backup}", delete(handlers::delete_server_backup));

    let server_routes = Router::new()
        .route(
            "/",
            get(handlers::get_server).delete(handlers::delete_server),
        )
        .route("/logs", get(handlers::get_server_logs))
        .route("/power", post(handlers::post_server_power))
        .route("/commands", post(handlers::post_server_commands))
        .route("/install", post(handlers::post_server_install))
        .route("/reinstall", post(handlers::post_server_reinstall))
        .route("/sync", post(handlers::post_server_sync))
        .route("/ws/deny", post(handlers::post_server_deny_ws_tokens))
        .route(
            "/transfer",
            post(handlers::post_server_transfer).delete(handlers::delete_server_transfer),
        )
        .nest("/files", server_files_routes)
        .nest("/backup", server_backup_routes)
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::server_exists,
        ));

    let protected_routes = Router::new()
        .route("/api/update", post(handlers::post_update_configuration))
        .route("/api/system", get(handlers::get_system_information))
        .route(
            "/api/servers",
            get(handlers::get_all_servers).post(handlers::post_create_server),
        )
        .route("/api/transfers/{server}", delete(handlers::delete_transfer))
        .route(
            "/api/deauthorize-user",
            post(handlers::post_deauthorize_user),
        )
        .nest("/api/servers/{server}", server_routes)
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::require_authorization,
        ));

    Router::new()
        // Signed URL routes
        .route("/download/backup", get(handlers::get_download_backup))
        .route("/download/file", get(handlers::get_download_file))
        .route(
            "/upload/file",
            post(handlers::post_server_upload_files).layer(DefaultBodyLimit::disable()),
        )
        // Public JWT routes
        .route(
            "/api/servers/{server}/ws",
            get(websocket::get_server_websocket).route_layer(axum_mw::from_fn_with_state(
                state.clone(),
                middleware::server_exists,
            )),
        )
        .route(
            "/api/transfers",
            post(handlers::post_transfers).layer(DefaultBodyLimit::disable()),
        )
        .merge(protected_routes)
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::set_access_control_headers,
        ))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::log_requests,
        ))
        .layer(axum_mw::from_fn(middleware::attach_request_id))
        .layer(axum_mw::from_fn(middleware::limit_unauthenticated))
        .with_state(state)
}

/// Start the HTTP/WebSocket API server using a pre-built `RouterState` and wait for shutdown signal.
pub async fn serve_with_state(state: RouterState) -> anyhow::Result<()> {
    let (addr, ssl_enabled, cert_path, key_path, auto_tls, tls_hostname, cache) = {
        let cfg = state.config.read().await;
        let addr: SocketAddr = format!("{}:{}", cfg.api.host, cfg.api.port).parse()?;
        (
            addr,
            cfg.api.ssl.enabled,
            cfg.api.ssl.cert.clone(),
            cfg.api.ssl.key.clone(),
            cfg.auto_tls,
            cfg.tls_hostname.clone(),
            cfg.system.root_directory.join(".tls-cache"),
        )
    };
    let app = build_router_with_state(state);
    let (http_limit, _) = connection_limits();
    let limiter = ConnectionLimiter::new(http_limit, "http");

    if auto_tls || ssl_enabled {
        // Install rustls aws-lc-rs crypto provider upfront for BOTH auto-TLS and manual TLS.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        if auto_tls {
            use futures_util::StreamExt;
            use rustls_acme::{AcmeConfig, UseChallenge, caches::DirCache};
            anyhow::ensure!(!tls_hostname.is_empty(), "automatic TLS requires a hostname");
            tokio::fs::create_dir_all(&cache).await?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tokio::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).await?;
            }
            let http = TcpListener::bind("0.0.0.0:80").await;
            let http_available = http.is_ok();
            let primary_challenge = if http_available {
                UseChallenge::Http01
            } else {
                tracing::warn!("port 80 unavailable, using TLS-ALPN-01 on the API listener");
                UseChallenge::TlsAlpn01
            };
            let mut acme = AcmeConfig::new([tls_hostname.clone()])
                .cache(DirCache::new(cache.clone()))
                .directory_lets_encrypt(true)
                .challenge_type(primary_challenge)
                .state();
            if let Ok(listener) = http {
                let challenges = Router::new().route_service(
                    "/.well-known/acme-challenge/{token}",
                    acme.http01_challenge_tower_service(),
                );
                let http_handle = axum_server::Handle::new();
                let http_shutdown = http_handle.clone();
                tokio::spawn(async move {
                    shutdown_signal().await;
                    http_shutdown.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
                });
                let std_listener = listener.into_std()?;
                let http_limiter = ConnectionLimiter::new(http_limit, "acme-http");
                tokio::spawn(async move {
                    match axum_server::from_tcp(std_listener) {
                        Ok(server) => {
                            if let Err(err) = server
                                .acceptor(NoDelayAcceptor::new(LimitAcceptor::new(
                                    DefaultAcceptor::new(),
                                    http_limiter,
                                    READ_HEADER_TIMEOUT,
                                )))
                                .handle(http_handle)
                                .serve(challenges.into_make_service())
                                .await
                            {
                                tracing::error!(%err, "ACME HTTP listener failed");
                            }
                        }
                        Err(err) => tracing::error!(%err, "failed to configure ACME HTTP listener"),
                    }
                });
            }

            let swappable = SwappableAcmeAcceptor::new(
                acme.axum_acceptor(acme.default_rustls_config()),
            );
            let fallback_swappable = swappable.clone();
            let handle = axum_server::Handle::new();
            let shutdown = handle.clone();
            let worker = tokio::spawn(async move {
                let mut switched_to_alpn = !http_available;
                while let Some(event) = acme.next().await {
                    if let Err(err) = event {
                        tracing::error!(%err, "ACME certificate request failed");
                        // If port 80 bound locally but HTTP-01 failed externally, fall back
                        // concurrently to TLS-ALPN-01 on the main HTTPS listener.
                        if !switched_to_alpn {
                            switched_to_alpn = true;
                            tracing::warn!(
                                "HTTP-01 validation failed; switching auto-TLS listener to TLS-ALPN-01"
                            );
                            let mut alpn_acme = AcmeConfig::new([tls_hostname.clone()])
                                .cache(DirCache::new(cache.clone()))
                                .directory_lets_encrypt(true)
                                .challenge_type(UseChallenge::TlsAlpn01)
                                .state();
                            fallback_swappable.swap(
                                alpn_acme.axum_acceptor(alpn_acme.default_rustls_config()),
                            );
                            tokio::spawn(async move {
                                while let Some(ev) = alpn_acme.next().await {
                                    if let Err(e) = ev {
                                        tracing::error!(%e, "ACME TLS-ALPN-01 request failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            tokio::spawn(async move {
                shutdown_signal().await;
                shutdown.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
            });
            tracing::info!(%addr, "API server listening with auto-TLS");
            let result = axum_server::bind(addr)
                .acceptor(NoDelayAcceptor::new(LimitAcceptor::new(
                    swappable,
                    limiter,
                    READ_HEADER_TIMEOUT,
                )))
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await;
            worker.abort();
            return Ok(result?);
        }

        let tls_config = load_rustls_config(&cert_path, &key_path).await?;
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            shutdown_handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
        });
        tracing::info!(%addr, "API server listening with TLS");
        let tls_acceptor = axum_server::tls_rustls::RustlsAcceptor::new(tls_config);
        axum_server::bind(addr)
            .acceptor(NoDelayAcceptor::new(LimitAcceptor::new(
                tls_acceptor,
                limiter,
                READ_HEADER_TIMEOUT,
            )))
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            shutdown_handle.graceful_shutdown(Some(GRACEFUL_SHUTDOWN_TIMEOUT));
        });
        tracing::info!(%addr, "API server listening");
        axum_server::bind(addr)
            .acceptor(NoDelayAcceptor::new(LimitAcceptor::new(
                DefaultAcceptor::new(),
                limiter,
                READ_HEADER_TIMEOUT,
            )))
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    }
    Ok(())
}

async fn load_rustls_config(
    cert_path: &str,
    key_path: &str,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    if cert_path.is_empty() || key_path.is_empty() {
        anyhow::bail!("TLS is enabled (api.ssl.enabled = true) but cert or key path is empty");
    }
    if !std::path::Path::new(cert_path).exists() {
        anyhow::bail!("TLS certificate file does not exist: {cert_path}");
    }
    if !std::path::Path::new(key_path).exists() {
        anyhow::bail!("TLS key file does not exist: {key_path}");
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    Ok(axum_server::tls_rustls::RustlsConfig::from_pem_file(cert_path, key_path).await?)
}

/// Start the HTTP/WebSocket API server with a custom `ServerBackend` and wait for shutdown signal.
pub async fn serve_with_backend(
    cfg: Configuration,
    backend: Arc<dyn state::ServerBackend>,
) -> anyhow::Result<()> {
    let state = RouterState::new(cfg, backend);
    serve_with_state(state).await
}

/// Start the HTTP/WebSocket API server and wait for shutdown signal.
pub async fn serve(cfg: Configuration) -> anyhow::Result<()> {
    let backend = Arc::new(InMemoryServerBackend::new(
        cfg.system.data.clone(),
        cfg.system.backup_directory.clone(),
    ));
    serve_with_backend(cfg, backend).await
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM listener");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use http_body_util::BodyExt;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tempfile::TempDir;
    use tower::ServiceExt;

    use crate::router::state::ServerBackend;
    use crate::router::tokens::{BackupPayload, FilePayload, TransferPayload, sign_token};

    fn test_config(dir: &TempDir) -> Configuration {
        Configuration {
            uuid: "node-1".to_string(),
            token_id: "tok-id".to_string(),
            token: "daemon-secret-token".to_string(),
            api: ApiConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
                upload_limit: 10,
                ..Default::default()
            },
            system: SystemConfig {
                root_directory: dir.path().to_path_buf(),
                log_directory: dir.path().join("logs"),
                data: dir.path().join("volumes"),
                archive_directory: dir.path().join("archives"),
                backup_directory: dir.path().join("backups"),
                sftp: SftpConfig {
                    bind_address: "127.0.0.1".to_string(),
                    bind_port: 2022,
                    read_only: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            docker: DockerConfig {
                socket: "/var/run/docker.sock".to_string(),
                ..Default::default()
            },
            remote: "https://panel.example.com".to_string(),
            ..Default::default()
        }
    }

    async fn setup_app() -> (TempDir, Arc<InMemoryServerBackend>, Router) {
        let dir = TempDir::new().unwrap();
        let cfg = test_config(&dir);
        let backend = Arc::new(InMemoryServerBackend::new(
            cfg.system.data.clone(),
            cfg.system.backup_directory.clone(),
        ));
        backend
            .insert_server("srv-1", false, vec!["*.secret".to_string()])
            .await;
        let state = RouterState::new(cfg, backend.clone());
        let app = build_router_with_state(state);
        (dir, backend, app)
    }

    #[tokio::test]
    async fn panel_updates_persist_rotate_and_preserve_local_settings() {
        let dir = TempDir::new().unwrap();
        let mut cfg = test_config(&dir);
        let path = dir.path().join("config.yml");
        cfg.path = Some(path.clone());
        cfg.api.ssl.cert = "custom.pem".into();
        let backend = Arc::new(InMemoryServerBackend::new(cfg.system.data.clone(), cfg.system.backup_directory.clone()));
        let state = RouterState::new(cfg, backend);
        let app = build_router_with_state(state.clone());
        let update = |token: &str, body: &'static str| Request::post("/api/update")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body)).unwrap();
        let res = app.clone().oneshot(update("daemon-secret-token",
            r#"{"token":"rotated","api":{"upload_limit":42,"ssl":{"cert":"ignored.pem"}},"system":{"sftp":{"bind_port":2023}}}"#)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(state.daemon_token(), "rotated");
        let saved: Configuration = serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.api.upload_limit, 42);
        assert_eq!(saved.api.ssl.cert, "custom.pem");
        assert_eq!(saved.system.sftp.bind_port, 2023);
        assert_eq!(saved.api.port, 8080);
        let res = app.oneshot(update("rotated", r#"{"token":""}"#)).await.unwrap();
        assert!(!res.status().is_success());
        assert_eq!(state.daemon_token(), "rotated");
    }

    #[tokio::test]
    async fn cancelling_an_active_transfer_interrupts_body_read() {
        let dir = TempDir::new().unwrap();
        let cfg = test_config(&dir);
        let backend = Arc::new(InMemoryServerBackend::new(cfg.system.data.clone(), cfg.system.backup_directory.clone()));
        let state = RouterState::new(cfg, backend);
        let active = state.incoming.clone();
        let app = build_router_with_state(state);
        let id = uuid::Uuid::new_v4().to_string();
        let jwt = sign_token(&TransferPayload {
            sub: id.clone(), iat: None, exp: Some(now_secs()+300), scope: "transfer".into(),
        }, "daemon-secret-token").unwrap();
        let body = Body::from_stream(futures_util::stream::pending::<Result<bytes::Bytes, std::io::Error>>());
        let request = Request::post("/api/transfers").header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=test").body(body).unwrap();
        let pending = tokio::spawn(app.clone().oneshot(request));
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while active.get(&id).is_none() { tokio::task::yield_now().await; }
            let res = app.oneshot(Request::delete(format!("/api/transfers/{id}"))
                .header(header::AUTHORIZATION, "Bearer daemon-secret-token").body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::ACCEPTED);
            assert_eq!(pending.await.unwrap().unwrap().status(), StatusCode::CONFLICT);
            assert!(active.get(&id).is_none());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn transfers_require_a_matching_checksum_and_active_cancellation() {
        let (_dir, backend, app) = setup_app().await;
        let id = uuid::Uuid::new_v4().to_string();
        let jwt = sign_token(&TransferPayload {
            sub: id.clone(), iat: Some(now_secs()+1), exp: Some(now_secs()+300), scope: "transfer".into(),
        }, "daemon-secret-token").unwrap();
        for (checksum, expected) in [(String::new(), StatusCode::INTERNAL_SERVER_ERROR),
            ("0".repeat(64), StatusCode::INTERNAL_SERVER_ERROR),
            (crate::server::transfer::sha256_hex(b"abc"), StatusCode::OK)] {
            let mut body = String::from("--test\r\nContent-Disposition: form-data; name=\"archive\"\r\n\r\nabc\r\n");
            if !checksum.is_empty() {
                body.push_str(&format!("--test\r\nContent-Disposition: form-data; name=\"checksum\"\r\n\r\n{checksum}\r\n"));
            }
            body.push_str("--test--\r\n");
            let req = Request::post("/api/transfers").header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(header::CONTENT_TYPE, "multipart/form-data; boundary=test").body(Body::from(body)).unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), expected);
            assert_eq!(backend.server_exists(&id).await, expected == StatusCode::OK);
        }
        let res = app.oneshot(Request::delete(format!("/api/transfers/{id}"))
            .header(header::AUTHORIZATION, "Bearer daemon-secret-token").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[tokio::test]
    async fn bearer_auth_middleware_enforces_tokens() {
        let (_dir, _backend, app) = setup_app().await;

        // Missing header -> 401
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/system")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(res.headers().contains_key(header::WWW_AUTHENTICATE));
        assert!(res.headers().contains_key("x-request-id"));

        // Wrong token -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/system")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Valid token -> 200
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/system?v=2")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn server_lifecycle_power_and_commands() {
        let (_dir, _backend, app) = setup_app().await;

        // Unknown server -> 404
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/servers/unknown")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Power start -> 202
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/servers/srv-1/power")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"action":"start"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Send command -> 204
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/servers/srv-1/commands")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"commands":["say hello"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // Read logs -> contains "say hello"
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/servers/srv-1/logs?size=10")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("say hello"));
    }

    #[tokio::test]
    async fn file_endpoints_and_security_checks() {
        let (_dir, _backend, app) = setup_app().await;

        // Write file -> 204
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/servers/srv-1/files/write?file=/hello.txt")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::from("world"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // Read file -> 200 "world"
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/servers/srv-1/files/contents?file=/hello.txt")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"world");

        // Denylisted file -> 403
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/servers/srv-1/files/write?file=/db.secret")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::from("nope"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Path traversal -> 403
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/servers/srv-1/files/contents?file=../../etc/passwd")
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn signed_download_file_and_one_time_replay_protection() {
        let (_dir, backend, app) = setup_app().await;
        backend
            .write_file("srv-1", "config.yml", b"port: 25565".to_vec())
            .await
            .unwrap();

        let now = now_secs();
        let payload = FilePayload {
            jti: "jti-dl".to_string(),
            iat: Some(now + 1),
            exp: Some(now + 300),
            scope: "file-download".to_string(),
            file_path: "config.yml".to_string(),
            server_uuid: "srv-1".to_string(),
            user_uuid: "usr-1".to_string(),
            unique_id: uuid::Uuid::new_v4().to_string(),
        };
        let jwt = sign_token(&payload, "daemon-secret-token").unwrap();

        // First download succeeds
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/download/file?token={jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"port: 25565");

        // Replay is rejected with 404
        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/download/file?token={jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn backup_and_transfer_endpoints_work() {
        let (_dir, backend, app) = setup_app().await;
        let backup_id = uuid::Uuid::new_v4().to_string();
        backend
            .create_backup("srv-1", "wings", &backup_id, "")
            .await
            .unwrap();

        let now = now_secs();
        let b_payload = BackupPayload {
            jti: "jti-bk".to_string(),
            iat: Some(now + 1),
            exp: Some(now + 300),
            scope: "backup-download".to_string(),
            server_uuid: "srv-1".to_string(),
            user_uuid: "usr-1".to_string(),
            backup_uuid: backup_id.clone(),
            unique_id: uuid::Uuid::new_v4().to_string(),
        };
        let b_jwt = sign_token(&b_payload, "daemon-secret-token").unwrap();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/download/backup?token={b_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Delete backup -> 204
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/servers/srv-1/backup/{backup_id}"))
                    .header(header::AUTHORIZATION, "Bearer daemon-secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        // Transfer JWT validation on POST /api/transfers without auth -> 401
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/transfers")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Wrong scope -> 403
        let bad_transfer = TransferPayload {
            sub: uuid::Uuid::new_v4().to_string(),
            iat: Some(now + 1),
            exp: Some(now + 300),
            scope: "websocket".to_string(),
        };
        let bad_jwt = sign_token(&bad_transfer, "daemon-secret-token").unwrap();
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/transfers")
                    .header(header::AUTHORIZATION, format!("Bearer {bad_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn tls_config_loads_a_real_certificate_and_key() {
        let tmp = TempDir::new().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = tmp.path().join("cert.pem");
        let key = tmp.path().join("key.pem");
        std::fs::write(&cert, generated.cert.pem()).unwrap();
        std::fs::write(&key, generated.key_pair.serialize_pem()).unwrap();
        load_rustls_config(cert.to_str().unwrap(), key.to_str().unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn tls_config_loader_validates_cert_and_key_paths() {
        assert!(load_rustls_config("", "").await.is_err());
        assert!(
            load_rustls_config("/nonexistent/cert.pem", "/nonexistent/key.pem")
                .await
                .is_err()
        );
    }

    #[test]
    fn connection_limits_returns_positive_bounds() {
        let (http, sftp) = connection_limits();
        assert!(http > 0);
        assert!(sftp > 0);
    }

    #[tokio::test]
    async fn connection_limiter_bounds_and_releases_permits() {
        let limiter = ConnectionLimiter::new(2, "test-http");
        assert_eq!(limiter.limit(), 2);
        let p1 = limiter.acquire().await;
        let p2 = limiter.acquire().await;
        assert_eq!(limiter.available(), 0);

        let waiting = limiter.clone();
        let handle = tokio::spawn(async move { waiting.acquire().await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!handle.is_finished());

        drop(p1);
        let _p3 = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();
        drop(p2);
        assert_eq!(limiter.available(), 1);
    }

    #[tokio::test]
    async fn limit_stream_enforces_initial_header_timeout() {
        use tokio::io::AsyncReadExt;

        let limiter = ConnectionLimiter::new(2, "hdr-test");
        let permit = limiter.acquire().await;
        let (_client, server) = tokio::io::duplex(64);
        let mut limited = LimitStream::new(server, permit, Duration::from_millis(40));
        let mut buf = [0u8; 16];
        let err = limited.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn plain_http_with_limit_acceptor_serves_and_shuts_down_gracefully() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/health", get(|| async { StatusCode::OK }));
        let handle = axum_server::Handle::new();
        let shutdown = handle.clone();
        let limiter = ConnectionLimiter::new(4, "plain-test");
        let server_task = tokio::spawn(async move {
            axum_server::from_tcp(listener)
                .unwrap()
                .acceptor(LimitAcceptor::new(
                    DefaultAcceptor::new(),
                    limiter,
                    READ_HEADER_TIMEOUT,
                ))
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });

        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let res = client
            .get(format!("http://{addr}/health"))
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        drop(res);
        shutdown.graceful_shutdown(Some(Duration::from_secs(1)));
        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    fn spawn_plain_timeout_server(
        app: Router,
        read_header_timeout: Duration,
        idle_timeout: Duration,
    ) -> (
        SocketAddr,
        axum_server::Handle<SocketAddr>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = axum_server::Handle::new();
        let server_handle = handle.clone();
        let limiter = ConnectionLimiter::new(16, "plain-timeout-test");
        let task = tokio::spawn(async move {
            axum_server::from_tcp(listener)
                .unwrap()
                .acceptor(
                    LimitAcceptor::new(DefaultAcceptor::new(), limiter, read_header_timeout)
                        .with_idle_timeout(idle_timeout),
                )
                .handle(server_handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
        (addr, handle, task)
    }

    async fn spawn_tls_timeout_server(
        app: Router,
        read_header_timeout: Duration,
        idle_timeout: Duration,
    ) -> (
        SocketAddr,
        axum_server::Handle<SocketAddr>,
        tokio::task::JoinHandle<()>,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let tmp = TempDir::new().unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.key_pair.serialize_pem()).unwrap();
        let tls_config = load_rustls_config(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .await
        .unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = axum_server::Handle::new();
        let server_handle = handle.clone();
        let limiter = ConnectionLimiter::new(16, "tls-timeout-test");
        let tls_acceptor = axum_server::tls_rustls::RustlsAcceptor::new(tls_config);
        let task = tokio::spawn(async move {
            let _keep_tmp = tmp;
            axum_server::from_tcp(listener)
                .unwrap()
                .acceptor(
                    LimitAcceptor::new(tls_acceptor, limiter, read_header_timeout)
                        .with_idle_timeout(idle_timeout),
                )
                .handle(server_handle)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
        (addr, handle, task, generated.cert.der().clone())
    }

    async fn read_async_http_head(stream: &mut TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF before response headers");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return String::from_utf8_lossy(&buf).into_owned();
            }
        }
    }

    fn read_std_http_head<R: std::io::Read>(reader: &mut R) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            assert!(n > 0, "unexpected EOF before response headers");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return String::from_utf8_lossy(&buf).into_owned();
            }
        }
    }

    async fn expect_async_eof(stream: &mut TcpStream, wait_limit: Duration) {
        use tokio::io::AsyncReadExt;

        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(wait_limit, stream.read(&mut buf))
            .await
            .expect("connection did not close within timeout");
        match res {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("expected connection close, got {n} unexpected bytes"),
        }
    }

    #[tokio::test]
    async fn plain_http1_keepalive_idle_and_second_request_header_timeouts() {
        use tokio::io::AsyncWriteExt;

        let app = Router::new().route("/health", get(|| async { StatusCode::OK }));
        let (addr, handle, server_task) = spawn_plain_timeout_server(
            app,
            Duration::from_millis(80),
            Duration::from_millis(320),
        );

        // 1. Second request succeeds after an idle gap longer than read_header_timeout (80ms)
        //    but shorter than idle_timeout (320ms).
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert!(read_async_http_head(&mut s1).await.starts_with("HTTP/1.1 200 OK"));

        tokio::time::sleep(Duration::from_millis(130)).await;
        s1.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert!(read_async_http_head(&mut s1).await.starts_with("HTTP/1.1 200 OK"));
        drop(s1);

        // 2. Partial second request header after idle triggers read_header_timeout (80ms)
        //    before idle_timeout (320ms) would elapse.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert!(read_async_http_head(&mut s2).await.starts_with("HTTP/1.1 200 OK"));

        tokio::time::sleep(Duration::from_millis(120)).await;
        let t_partial = Instant::now();
        s2.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        expect_async_eof(&mut s2, Duration::from_millis(170)).await;
        assert!(t_partial.elapsed() >= Duration::from_millis(50));

        // 3. Idle connection with no second request closes after idle_timeout (320ms).
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        s3.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert!(read_async_http_head(&mut s3).await.starts_with("HTTP/1.1 200 OK"));
        let t_idle = Instant::now();
        expect_async_eof(&mut s3, Duration::from_millis(600)).await;
        assert!(t_idle.elapsed() >= Duration::from_millis(260));

        // 4. Partial initial request header closes after read_header_timeout (80ms).
        let mut s4 = TcpStream::connect(addr).await.unwrap();
        s4.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        expect_async_eof(&mut s4, Duration::from_millis(220)).await;

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn tls_http1_keepalive_idle_and_second_request_header_timeouts() {
        let app = Router::new().route("/health", get(|| async { StatusCode::OK }));
        let (addr, handle, server_task, cert_der) = spawn_tls_timeout_server(
            app,
            Duration::from_millis(80),
            Duration::from_millis(320),
        )
        .await;

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );

        let cfg1 = Arc::clone(&client_config);
        tokio::task::spawn_blocking(move || {
            use std::io::Write;

            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut conn = rustls::ClientConnection::new(cfg1, server_name).unwrap();
            let mut tcp = std::net::TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);

            // 1. Second request after idle > read_header_timeout succeeds over TLS.
            tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            assert!(read_std_http_head(&mut tls).starts_with("HTTP/1.1 200 OK"));
            std::thread::sleep(Duration::from_millis(130));
            tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            assert!(read_std_http_head(&mut tls).starts_with("HTTP/1.1 200 OK"));
        })
        .await
        .unwrap();

        let cfg2 = Arc::clone(&client_config);
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};

            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut conn = rustls::ClientConnection::new(cfg2, server_name).unwrap();
            let mut tcp = std::net::TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_millis(220)))
                .unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);

            // 2. Partial second request header after idle times out at 80ms over TLS.
            tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            assert!(read_std_http_head(&mut tls).starts_with("HTTP/1.1 200 OK"));
            std::thread::sleep(Duration::from_millis(120));
            tls.write_all(b"GET /health HTTP/1.1\r\n").unwrap();
            tls.flush().unwrap();
            let mut buf = [0u8; 32];
            let res = tls.read(&mut buf);
            assert!(matches!(res, Ok(0) | Err(_)), "expected TLS close after header timeout, got {res:?}");
        })
        .await
        .unwrap();

        let cfg3 = client_config;
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};

            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut conn = rustls::ClientConnection::new(cfg3, server_name).unwrap();
            let mut tcp = std::net::TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_millis(650)))
                .unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);

            // 3. Idle TLS keepalive connection closes after idle_timeout (320ms).
            tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            assert!(read_std_http_head(&mut tls).starts_with("HTTP/1.1 200 OK"));
            let t_idle = Instant::now();
            let mut buf = [0u8; 32];
            let res = tls.read(&mut buf);
            assert!(matches!(res, Ok(0) | Err(_)), "expected TLS close after idle timeout, got {res:?}");
            assert!(t_idle.elapsed() >= Duration::from_millis(260));
        })
        .await
        .unwrap();

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn http1_streaming_active_upload_survives_idle_and_header_timeouts() {
        use tokio::io::AsyncWriteExt;

        let app = Router::new().route(
            "/upload",
            post(|body: Body| async move {
                let bytes = body.collect().await.unwrap().to_bytes();
                assert_eq!(bytes.as_ref(), b"helloworld");
                StatusCode::OK
            }),
        );
        let (addr, handle, server_task) = spawn_plain_timeout_server(
            app,
            Duration::from_millis(80),
            Duration::from_millis(180),
        );

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nhello")
            .await
            .unwrap();
        // Pause longer than both read_header_timeout (80ms) and idle_timeout (180ms)
        tokio::time::sleep(Duration::from_millis(260)).await;
        stream.write_all(b"world").await.unwrap();
        assert!(read_async_http_head(&mut stream).await.starts_with("HTTP/1.1 200 OK"));

        // After active upload finishes, idle timeout still applies.
        expect_async_eof(&mut stream, Duration::from_millis(500)).await;

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn http1_websocket_upgrade_survives_idle_timeout() {
        use axum::extract::ws::{Message as WsMessage, WebSocketUpgrade};
        use futures_util::{SinkExt, StreamExt};

        let app = Router::new().route(
            "/ws",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(msg)) = socket.recv().await {
                        if let WsMessage::Text(text) = msg {
                            let _ = socket.send(WsMessage::Text(text)).await;
                        }
                    }
                })
            }),
        );
        let (addr, handle, server_task) = spawn_plain_timeout_server(
            app,
            Duration::from_millis(80),
            Duration::from_millis(150),
        );

        let (mut ws_stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(240)).await;
        ws_stream
            .send(tokio_tungstenite::tungstenite::Message::Text("ping".into()))
            .await
            .unwrap();
        let reply = ws_stream.next().await.unwrap().unwrap();
        assert_eq!(reply.into_text().unwrap().as_str(), "ping");

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn http2_connection_survives_idle_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let app = Router::new().route("/health", get(|| async { StatusCode::OK }));
        let (addr, handle, server_task) = spawn_plain_timeout_server(
            app,
            Duration::from_millis(80),
            Duration::from_millis(150),
        );

        let mut stream = TcpStream::connect(addr).await.unwrap();
        // HTTP/2 client connection preface + empty SETTINGS frame.
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();

        // Read server SETTINGS frame (9-byte header + payload).
        let mut frame_hdr = [0u8; 9];
        stream.read_exact(&mut frame_hdr).await.unwrap();
        assert_eq!(frame_hdr[3], 0x04, "expected HTTP/2 SETTINGS frame");
        let len = ((frame_hdr[0] as usize) << 16)
            | ((frame_hdr[1] as usize) << 8)
            | (frame_hdr[2] as usize);
        if len > 0 {
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).await.unwrap();
        }

        // Sleep longer than both read_header_timeout (80ms) and idle_timeout (150ms).
        tokio::time::sleep(Duration::from_millis(240)).await;

        // Send HTTP/2 PING frame and verify server replies with PING ACK.
        let ping_payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut ping_frame = vec![0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00];
        ping_frame.extend_from_slice(&ping_payload);
        stream.write_all(&ping_frame).await.unwrap();

        loop {
            stream.read_exact(&mut frame_hdr).await.unwrap();
            let plen = ((frame_hdr[0] as usize) << 16)
                | ((frame_hdr[1] as usize) << 8)
                | (frame_hdr[2] as usize);
            let mut payload = vec![0u8; plen];
            if plen > 0 {
                stream.read_exact(&mut payload).await.unwrap();
            }
            if frame_hdr[3] == 0x06 && (frame_hdr[4] & 0x01) != 0 {
                assert_eq!(payload.as_slice(), &ping_payload);
                break;
            }
        }

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn http1_paused_response_body_survives_idle_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let app = Router::new().route(
            "/slow-response",
            get(|| async {
                let body = Body::from_stream(futures_util::stream::unfold(0u8, |step| async move {
                    match step {
                        0 => Some((Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"hello")), 1)),
                        1 => {
                            tokio::time::sleep(Duration::from_millis(260)).await;
                            Some((Ok(bytes::Bytes::from_static(b"world")), 2))
                        }
                        _ => None,
                    }
                }));
                ([(header::CONTENT_LENGTH, "10")], body)
            }),
        );
        let (addr, handle, server_task) = spawn_plain_timeout_server(
            app,
            Duration::from_millis(80),
            Duration::from_millis(180),
        );

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /slow-response HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut raw = Vec::new();
        let mut chunk = [0u8; 512];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF before response headers");
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        assert!(head.starts_with("HTTP/1.1 200 OK"));

        let mut body_buf = raw[header_end..].to_vec();
        while body_buf.len() < 10 {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading paused response body");
            body_buf.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(body_buf.as_slice(), b"helloworld");

        // After the response body finishes, idle timeout still applies.
        expect_async_eof(&mut stream, Duration::from_millis(500)).await;

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }
}
