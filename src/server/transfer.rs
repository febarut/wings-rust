//! Server transfer state, manager, and streaming archive push/pull (matching Go `server/transfer/`).

use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::Poll;
use std::time::Duration;

use chrono::Utc;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::events::{EventBus, ServerEvent};
use crate::server::backup::{
    compression_from_global, restore_from_reader, write_tar_gz_archive,
};
use crate::server::errors::ServerError;
use crate::server::filesystem::Filesystem;
use crate::server::manager::Server;

/// Default transfer progress ticker interval matching Go `server/transfer/source.go:60`.
pub const TRANSFER_PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

/// Transfer response header timeout matching Go `server/transfer/source.go:22`.
pub const TRANSFER_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(5 * 60);

const MAX_TRANSFER_RESPONSE_SIZE: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferStatus {
    Pending,
    Processing,
    Cancelling,
    Cancelled,
    Failed,
    Completed,
}

impl TransferStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Completed => "completed",
        }
    }
}

impl std::fmt::Display for TransferStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Builds a dedicated HTTP client for outgoing server transfers matching Go `transferHTTPClient`:
/// no total request timeout (`Timeout: 0`), no read timeout, and 30s connect timeout.
/// The 5-minute `ResponseHeaderTimeout` is enforced per-request after the multipart upload ends.
/// Does NOT inherit the Panel client's 30s timeout or `--ignore-certificate-errors`.
pub fn build_transfer_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Formats byte sizes matching Go `system.FormatBytes` (`system/utils.go:119-129`).
pub fn format_bytes(b: u64) -> String {
    if b < 1024 {
        return format!("{b} B");
    }
    let units = ['K', 'M', 'G', 'T', 'P', 'E'];
    let mut div: u64 = 1024;
    let mut exp: usize = 0;
    let mut n = b / 1024;
    while n >= 1024 && exp + 1 < units.len() {
        div *= 1024;
        exp += 1;
        n /= 1024;
    }
    format!("{:.1} {}iB", b as f64 / div as f64, units[exp])
}

/// Formats an ASCII progress bar matching Go `internal/progress/progress.go:58-90`.
pub fn format_progress_bar(current: u64, total: u64, width: usize) -> String {
    let ticks = if total == 0 || width == 0 {
        0
    } else {
        let pct = (current as f64 / total as f64) * 100.0;
        let width_pct = 100.0 / width as f64;
        let raw = (pct / width_pct) as isize;
        raw.clamp(0, width as isize) as usize
    };
    let bar = format!("{}{}", "=".repeat(ticks), " ".repeat(width - ticks));
    format!("[{bar}] {} / {}", format_bytes(current), format_bytes(total))
}

/// Represents an active server transfer between nodes.
pub struct Transfer {
    pub server_uuid: String,
    status: Mutex<TransferStatus>,
    events: EventBus,
    cancel: CancellationToken,
}

impl Transfer {
    pub fn new(server_uuid: impl Into<String>, events: EventBus) -> Self {
        Self {
            server_uuid: server_uuid.into(),
            status: Mutex::new(TransferStatus::Pending),
            events,
            cancel: CancellationToken::new(),
        }
    }

    pub fn status(&self) -> TransferStatus {
        *self.status.lock().expect("transfer status lock poisoned")
    }

    pub fn set_status(&self, status: TransferStatus) {
        *self.status.lock().expect("transfer status lock poisoned") = status;
        self.events
            .publish(ServerEvent::TransferStatus(status.as_str().to_string()));
    }

    /// Sends a formatted transfer log line matching Go `server/transfer/transfer.go:109-114`
    /// (`[yellow][bold]<RFC1123> [Transfer System] [Source Node]:[default] <msg>`).
    pub fn send_message(&self, msg: &str) {
        let ts = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
        let formatted = format!("\u{001b}[33;1m{ts} [Transfer System] [Source Node]:\u{001b}[0m {msg}");
        self.events.publish(ServerEvent::TransferLogs(formatted));
    }

    pub fn cancel(&self) {
        let current = self.status();
        if matches!(
            current,
            TransferStatus::Cancelling
                | TransferStatus::Cancelled
                | TransferStatus::Completed
                | TransferStatus::Failed
        ) {
            return;
        }
        self.set_status(TransferStatus::Cancelling);
        self.cancel.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

/// Tracks active transfers indexed by server UUID.
#[derive(Default)]
pub struct TransferManager {
    transfers: RwLock<HashMap<String, Arc<Transfer>>>,
}

impl TransferManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a transfer if no active transfer exists for that server.
    pub fn add(&self, transfer: Arc<Transfer>) -> bool {
        let mut guard = self.transfers.write().expect("transfer manager lock poisoned");
        if guard.contains_key(&transfer.server_uuid) {
            return false;
        }
        guard.insert(transfer.server_uuid.clone(), transfer);
        true
    }

    /// Removes `transfer` only if it is still the registered instance for that server.
    pub fn remove(&self, transfer: &Arc<Transfer>) {
        let mut guard = self.transfers.write().expect("transfer manager lock poisoned");
        if let Some(existing) = guard.get(&transfer.server_uuid) {
            if Arc::ptr_eq(existing, transfer) {
                guard.remove(&transfer.server_uuid);
            }
        }
    }

    pub fn get(&self, server_uuid: &str) -> Option<Arc<Transfer>> {
        self.transfers
            .read()
            .expect("transfer manager lock poisoned")
            .get(server_uuid)
            .cloned()
    }
}

/// Streams `server.filesystem()` as a `.tar.gz` multipart upload (`archive` + SHA-256 `checksum`)
/// to `target_url` with `Authorization: <token>` using a dedicated no-total-timeout HTTP client.
/// Preserves Egg `file_denylist` files, symlinks, file permissions, and `mtime`.
pub async fn archive_and_send(
    server: &Server,
    target_url: &str,
    token: &str,
    _http: &reqwest::Client,
    transfer: &Transfer,
) -> Result<Vec<u8>, ServerError> {
    let client = build_transfer_http_client();
    archive_and_send_with_client(
        server,
        target_url,
        token,
        &client,
        transfer,
        TRANSFER_PROGRESS_INTERVAL,
    )
    .await
}

/// Streams `server.filesystem()` to `target_url` with an explicit HTTP client and progress interval.
pub async fn archive_and_send_with_client(
    server: &Server,
    target_url: &str,
    token: &str,
    http: &reqwest::Client,
    transfer: &Transfer,
    progress_interval: Duration,
) -> Result<Vec<u8>, ServerError> {
    transfer.send_message("Preparing to stream server data to destination...");
    transfer.set_status(TransferStatus::Processing);

    if transfer.is_cancelled() {
        transfer.send_message("Canceled.");
        transfer.set_status(TransferStatus::Cancelled);
        return Err(ServerError::Other("transfer cancelled".to_string()));
    }

    let fs_for_size = server.filesystem().clone();
    let total_size = tokio::task::spawn_blocking(move || fs_for_size.disk_usage(true))
        .await
        .map_err(|e| ServerError::Other(e.to_string()))?
        .map_err(|e| ServerError::Other(format!("transfer: failed to get server disk usage: {e}")))?
        .max(0) as u64;

    transfer.send_message("Streaming archive to destination...");

    let written = Arc::new(AtomicU64::new(0));
    let stream_cancel = CancellationToken::new();
    let progress_done = CancellationToken::new();
    let transfer_cancel = transfer.cancellation_token();

    // Forward transfer cancellation into stream_cancel.
    let forward_cancel = stream_cancel.clone();
    let forward_transfer = transfer_cancel.clone();
    let cancel_forwarder = tokio::spawn(async move {
        forward_transfer.cancelled().await;
        forward_cancel.cancel();
    });

    // Emit periodic upload progress updates matching Go `server/transfer/source.go:49-60`.
    let progress_task = {
        let written_ref = Arc::clone(&written);
        let done_tok = progress_done.clone();
        let cancel_tok = stream_cancel.clone();
        let events = server.events().clone();
        let interval_dur = progress_interval.max(Duration::from_millis(10));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            ticker.tick().await; // skip immediate first tick (matching Go time.NewTicker)
            loop {
                tokio::select! {
                    _ = done_tok.cancelled() => break,
                    _ = cancel_tok.cancelled() => break,
                    _ = ticker.tick() => {
                        let cur = written_ref.load(Ordering::Relaxed);
                        let msg = format!("Uploading {}", format_progress_bar(cur, total_size, 25));
                        let ts = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
                        let formatted = format!("\u{001b}[33;1m{ts} [Transfer System] [Source Node]:\u{001b}[0m {msg}");
                        events.publish(ServerEvent::TransferLogs(formatted));
                    }
                }
            }
        })
    };

    let boundary = format!("----wings-transfer-{}", uuid::Uuid::new_v4().simple());
    let (reader, writer) = tokio::io::duplex(128 * 1024);
    let fs = server.filesystem().clone();
    let marker = boundary.clone();
    let producer_cancel = stream_cancel.clone();
    let producer_progress_done = progress_done.clone();
    let producer_written = Arc::clone(&written);
    let producer_events = server.events().clone();
    let compression = compression_from_global();

    let producer = tokio::task::spawn_blocking(move || -> Result<(), ServerError> {
        let mut writer = tokio_util::io::SyncIoBridge::new(writer);
        write!(
            writer,
            "--{marker}\r\nContent-Disposition: form-data; name=\"archive\"; filename=\"archive.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\n"
        )
        .map_err(|e| ServerError::Other(e.to_string()))?;

        let hashed = DigestWriter {
            writer: &mut writer,
            hash: Sha256::new(),
        };
        let hashed = write_tar_gz_archive(
            &fs,
            hashed,
            None,
            compression,
            Some(&producer_cancel),
            Some(&producer_written),
        )?;
        let checksum = hex::encode(hashed.hash.finalize());

        write!(
            writer,
            "\r\n--{marker}\r\nContent-Disposition: form-data; name=\"checksum\"\r\n\r\n{checksum}\r\n--{marker}--\r\n"
        )
        .map_err(|e| ServerError::Other(e.to_string()))?;
        writer.flush().map_err(|e| ServerError::Other(e.to_string()))?;

        // Match Go `server/transfer/source.go:136-137`: stop progress ticker & emit finished log
        // right when archive + checksum finish streaming.
        producer_progress_done.cancel();
        let ts = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
        let formatted = format!(
            "\u{001b}[33;1m{ts} [Transfer System] [Source Node]:\u{001b}[0m Finished streaming archive to destination."
        );
        producer_events.publish(ServerEvent::TransferLogs(formatted));
        Ok(())
    });

    let req = http
        .post(target_url)
        .header(reqwest::header::AUTHORIZATION, token)
        .header(reqwest::header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"));

    let resp_res = tokio::select! {
        _ = transfer_cancel.cancelled() => Err(None),
        res = send_with_header_timeout(req, reader, TRANSFER_RESPONSE_HEADER_TIMEOUT) => {
            res.map_err(Some)
        }
    };

    let cleanup_and_join = |stream_cancel: CancellationToken,
                            progress_done: CancellationToken,
                            producer: tokio::task::JoinHandle<Result<(), ServerError>>,
                            progress_task: tokio::task::JoinHandle<()>,
                            cancel_forwarder: tokio::task::JoinHandle<()>| async move {
        stream_cancel.cancel();
        progress_done.cancel();
        cancel_forwarder.abort();
        let _ = progress_task.await;
        let _ = producer.await;
    };

    let resp = match resp_res {
        Ok(r) => r,
        Err(None) => {
            cleanup_and_join(
                stream_cancel,
                progress_done,
                producer,
                progress_task,
                cancel_forwarder,
            )
            .await;
            transfer.send_message("Canceled.");
            transfer.set_status(TransferStatus::Cancelled);
            return Err(ServerError::Other("transfer cancelled".to_string()));
        }
        Err(Some(err)) => {
            cleanup_and_join(
                stream_cancel,
                progress_done,
                producer,
                progress_task,
                cancel_forwarder,
            )
            .await;
            return Err(err);
        }
    };

    if resp.status() != StatusCode::OK {
        let code = resp.status().as_u16();
        drop(resp);
        cleanup_and_join(
            stream_cancel,
            progress_done,
            producer,
            progress_task,
            cancel_forwarder,
        )
        .await;
        return Err(ServerError::Other(format!(
            "transfer: unexpected status code from destination: {code}"
        )));
    }

    progress_done.cancel();
    cancel_forwarder.abort();
    let _ = progress_task.await;

    let producer_res = producer
        .await
        .map_err(|e| ServerError::Other(e.to_string()))?;
    if let Err(err) = producer_res {
        if transfer.is_cancelled() {
            transfer.send_message("Canceled.");
            transfer.set_status(TransferStatus::Cancelled);
        }
        return Err(err);
    }

    read_transfer_response(resp, transfer).await
}

// The header deadline has expired or been disarmed by now. Keep a stalled
// response body cancellable and capped at 1 MiB (Go source.go:179).
async fn read_transfer_response(
    mut resp: reqwest::Response,
    transfer: &Transfer,
) -> Result<Vec<u8>, ServerError> {
    let transfer_cancel = transfer.cancellation_token();
    let mut out = Vec::new();
    loop {
        let chunk = tokio::select! {
            _ = transfer_cancel.cancelled() => {
                transfer.send_message("Canceled.");
                transfer.set_status(TransferStatus::Cancelled);
                return Err(ServerError::Other("transfer cancelled".into()));
            }
            chunk = resp.chunk() => chunk.map_err(|e| {
                ServerError::Other(format!("transfer: failed to read response body: {e}"))
            })?,
        };
        let Some(chunk) = chunk else { break };
        let remaining = MAX_TRANSFER_RESPONSE_SIZE.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= MAX_TRANSFER_RESPONSE_SIZE {
            break;
        }
    }

    Ok(out)
}

/// Verifies optional SHA-256 checksum and extracts an incoming `.tar.gz` transfer archive
/// into `fs` with path-traversal protection while preserving Egg-denylisted files,
/// symlinks, file permissions, `mtime`, and container ownership.
pub fn receive_and_extract(
    fs: &Filesystem,
    archive_bytes: &[u8],
    expected_checksum: Option<&str>,
) -> Result<(), ServerError> {
    if let Some(expected) = expected_checksum {
        let trimmed = expected.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            let actual = sha256_hex(archive_bytes);
            if actual != trimmed {
                return Err(ServerError::Other(format!(
                    "transfer: checksum mismatch (expected {trimmed}, got {actual})"
                )));
            }
        }
    }

    restore_from_reader(fs, Cursor::new(archive_bytes), false, |_| {})
}

// Start the timer when the HTTP client consumes the last multipart bytes.
// Finishing the archive producer alone can leave data in the duplex buffer.
async fn send_with_header_timeout(
    request: reqwest::RequestBuilder,
    reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    timeout: Duration,
) -> Result<reqwest::Response, ServerError> {
    let upload_done = Arc::new(tokio::sync::Notify::new());
    let eof = upload_done.clone();
    let mut stream = tokio_util::io::ReaderStream::new(reader);
    let body = reqwest::Body::wrap_stream(futures_util::stream::poll_fn(move |cx| {
        let chunk = stream.poll_next_unpin(cx);
        if matches!(chunk, Poll::Ready(None)) {
            eof.notify_one();
        }
        chunk
    }));

    tokio::select! {
        result = request.body(body).send() => result
            .map_err(|e| ServerError::Other(format!("transfer: request failed: {e}"))),
        _ = async {
            upload_done.notified().await;
            tokio::time::sleep(timeout).await;
        } => Err(ServerError::Other(format!("transfer: response header timeout after {timeout:?}"))),
    }
}

struct DigestWriter<W> {
    writer: W,
    hash: Sha256,
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.writer.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

pub struct TransferReader {
    pub file: File,
    pub cancel: CancellationToken,
}

impl Read for TransferReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::other("transfer cancelled"));
        }
        self.file.read(buf)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_and_progress_bar_match_go() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(
            format_progress_bar(500, 1000, 10),
            "[=====     ] 500 B / 1000 B"
        );
        assert_eq!(format_progress_bar(0, 0, 5), "[     ] 0 B / 0 B");
        assert_eq!(format_progress_bar(2000, 1000, 5), "[=====] 2.0 KiB / 1000 B");
    }

    #[tokio::test]
    async fn transfer_lifecycle_emits_rfc1123_logs_and_cancels() {
        let bus = EventBus::new(16);
        let mut rx = bus.subscribe();
        let mgr = TransferManager::new();

        let t = Arc::new(Transfer::new("srv-1", bus));
        assert!(mgr.add(Arc::clone(&t)));
        assert!(!mgr.add(Arc::clone(&t)));

        t.set_status(TransferStatus::Processing);
        t.send_message("streaming archive");
        t.cancel();

        assert!(t.is_cancelled());
        assert_eq!(t.status(), TransferStatus::Cancelling);

        match rx.recv().await.unwrap() {
            ServerEvent::TransferStatus(s) => assert_eq!(s, "processing"),
            other => panic!("unexpected: {other:?}"),
        }
        match rx.recv().await.unwrap() {
            ServerEvent::TransferLogs(m) => {
                assert!(m.contains("GMT [Transfer System] [Source Node]:"));
                assert!(m.contains("streaming archive"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match rx.recv().await.unwrap() {
            ServerEvent::TransferStatus(s) => assert_eq!(s, "cancelling"),
            other => panic!("unexpected: {other:?}"),
        }

        mgr.remove(&t);
        assert!(mgr.get("srv-1").is_none());
    }

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn transfer_archive_and_send_preserves_denylist_and_extracts_on_destination() {
        use axum::{extract::Multipart, http::HeaderMap, routing::post, Router};
        use std::sync::Mutex as StdMutex;
        use tempfile::TempDir;

        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let bus = EventBus::new(64);
        let mut rx = bus.subscribe();
        let mut cfg = crate::server::configuration::ServerConfiguration::default();
        cfg.uuid = uuid::Uuid::new_v4().hyphenated().to_string();
        cfg.egg.file_denylist = vec!["*.secret".to_string()];
        let srv = Server::new(cfg, src_dir.path(), bus.clone()).unwrap();
        srv.filesystem()
            .write_file("world/level.dat", b"transfer-data")
            .unwrap();
        // Write a denylisted file directly on disk; it MUST survive transfer!
        std::fs::write(src_dir.path().join("egg.secret"), b"secret-server-data").unwrap();

        let received: Arc<StdMutex<Option<(Vec<u8>, String)>>> = Arc::new(StdMutex::new(None));
        let rec_clone = Arc::clone(&received);

        let app = Router::new().route(
            "/api/transfers",
            post(move |headers: HeaderMap, mut mp: Multipart| {
                let rec = Arc::clone(&rec_clone);
                async move {
                    assert_eq!(headers.get("authorization").unwrap(), "Bearer tok");
                    let mut archive = Vec::new();
                    let mut checksum = String::new();
                    while let Some(field) = mp.next_field().await.unwrap() {
                        match field.name() {
                            Some("archive") => archive = field.bytes().await.unwrap().to_vec(),
                            Some("checksum") => checksum = field.text().await.unwrap(),
                            _ => {}
                        }
                    }
                    *rec.lock().unwrap() = Some((archive, checksum));
                    "ok"
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let transfer = Transfer::new(srv.id(), bus);
        let http = build_transfer_http_client();
        let resp = archive_and_send(
            &srv,
            &format!("http://{addr}/api/transfers"),
            "Bearer tok",
            &http,
            &transfer,
        )
        .await
        .unwrap();
        assert_eq!(resp, b"ok");

        let mut logs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ServerEvent::TransferLogs(line) = ev {
                logs.push(line);
            }
        }
        assert!(logs
            .iter()
            .any(|l| l.contains("Finished streaming archive to destination.")));

        let (archive, checksum) = received.lock().unwrap().take().unwrap();
        let dst_fs = Filesystem::new(dst_dir.path(), 0, &["*.secret".to_string()]).unwrap();
        receive_and_extract(&dst_fs, &archive, Some(&checksum)).unwrap();
        assert_eq!(
            dst_fs.read_file("world/level.dat").unwrap(),
            b"transfer-data"
        );
        assert_eq!(
            std::fs::read(dst_dir.path().join("egg.secret")).unwrap(),
            b"secret-server-data"
        );

        // Wrong checksum must fail
        assert!(receive_and_extract(&dst_fs, &archive, Some("deadbeef")).is_err());
    }

    #[tokio::test]
    async fn transfer_cancellation_emits_canceled_and_stops_cleanly() {
        use tempfile::TempDir;

        let src_dir = TempDir::new().unwrap();
        let bus = EventBus::new(32);
        let mut rx = bus.subscribe();
        let mut cfg = crate::server::configuration::ServerConfiguration::default();
        cfg.uuid = uuid::Uuid::new_v4().hyphenated().to_string();
        let srv = Server::new(cfg, src_dir.path(), bus.clone()).unwrap();

        let transfer = Transfer::new(srv.id(), bus);
        transfer.cancel();

        let http = build_transfer_http_client();
        let err = archive_and_send(&srv, "http://127.0.0.1:1/api/transfers", "Bearer tok", &http, &transfer)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"));
        assert_eq!(transfer.status(), TransferStatus::Cancelled);

        let mut saw_canceled = false;
        while let Ok(ev) = rx.try_recv() {
            if let ServerEvent::TransferLogs(m) = ev && m.contains("Canceled.") {
                saw_canceled = true;
            }
        }
        assert!(saw_canceled);
    }

    async fn local_transfer_request(app: axum::Router) -> reqwest::RequestBuilder {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        build_transfer_http_client().post(format!("http://{addr}/"))
    }

    #[tokio::test]
    async fn transfer_cancellation_interrupts_pending_response_body() {
        let body = reqwest::Body::wrap_stream(futures_util::stream::pending::<
            Result<bytes::Bytes, std::io::Error>,
        >());
        let response = reqwest::Response::from(http::Response::new(body));
        let transfer = Transfer::new("test", EventBus::new(8));
        let read = read_transfer_response(response, &transfer);
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        transfer.cancel();
        let err = tokio::time::timeout(Duration::from_secs(2), read)
            .await
            .expect("cancel did not interrupt response")
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"));
        assert_eq!(transfer.status(), TransferStatus::Cancelled);
    }

    #[tokio::test]
    async fn transfer_delayed_headers_after_upload_fail() {
        let app = axum::Router::new().route("/", axum::routing::post(|_: bytes::Bytes| async {
            std::future::pending::<StatusCode>().await
        }));
        let req = local_transfer_request(app).await;
        let result = send_with_header_timeout(req, &b"upload"[..], Duration::from_millis(100));
        let err = tokio::time::timeout(Duration::from_secs(3), result)
            .await.expect("missing header timeout").unwrap_err();
        assert!(err.to_string().contains("response header timeout"));
    }

    #[tokio::test]
    async fn transfer_slow_upload_and_response_body_do_not_use_header_deadline() {
        use tokio::io::AsyncWriteExt;

        let delay = Duration::from_millis(500);
        let app = axum::Router::new().route("/", axum::routing::post(move |body: bytes::Bytes| async move {
            assert_eq!(body, "upload");
            axum::body::Body::from_stream(futures_util::stream::once(async move {
                tokio::time::sleep(delay).await;
                Ok::<_, std::io::Error>("received")
            }))
        }));
        let req = local_transfer_request(app).await;
        let (reader, mut writer) = tokio::io::duplex(64);
        writer.write_all(b"upload").await.unwrap();
        // Hold the stream open explicitly, independent of OS socket buffer sizes.
        let send = send_with_header_timeout(req, reader, Duration::from_millis(250));
        tokio::pin!(send);
        assert!(tokio::time::timeout(delay, &mut send).await.is_err());
        drop(writer);
        let resp = tokio::time::timeout(Duration::from_secs(3), send).await.unwrap().unwrap();
        let transfer = Transfer::new("test", EventBus::new(8));
        assert_eq!(read_transfer_response(resp, &transfer).await.unwrap(), b"received");
    }
}
