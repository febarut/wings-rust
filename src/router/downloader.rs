//! Remote file downloader for `GET/POST/DELETE /api/servers/:server/files/pull`.

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

pub const MAX_DOWNLOADS_PER_SERVER: usize = 3;
pub const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DOWNLOAD_CLIENT_TIMEOUT: Duration = Duration::from_secs(2 * 3600);

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("invalid download URL: {0}")]
    InvalidUrl(String),
    #[error("download destination resolves to a blocked internal IP address")]
    BlockedAddress,
    #[error("too many simultaneous downloads for this server")]
    LimitReached,
    #[error("download failed: {0}")]
    Failed(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("download response is invalid")]
    InvalidResponse,
    #[error(transparent)]
    Backend(#[from] super::state::BackendError),
    #[error("download cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DownloadInfo {
    pub identifier: String,
    pub progress: f64,
}

struct DownloadEntry {
    server: String,
    progress: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    cancel: CancellationToken,
}

#[derive(Clone, Default)]
pub struct DownloadManager {
    entries: Arc<RwLock<HashMap<String, DownloadEntry>>>,
}

impl DownloadManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate that a URL is HTTP/HTTPS and not pointing to a private/loopback IP literal.
    pub fn validate_url(raw: &str) -> Result<Url, DownloadError> {
        Self::validate_destination(raw, &[])
    }

    pub fn validate_destination(raw: &str, allowed: &[String]) -> Result<Url, DownloadError> {
        let parsed = Url::parse(raw).map_err(|e| DownloadError::InvalidUrl(e.to_string()))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(DownloadError::InvalidUrl(format!(
                    "unsupported scheme: {other}"
                )));
            }
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| DownloadError::InvalidUrl("missing host".to_string()))?;
        let normalized_host = host.trim_end_matches('.');

        if normalized_host.eq_ignore_ascii_case("localhost")
            && !is_host_allowed(normalized_host, allowed)
        {
            return Err(DownloadError::BlockedAddress);
        }
        if let Ok(ip) = normalized_host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            && !permitted(normalized_host, ip, allowed)
        {
            return Err(DownloadError::BlockedAddress);
        }
        Ok(parsed)
    }

    pub async fn by_server(&self, server_uuid: &str) -> Vec<DownloadInfo> {
        let guard = self.entries.read().await;
        guard
            .iter()
            .filter(|(_, e)| e.server == server_uuid)
            .map(|(id, e)| {
                let total = e.total.load(Ordering::Acquire);
                DownloadInfo {
                    identifier: id.clone(),
                    progress: e.progress.load(Ordering::Acquire) as f64 / total.max(1) as f64,
                }
            })
            .collect()
    }

    pub async fn count_by_server(&self, server_uuid: &str) -> usize {
        let guard = self.entries.read().await;
        guard
            .values()
            .filter(|e| e.server == server_uuid)
            .count()
    }

    pub async fn register(
        &self,
        server_uuid: &str,
    ) -> Result<(String, CancellationToken, Arc<AtomicU64>, Arc<AtomicU64>), DownloadError> {
        let mut guard = self.entries.write().await;
        let current = guard
            .values()
            .filter(|e| e.server == server_uuid)
            .count();
        if current >= MAX_DOWNLOADS_PER_SERVER {
            return Err(DownloadError::LimitReached);
        }

        let id = Uuid::new_v4().to_string();
        let cancel = CancellationToken::new();
        let progress = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));

        guard.insert(
            id.clone(),
            DownloadEntry {
                server: server_uuid.to_string(),
                progress: Arc::clone(&progress),
                total: Arc::clone(&total),
                cancel: cancel.clone(),
            },
        );

        Ok((id, cancel, progress, total))
    }

    pub async fn remove(&self, id: &str) {
        self.entries.write().await.remove(id);
    }

    /// Cancels a download belonging to `server_uuid` and immediately removes it
    /// from the active cache so the concurrent download slot is freed at once.
    pub async fn cancel_for_server(&self, server_uuid: &str, id: &str) -> bool {
        let mut guard = self.entries.write().await;
        if let Some(entry) = guard.get(id)
            && entry.server == server_uuid
        {
            entry.cancel.cancel();
            guard.remove(id);
            return true;
        }
        false
    }

    /// Cancels and immediately removes all active downloads belonging to `server_uuid`.
    pub async fn cancel_all_for_server(&self, server_uuid: &str) {
        let mut guard = self.entries.write().await;
        guard.retain(|_, entry| {
            if entry.server == server_uuid {
                entry.cancel.cancel();
                false
            } else {
                true
            }
        });
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_host_allowed(host: &str, allowed: &[String]) -> bool {
    let norm = normalize_host(host);
    allowed.iter().any(|entry| {
        let e = normalize_host(entry);
        !e.is_empty() && e == norm
    })
}

/// Reports whether connecting to `ip` (resolved from `host`) is permitted under `allowed`.
pub fn is_allowed_destination(host: &str, ip: IpAddr, allowed: &[String]) -> bool {
    permitted(host, ip, allowed)
}

fn permitted(host: &str, ip: IpAddr, allowed: &[String]) -> bool {
    let ip = ip.to_canonical();
    if !is_internal_ip(ip) {
        return true;
    }
    let norm_host = normalize_host(host);
    allowed.iter().any(|raw_entry| {
        let entry = normalize_host(raw_entry);
        if entry.is_empty() {
            return false;
        }
        if entry == norm_host {
            return true;
        }
        if let Ok(a) = entry.parse::<IpAddr>()
            && a.to_canonical() == ip
        {
            return true;
        }
        if let Ok(net) = entry.parse::<ipnet::IpNet>()
            && net.contains(&ip)
        {
            return true;
        }
        false
    })
}

/// Fetches a remote file with SSRF protection, no proxy, 2-hour timeout,
/// **no redirects** (matching Go `downloader.go:77-79`), and strict `200 OK` status.
pub async fn fetch(raw: &str, allowed: &[String]) -> Result<reqwest::Response, DownloadError> {
    fetch_inner(raw, allowed, 0, Some(DOWNLOAD_CLIENT_TIMEOUT)).await
}

/// Fetches a remote resource with SSRF protection and up to `max_redirects` validated hops
/// (e.g., S3 backup restoration matching Go `router_server_backup.go:310-320`), requiring strict `200 OK`.
pub async fn fetch_with_redirects(
    raw: &str,
    allowed: &[String],
    max_redirects: usize,
) -> Result<reqwest::Response, DownloadError> {
    fetch_inner(raw, allowed, max_redirects, None).await
}

async fn fetch_inner(
    raw: &str,
    allowed: &[String],
    max_redirects: usize,
    total_timeout: Option<Duration>,
) -> Result<reqwest::Response, DownloadError> {
    let mut url = DownloadManager::validate_destination(raw, allowed)?;
    for hop in 0..=max_redirects {
        let host = url.host_str().unwrap().trim_matches(['[', ']']);
        let port = url
            .port_or_known_default()
            .ok_or_else(|| DownloadError::InvalidUrl("missing port".into()))?;
        let addresses: Vec<_> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| DownloadError::BlockedAddress)?
            .collect();
        if addresses.is_empty() || addresses.iter().any(|a| !permitted(host, a.ip(), allowed)) {
            return Err(DownloadError::BlockedAddress);
        }
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
            .resolve_to_addrs(host, &addresses);
        if let Some(timeout) = total_timeout {
            builder = builder.timeout(timeout);
        }
        let client = builder
            .build()
            .map_err(|e| DownloadError::Failed(e.to_string()))?;
        let response = client
            .get(url.clone())
            .header(
                reqwest::header::USER_AGENT,
                "Pterodactyl Panel (https://pterodactyl.io)",
            )
            .send()
            .await
            .map_err(|e| DownloadError::Failed(e.to_string()))?;

        if response.status().is_redirection() {
            if max_redirects == 0 || hop >= max_redirects {
                return Err(DownloadError::InvalidResponse);
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| DownloadError::Failed("missing redirect location".into()))?;
            let next = url
                .join(location)
                .map_err(|e| DownloadError::InvalidUrl(e.to_string()))?;
            url = DownloadManager::validate_destination(next.as_str(), allowed)?;
            continue;
        }

        if response.status() != reqwest::StatusCode::OK {
            return Err(DownloadError::InvalidResponse);
        }
        return Ok(response);
    }
    Err(DownloadError::Failed("too many redirects".into()))
}

/// Streams a `reqwest::Response` directly into a synchronous `Write` sink (such as
/// a disk-quota-enforcing `QuotaWriter`) without buffering in OS `/tmp` or RAM.
/// Stops at `content_length` bytes, respects `cancel`, and updates `progress` atomically.
pub async fn stream_response_to_writer<W: Write + Send + 'static>(
    mut response: reqwest::Response,
    content_length: u64,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
    mut writer: W,
) -> Result<u64, DownloadError> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(16);
    let writer_task = tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
        let mut written = 0u64;
        while let Some(chunk) = rx.blocking_recv() {
            writer.write_all(&chunk)?;
            written += chunk.len() as u64;
        }
        writer.flush()?;
        Ok(written)
    });

    let mut received = 0u64;
    let stream_res: Result<(), DownloadError> = async {
        loop {
            let chunk = tokio::select! {
                _ = cancel.cancelled() => return Err(DownloadError::Cancelled),
                res = response.chunk() => res.map_err(|e| DownloadError::Failed(e.to_string()))?,
            };
            let Some(mut chunk) = chunk else {
                break;
            };
            let remaining = content_length.saturating_sub(received);
            if remaining == 0 {
                break;
            }
            if (chunk.len() as u64) > remaining {
                chunk = chunk.slice(..remaining as usize);
            }
            let n = chunk.len() as u64;
            if tx.send(chunk).await.is_err() {
                break;
            }
            received += n;
            progress.store(received, Ordering::Release);
            if received >= content_length {
                break;
            }
        }
        Ok(())
    }
    .await;

    drop(tx);
    let write_res = writer_task
        .await
        .map_err(|e| DownloadError::Failed(e.to_string()))?;

    stream_res?;
    Ok(write_res?)
}

/// Streams a `reqwest::Response` directly into an `AsyncWrite` sink with cancellation,
/// `content_length` cap, and atomic progress tracking.
pub async fn stream_response_to_async_writer<W: tokio::io::AsyncWrite + Unpin>(
    mut response: reqwest::Response,
    content_length: u64,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
    writer: &mut W,
) -> Result<u64, DownloadError> {
    let mut received = 0u64;
    loop {
        let chunk = tokio::select! {
            _ = cancel.cancelled() => return Err(DownloadError::Cancelled),
            res = response.chunk() => res.map_err(|e| DownloadError::Failed(e.to_string()))?,
        };
        let Some(mut chunk) = chunk else {
            break;
        };
        let remaining = content_length.saturating_sub(received);
        if remaining == 0 {
            break;
        }
        if (chunk.len() as u64) > remaining {
            chunk = chunk.slice(..remaining as usize);
        }
        writer.write_all(&chunk).await?;
        received += chunk.len() as u64;
        progress.store(received, Ordering::Release);
        if received >= content_length {
            break;
        }
    }
    writer.flush().await?;
    Ok(received)
}

pub fn header_filename(value: &str) -> Result<Option<String>, DownloadError> {
    let disposition: mime::Mime = format!("application/{value}")
        .parse().map_err(|_| DownloadError::InvalidResponse)?;
    let name = if let Some(encoded) = disposition.get_param("filename*") {
        let mut fields = encoded.as_str().splitn(3, '\'');
        if !fields.next().unwrap_or_default().eq_ignore_ascii_case("utf-8") {
            return Ok(None);
        }
        let raw = fields.nth(1).ok_or(DownloadError::InvalidResponse)?;
        percent_encoding::percent_decode_str(raw).decode_utf8()
            .map_err(|_| DownloadError::InvalidResponse)?.into_owned()
    } else if let Some(name) = disposition.get_param("filename") {
        name.as_str().to_owned()
    } else {
        return Ok(None);
    };
    Ok(name.rsplit(['/', '\\']).next()
        .filter(|s| !matches!(*s, "" | "." | "..")).map(str::to_owned))
}

/// Reports whether `ip` is anything other than a globally reachable unicast address,
/// matching Go `internal/network/address.go:IsInternal` 1-to-1 (including NAT64 recursive
/// IPv4 check and all 19 IANA special-purpose prefixes).
pub fn is_internal_ip(ip: IpAddr) -> bool {
    is_blocked_ip(ip.to_canonical())
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0                                          // 0.0.0.0/8 ("This network")
                || (o[0] == 100 && (o[1] & 0xc0) == 64)               // 100.64.0.0/10 (CGNAT / shared address space)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)            // 192.0.0.0/24 (IETF protocol assignments)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)            // 192.0.2.0/24 (TEST-NET-1)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)          // 192.88.99.0/24 (6to4 relay anycast)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)               // 198.18.0.0/15 (Benchmarking)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)         // 198.51.100.0/24 (TEST-NET-2)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)          // 203.0.113.0/24 (TEST-NET-3)
                || o[0] >= 240                                        // 240.0.0.0/4 (Reserved)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Well-known NAT64 prefix 64:ff9b::/96 embeds IPv4 in last 32 bits.
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                let embedded = Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                );
                return is_blocked_ip(IpAddr::V4(embedded));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((s[0] & 0xfe00) == 0xfc00)                        // fc00::/7 (Unique-local)
                || ((s[0] & 0xffc0) == 0xfe80)                        // fe80::/10 (Link-local)
                || ((s[0] & 0xffc0) == 0xfec0)                        // fec0::/10 (Site-local, deprecated)
                || s[0..6] == [0, 0, 0, 0, 0, 0]                      // ::/96 (IPv4-compatible, deprecated)
                || (s[0..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0) // ::ffff:0:0:0/96 (SIIT)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)     // 64:ff9b:1::/48 (Local-use NAT64)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)  // 100::/64 (Discard-only)
                || (s[0] == 0x2001 && (s[1] & 0xfe00) == 0)           // 2001::/23 (IETF / Teredo)
                || (s[0] == 0x2001 && s[1] == 0x0db8)                 // 2001:db8::/32 (Documentation)
                || s[0] == 0x2002                                     // 2002::/16 (6to4)
                || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)           // 3fff::/20 (Documentation)
                || s[0] == 0x5f00                                     // 5f00::/16 (SRv6 SIDs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposition_uses_basename_and_decodes_utf8() {
        assert_eq!(header_filename(r#"attachment; filename="sub/My File.txt""#).unwrap().as_deref(), Some("My File.txt"));
        assert_eq!(header_filename("attachment; filename*=UTF-8''caf%C3%A9.txt").unwrap().as_deref(), Some("café.txt"));
        assert_eq!(header_filename("inline").unwrap(), None);
    }

    #[test]
    fn private_destinations_require_matching_allowlist() {
        let url = "http://127.0.0.1/a";
        assert!(DownloadManager::validate_destination(url, &["127.0.0.0/8".into()]).is_ok());
        assert!(DownloadManager::validate_destination(url, &["192.168.0.0/16".into()]).is_err());
        assert!(DownloadManager::validate_url("http://[::ffff:127.0.0.1]/a").is_err());
    }

    #[test]
    fn validates_urls_and_blocks_internal_ips() {
        assert!(DownloadManager::validate_url("https://example.com/mod.jar").is_ok());
        assert!(DownloadManager::validate_url("ftp://example.com/mod.jar").is_err());
        assert!(DownloadManager::validate_url("http://127.0.0.1/secret").is_err());
        assert!(DownloadManager::validate_url("http://10.0.0.1/secret").is_err());
        assert!(DownloadManager::validate_url("http://192.168.1.1/secret").is_err());
        assert!(DownloadManager::validate_url("http://localhost:8080/secret").is_err());
    }

    #[tokio::test]
    async fn enforces_max_concurrent_downloads() {
        let mgr = DownloadManager::new();
        for _ in 0..3 {
            mgr.register("srv-1")
                .await
                .expect("within limit");
        }
        let err = mgr
            .register("srv-1")
            .await
            .unwrap_err();
        assert!(matches!(err, DownloadError::LimitReached));
    }

    #[test]
    fn blocks_all_iana_special_purpose_and_nat64_ranges() {
        let blocked = [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "100.100.100.200",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:100.64.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::100.64.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:c000:0201::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_internal_ip(ip), "expected {raw} to be blocked");
        }

        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "64:ff9b::1.1.1.1",
            "2001:4860:4860::8888",
        ];
        for raw in public {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_internal_ip(ip), "expected {raw} to be allowed");
        }
    }

    #[test]
    fn allowlist_normalizes_trailing_dots_whitespace_and_mapped_ipv6() {
        assert!(DownloadManager::validate_destination("http://localhost./a", &[]).is_err());
        assert!(
            DownloadManager::validate_destination(
                "http://localhost./a",
                &["  LOCALHOST. ".into()]
            )
            .is_ok()
        );
        let ip: IpAddr = "::ffff:10.0.0.5".parse().unwrap();
        assert!(is_allowed_destination("internal", ip, &[" 10.0.0.5 ".into()]));
        assert!(is_allowed_destination(
            "internal",
            "10.0.0.5".parse().unwrap(),
            &["::ffff:10.0.0.5".into()]
        ));
    }

    #[tokio::test]
    async fn cancel_immediately_frees_download_slot() {
        let mgr = DownloadManager::new();
        let mut ids = Vec::new();
        for _ in 0..3 {
            let (id, _, _, _) = mgr.register("srv-cancel").await.unwrap();
            ids.push(id);
        }
        assert!(matches!(
            mgr.register("srv-cancel").await,
            Err(DownloadError::LimitReached)
        ));
        assert!(mgr.cancel_for_server("srv-cancel", &ids[0]).await);
        assert_eq!(mgr.count_by_server("srv-cancel").await, 2);
        assert!(mgr.register("srv-cancel").await.is_ok());

        mgr.cancel_all_for_server("srv-cancel").await;
        assert_eq!(mgr.count_by_server("srv-cancel").await, 0);
    }

    #[tokio::test]
    async fn fetch_disallows_redirects_and_streams_to_writer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route(
                "/redir",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/ok")],
                    )
                }),
            )
            .route("/ok", axum::routing::get(|| async { "hello-stream" }));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let allowed = vec!["127.0.0.1".to_string()];
        // fetch() must reject redirects
        let redir_err = fetch(&format!("http://{addr}/redir"), &allowed).await;
        assert!(matches!(redir_err, Err(DownloadError::InvalidResponse)));

        // fetch_with_redirects() follows validated redirect
        let resp = fetch_with_redirects(&format!("http://{addr}/redir"), &allowed, 5)
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // stream_response_to_writer writes directly with progress tracking
        let resp = fetch(&format!("http://{addr}/ok"), &allowed).await.unwrap();
        let progress = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();
        let shared = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct VecSink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for VecSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let n = stream_response_to_writer(resp, 12, cancel, Arc::clone(&progress), VecSink(Arc::clone(&shared)))
            .await
            .unwrap();
        assert_eq!(n, 12);
        assert_eq!(progress.load(Ordering::Acquire), 12);
        assert_eq!(shared.lock().unwrap().as_slice(), b"hello-stream");
    }
}
