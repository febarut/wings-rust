//! Core system constants, shared error types, and host/Docker system information.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sysinfo::System;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_CONSOLE_LINE_BYTES: usize = 64 * 1024;
pub const REVOCATION_RETENTION: Duration = Duration::from_secs(600);

#[derive(Debug, Error)]
pub enum WingsError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("panel communication error: {0}")]
    Panel(String),

    #[error("Error response from Panel: {code}: {detail} (HTTP/{status})")]
    PanelRequest {
        status: u16,
        code: String,
        detail: String,
    },

    #[error("container runtime error: {0}")]
    Environment(String),

    #[error("server error: {0}")]
    Server(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("parser error: {0}")]
    Parser(String),

    #[error("sftp error: {0}")]
    Sftp(String),

    #[error("unauthorized request")]
    Unauthorized,

    #[error("not found: {0}")]
    NotFound(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl WingsError {
    /// Returns the HTTP status code if this error originated from a Panel API response.
    pub fn panel_status_code(&self) -> Option<u16> {
        match self {
            WingsError::PanelRequest { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// Top-level system & Docker information returned by `/api/system` and diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Information {
    pub version: String,
    pub docker: DockerInformation,
    pub system: SystemInfo,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerInformation {
    pub version: String,
    pub cgroups: DockerCgroups,
    pub containers: DockerContainers,
    pub storage: DockerStorage,
    pub runc: DockerRunc,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerCgroups {
    pub driver: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerContainers {
    pub total: i64,
    pub running: i64,
    pub paused: i64,
    pub stopped: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerStorage {
    pub driver: String,
    pub filesystem: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerRunc {
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemInfo {
    pub architecture: String,
    pub cpu_threads: usize,
    pub memory_bytes: u64,
    pub kernel_version: String,
    pub os: String,
    pub os_type: String,
}

/// Maps a Rust `std::env::consts::ARCH` value to Go's `runtime.GOARCH` naming
/// expected by Pterodactyl Panel (`amd64`, `arm64`, `386`, `arm`).
pub fn map_arch_to_go(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => other,
    }
}

/// Returns the current host architecture formatted using Go's `runtime.GOARCH` convention.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => other,
    }
}

fn read_os_release_name() -> Option<String> {
    let raw = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .ok()?;
    let mut pretty = None;
    let mut name = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("PRETTY_NAME=") {
            let v = val.trim().trim_matches('"').trim_matches('\'');
            if !v.is_empty() {
                pretty = Some(v.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("NAME=") {
            let v = val.trim().trim_matches('"').trim_matches('\'');
            if !v.is_empty() {
                name = Some(v.to_string());
            }
        }
    }
    pretty.or(name)
}

async fn collect_system_info_inner(
    docker_socket: Option<&str>,
    strict_docker: bool,
) -> Result<Information, WingsError> {
    let mut sys = System::new_all();
    sys.refresh_memory();
    sys.refresh_cpu_all();

    let cpu_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or_else(|_| sys.cpus().len().max(1));
    let mut memory_bytes = sys.total_memory();
    let kernel_version = System::kernel_version().unwrap_or_else(|| "unknown".to_string());
    let mut os_name = read_os_release_name()
        .or_else(System::long_os_version)
        .or_else(System::name)
        .unwrap_or_else(|| std::env::consts::OS.to_string());

    let docker_info = match fetch_docker_info_with_os(docker_socket).await {
        Ok((d, mem, docker_os)) => {
            if mem > 0 {
                memory_bytes = mem as u64;
            }
            if os_name == std::env::consts::OS && !docker_os.is_empty() {
                os_name = docker_os;
            }
            d
        }
        Err(e) => {
            if strict_docker {
                return Err(e);
            }
            DockerInformation::default()
        }
    };

    Ok(Information {
        version: VERSION.to_string(),
        docker: docker_info,
        system: SystemInfo {
            architecture: go_arch().to_string(),
            cpu_threads,
            memory_bytes,
            kernel_version,
            os: os_name,
            os_type: std::env::consts::OS.to_string(),
        },
    })
}

/// Collect host system information (and Docker daemon info if available).
/// Swallows Docker errors into default values for best-effort callers like diagnostics.
pub async fn get_system_information(docker_socket: Option<&str>) -> Result<Information, WingsError> {
    collect_system_info_inner(docker_socket, false).await
}

/// Collect host system & Docker information, propagating Docker daemon errors
/// (matching Go `system.GetSystemInformation` for `GET /api/system`).
pub async fn collect_system_information_strict(
    docker_socket: Option<&str>,
) -> Result<Information, WingsError> {
    collect_system_info_inner(docker_socket, true).await
}

/// Connect to Docker daemon using bollard and retrieve version + info.
pub async fn fetch_docker_info(
    docker_socket: Option<&str>,
) -> Result<(DockerInformation, i64), WingsError> {
    let (info, mem, _) = fetch_docker_info_with_os(docker_socket).await?;
    Ok((info, mem))
}

async fn fetch_docker_info_with_os(
    docker_socket: Option<&str>,
) -> Result<(DockerInformation, i64, String), WingsError> {
    let client = connect_docker(docker_socket)?;
    let version = client
        .version()
        .await
        .map_err(|e| WingsError::Environment(format!("failed to query docker version: {e}")))?;
    let info = client
        .info()
        .await
        .map_err(|e| WingsError::Environment(format!("failed to query docker info: {e}")))?;

    let filesystem = info
        .driver_status
        .as_ref()
        .and_then(|rows| {
            rows.iter()
                .find(|r| r.first().map(|k| k == "Backing Filesystem").unwrap_or(false))
                .and_then(|r| r.get(1).cloned())
        })
        .unwrap_or_default();

    let docker_info = DockerInformation {
        version: version.version.unwrap_or_default(),
        cgroups: DockerCgroups {
            driver: info.cgroup_driver.map(|d| d.to_string()).unwrap_or_default(),
            version: info.cgroup_version.map(|v| v.to_string()).unwrap_or_default(),
        },
        containers: DockerContainers {
            total: info.containers.unwrap_or(0),
            running: info.containers_running.unwrap_or(0),
            paused: info.containers_paused.unwrap_or(0),
            stopped: info.containers_stopped.unwrap_or(0),
        },
        storage: DockerStorage {
            driver: info.driver.unwrap_or_default(),
            filesystem,
        },
        runc: DockerRunc {
            version: info
                .runc_commit
                .and_then(|c| c.id)
                .unwrap_or_default(),
        },
    };

    Ok((
        docker_info,
        info.mem_total.unwrap_or(0),
        info.operating_system.unwrap_or_default(),
    ))
}

fn connect_docker(docker_socket: Option<&str>) -> Result<bollard::Docker, WingsError> {
    if let Some(sock) = docker_socket {
        let trimmed = sock.trim();
        if !trimmed.is_empty() {
            #[cfg(unix)]
            {
                return bollard::Docker::connect_with_socket(
                    trimmed,
                    120,
                    bollard::API_DEFAULT_VERSION,
                )
                .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")));
            }
            #[cfg(windows)]
            {
                if trimmed.starts_with("npipe://") || trimmed.starts_with(r"\\.\pipe\") {
                    return bollard::Docker::connect_with_named_pipe(
                        trimmed,
                        120,
                        bollard::API_DEFAULT_VERSION,
                    )
                    .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")));
                }
            }
        }
    }

    bollard::Docker::connect_with_local_defaults()
        .map_err(|e| WingsError::Environment(format!("docker connect error: {e}")))
}

/// Returns the first non-empty string from `candidates`.
pub fn first_not_empty<'a>(candidates: &[&'a str]) -> &'a str {
    candidates.iter().copied().find(|s| !s.is_empty()).unwrap_or("")
}

/// Thread-safe one-shot atomic boolean helper (equivalent to Go's `system.AtomicBool`).
#[derive(Debug, Default)]
pub struct OnceFlag(AtomicBool);

impl OnceFlag {
    pub const fn new(initial: bool) -> Self {
        Self(AtomicBool::new(initial))
    }

    pub fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub fn swap_if(&self, new_val: bool) -> bool {
        self.0
            .compare_exchange(!new_val, new_val, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Scans console output bytes into individual lines (matching Go `system.ScanReader`):
/// - Strips `\n` / `\r\n` line terminators
/// - Replaces `" \r"` with `"\r\n"` (Minecraft terminal carriage return fix)
/// - Caps each emitted line at `MAX_CONSOLE_LINE_BYTES` (64 KiB)
/// - Skips empty lines
pub fn scan_console_line_bytes(input: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let _ = scan_reader(input, |line| lines.push(line));
    lines
}

/// Streaming equivalent of Go `system.ScanReader`.
pub fn scan_reader<R: Read, F: FnMut(Vec<u8>)>(r: R, mut callback: F) -> io::Result<()> {
    let mut br = BufReader::with_capacity(256, r);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let n = br.read_until(b'\n', &mut raw)?;
        if n == 0 {
            break;
        }
        if raw.last() == Some(&b'\n') {
            raw.pop();
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
        }
        let replaced = replace_space_cr(&raw);
        let slice = if replaced.len() > MAX_CONSOLE_LINE_BYTES {
            &replaced[..MAX_CONSOLE_LINE_BYTES]
        } else {
            &replaced[..]
        };
        if !slice.is_empty() {
            callback(slice.to_vec());
        }
    }
    Ok(())
}

fn replace_space_cr(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if i + 1 < input.len() && input[i] == b' ' && input[i + 1] == b'\r' {
            out.extend_from_slice(b"\r\n");
            i += 2;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// Formats a byte count using IEC binary units (matching Go `system.FormatBytes`).
pub fn format_bytes(b: u64) -> String {
    if b < 1024 {
        return format!("{b} B");
    }
    let mut div: u64 = 1024;
    let mut exp: usize = 0;
    let mut n = b / 1024;
    while n >= 1024 && exp < 5 {
        div *= 1024;
        exp += 1;
        n /= 1024;
    }
    const UNITS: &[u8] = b"KMGTPE";
    let unit = UNITS[exp] as char;
    format!("{:.1} {}iB", (b as f64) / (div as f64), unit)
}

/// Thread-safe progress tracker matching Go `internal/progress.Progress`.
#[derive(Debug)]
pub struct ProgressBar {
    written: AtomicU64,
    total: AtomicU64,
}

impl ProgressBar {
    pub fn new(total: u64) -> Self {
        Self {
            written: AtomicU64::new(0),
            total: AtomicU64::new(total),
        }
    }

    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Acquire)
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Acquire)
    }

    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Release);
    }

    pub fn add_written(&self, n: u64) {
        self.written.fetch_add(n, Ordering::AcqRel);
    }

    /// Formats the progress bar as `[===   ] 1.0 KiB / 2.0 KiB`.
    pub fn render(&self, width: usize) -> String {
        let current = self.written();
        let total = self.total();
        let ticks = if width == 0 || total == 0 {
            0
        } else {
            let ratio = (current as f64) / (total as f64);
            let raw = (ratio * (width as f64)).floor();
            if !raw.is_finite() || raw <= 0.0 {
                0
            } else {
                (raw as usize).min(width)
            }
        };
        let bar = format!("{}{}", "=".repeat(ticks), " ".repeat(width - ticks));
        format!(
            "[{bar}] {} / {}",
            format_bytes(current),
            format_bytes(total)
        )
    }
}

/// `std::io::Write` wrapper that updates a [`ProgressBar`] as bytes are written.
pub struct ProgressWriter<W> {
    progress: Arc<ProgressBar>,
    inner: W,
}

impl<W> ProgressWriter<W> {
    pub fn new(progress: Arc<ProgressBar>, inner: W) -> Self {
        Self { progress, inner }
    }

    pub fn progress(&self) -> &Arc<ProgressBar> {
        &self.progress
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for ProgressWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.progress.add_written(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Computes the maximum simultaneous HTTP and SFTP connections based on
/// `RLIMIT_NOFILE` (matching Go `cmd/root.go:connectionLimits`), falling back
/// to `(3072, 1024)`.
pub fn compute_connection_limits() -> (usize, usize) {
    #[cfg(unix)]
    {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: rl is a valid mutable pointer to libc::rlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
            return (3072, 1024);
        }
        compute_connection_limits_from_nofile(rl.rlim_cur as u64)
    }
    #[cfg(not(unix))]
    {
        (3072, 1024)
    }
}

/// Pure helper implementing Go's connection limit formula from a `RLIMIT_NOFILE` value.
pub fn compute_connection_limits_from_nofile(rlim_cur: u64) -> (usize, usize) {
    let limit = rlim_cur.min(1 << 20) as usize;
    let available = limit.saturating_sub(1024).max(limit / 2);
    (available * 3 / 4, available / 4)
}

#[derive(Debug)]
struct CtxHolder {
    token: CancellationToken,
    refs: usize,
    generation: u64,
}

#[derive(Debug)]
struct ContextBagInner {
    parent: CancellationToken,
    next_gen: u64,
    items: HashMap<String, CtxHolder>,
    revoked: HashMap<String, Instant>,
    revoked_all: Option<Instant>,
}

/// Reference-counted per-key cancellation bag with a 10-minute revocation retention
/// window so in-flight SFTP/WebSocket handshakes that began before `cancel`/`cancel_all`
/// are still rejected (matching Go `system.ContextBag`).
#[derive(Debug, Clone)]
pub struct ContextBag {
    inner: Arc<Mutex<ContextBagInner>>,
}

/// RAII handle acquired from [`ContextBag::register`] or [`ContextBag::register_since`].
/// Automatically releases its reference on drop without affecting newer generations.
#[derive(Debug)]
pub struct ContextHandle {
    bag: ContextBag,
    key: String,
    generation: u64,
    token: CancellationToken,
}

impl ContextHandle {
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub async fn cancelled(&self) {
        self.token.cancelled().await;
    }
}

impl Drop for ContextHandle {
    fn drop(&mut self) {
        self.bag.release_generation(&self.key, self.generation);
    }
}

impl Default for ContextBag {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextBag {
    pub fn new() -> Self {
        Self::with_parent(CancellationToken::new())
    }

    pub fn with_parent(parent: CancellationToken) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ContextBagInner {
                parent,
                next_gen: 1,
                items: HashMap::new(),
                revoked: HashMap::new(),
                revoked_all: None,
            })),
        }
    }

    /// Returns whether `key` (or all keys) was cancelled at or after `since`.
    pub fn is_revoked_since(&self, key: &str, since: Instant) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::is_revoked_locked(&guard, key, since)
    }

    fn is_revoked_locked(guard: &ContextBagInner, key: &str, since: Instant) -> bool {
        if let Some(t) = guard.revoked_all {
            if t >= since {
                return true;
            }
        }
        if let Some(&t) = guard.revoked.get(key) {
            if t >= since {
                return true;
            }
        }
        false
    }

    fn register_locked(&self, guard: &mut ContextBagInner, key: &str) -> ContextHandle {
        if let Some(holder) = guard.items.get_mut(key) {
            holder.refs += 1;
            return ContextHandle {
                bag: self.clone(),
                key: key.to_string(),
                generation: holder.generation,
                token: holder.token.clone(),
            };
        }
        let generation = guard.next_gen;
        guard.next_gen = guard.next_gen.wrapping_add(1).max(1);
        let token = guard.parent.child_token();
        guard.items.insert(
            key.to_string(),
            CtxHolder {
                token: token.clone(),
                refs: 1,
                generation,
            },
        );
        ContextHandle {
            bag: self.clone(),
            key: key.to_string(),
            generation,
            token,
        }
    }

    /// Acquire a shared cancellation handle for `key` (matching Go `ContextBag.Context`).
    pub fn register(&self, key: &str) -> ContextHandle {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.register_locked(&mut guard, key)
    }

    /// Acquire a cancellation handle for `key` unless `key` (or all keys) was
    /// cancelled at or after `since` (matching Go `ContextBag.ContextSince`).
    pub fn register_since(&self, key: &str, since: Instant) -> Option<ContextHandle> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Self::is_revoked_locked(&guard, key, since) {
            return None;
        }
        Some(self.register_locked(&mut guard, key))
    }

    fn release_generation(&self, key: &str, generation: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let remove = if let Some(holder) = guard.items.get_mut(key) {
            if holder.generation != generation {
                return;
            }
            holder.refs = holder.refs.saturating_sub(1);
            if holder.refs == 0 {
                holder.token.cancel();
                true
            } else {
                false
            }
        } else {
            false
        };
        if remove {
            guard.items.remove(key);
        }
    }

    /// Cancel all active handles for `key` and record revocation for 10 minutes.
    pub fn cancel(&self, key: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        guard
            .revoked
            .retain(|_, ts| now.saturating_duration_since(*ts) <= REVOCATION_RETENTION);
        guard.revoked.insert(key.to_string(), now);
        if let Some(holder) = guard.items.remove(key) {
            holder.token.cancel();
        }
    }

    /// Cancel every active handle in the bag and record global revocation.
    pub fn cancel_all(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.revoked_all = Some(Instant::now());
        for (_, holder) in guard.items.drain() {
            holder.token.cancel();
        }
        guard.revoked.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_not_empty_works() {
        assert_eq!(first_not_empty(&["", "  ", "abc"]), "  ");
        assert_eq!(first_not_empty(&["", "abc", "def"]), "abc");
        assert_eq!(first_not_empty(&["", ""]), "");
    }

    #[test]
    fn once_flag_swaps_once() {
        let flag = OnceFlag::new(false);
        assert!(!flag.get());
        assert!(flag.swap_if(true));
        assert!(flag.get());
        assert!(!flag.swap_if(true));
    }

    #[tokio::test]
    async fn system_information_collects_host_fields() {
        let info = get_system_information(None).await.expect("system info");
        assert_eq!(info.version, VERSION);
        assert!(info.system.cpu_threads >= 1);
        assert_eq!(info.system.architecture, go_arch());
        assert!(!info.system.os_type.is_empty());
    }

    #[test]
    fn maps_rust_arch_to_go_arch() {
        assert_eq!(map_arch_to_go("x86_64"), "amd64");
        assert_eq!(map_arch_to_go("aarch64"), "arm64");
        assert_eq!(map_arch_to_go("x86"), "386");
        assert_eq!(map_arch_to_go("arm"), "arm");
        assert_eq!(map_arch_to_go("riscv64"), "riscv64");
    }

    #[test]
    fn scan_console_lines_fixes_minecraft_cr_caps_64k_and_skips_empty() {
        let lines = scan_console_line_bytes(b"hello \rworld\n\nline2\r\n");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], b"hello\r\nworld");
        assert_eq!(lines[1], b"line2");

        let huge = vec![b'a'; MAX_CONSOLE_LINE_BYTES + 500];
        let capped = scan_console_line_bytes(&huge);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].len(), MAX_CONSOLE_LINE_BYTES);
    }

    #[test]
    fn format_bytes_and_progress_bar_match_go() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");

        let bar = Arc::new(ProgressBar::new(2048));
        assert_eq!(bar.render(10), "[          ] 0 B / 2.0 KiB");
        let mut writer = ProgressWriter::new(Arc::clone(&bar), Vec::new());
        writer.write_all(&vec![0u8; 1024]).unwrap();
        assert_eq!(bar.written(), 1024);
        assert_eq!(bar.render(10), "[=====     ] 1.0 KiB / 2.0 KiB");
        bar.add_written(4096);
        assert_eq!(bar.render(10), "[==========] 5.0 KiB / 2.0 KiB");
    }

    #[test]
    fn compute_connection_limits_matches_go_formula() {
        // Standard 1024 -> available = max(0, 512) = 512 -> (384, 128)
        assert_eq!(compute_connection_limits_from_nofile(1024), (384, 128));
        // 4096 -> available = 3072 -> (2304, 768)
        assert_eq!(compute_connection_limits_from_nofile(4096), (2304, 768));
        // Capped at 1 << 20
        assert_eq!(
            compute_connection_limits_from_nofile(10_000_000),
            compute_connection_limits_from_nofile(1 << 20)
        );
        let (http, sftp) = compute_connection_limits();
        assert!(http > 0 && sftp > 0);
    }

    #[test]
    fn context_bag_cancels_and_retains_revocation_for_in_flight_handshakes() {
        let bag = ContextBag::new();
        let before_cancel = Instant::now();
        let h1 = bag.register("user-1");
        let h2 = bag.register("user-1");
        assert!(!h1.is_cancelled());
        assert!(!h2.is_cancelled());

        // Dropping one ref keeps shared token alive
        drop(h1);
        assert!(!h2.is_cancelled());

        // Cancel revokes active token AND rejects in-flight handshake started before cancel
        bag.cancel("user-1");
        assert!(h2.is_cancelled());
        assert!(bag.is_revoked_since("user-1", before_cancel));
        assert!(bag.register_since("user-1", before_cancel).is_none());

        // A handshake that started strictly after cancel succeeds
        std::thread::sleep(Duration::from_millis(5));
        let after_cancel = Instant::now();
        let h3 = bag
            .register_since("user-1", after_cancel)
            .expect("post-cancel registration succeeds");
        assert!(!h3.is_cancelled());

        // Dropping stale h2 must NOT affect newer h3 generation
        drop(h2);
        assert!(!h3.is_cancelled());

        // cancel_all revokes everyone
        bag.cancel_all();
        assert!(h3.is_cancelled());
        assert!(bag.register_since("user-2", before_cancel).is_none());
    }
}
