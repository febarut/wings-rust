//! Server backup generation, SHA1 verification, and restoration (matching Go `server/backup/`).

use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::Rng;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use tar::{Archive as TarArchive, Builder as TarBuilder, EntryType, Header as TarHeader};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::events::{EventBus, ServerEvent};
use crate::panel::PanelClient;
use crate::server::errors::{FilesystemError, ServerError};
use crate::server::filesystem::{
    normalize_relative_components, validate_ignore, validate_symlink_containment, Filesystem, GitIgnoreMatcher, MAX_ARCHIVE_ENTRY_NAME_LENGTH, MAX_IGNORE_LENGTH,
};

/// Default S3 upload timeout matching Go `server/backup/backup_s3.go:183` (2 hours).
pub const S3_UPLOAD_TIMEOUT: Duration = Duration::from_secs(2 * 3600);

/// Default S3 part retry maximum elapsed duration matching Go `server/backup/backup_s3.go:192`.
pub const S3_RETRY_MAX_ELAPSED: Duration = Duration::from_secs(60);

const S3_BACKOFF_INITIAL: Duration = Duration::from_millis(500);
const S3_BACKOFF_MAX_INTERVAL: Duration = Duration::from_secs(60);
const S3_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupAdapterType {
    #[serde(rename = "wings")]
    Local,
    #[serde(rename = "s3")]
    S3,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupPart {
    pub etag: String,
    pub part_number: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveDetails {
    pub checksum: String,
    pub checksum_type: String,
    pub size: u64,
    #[serde(default)]
    pub parts: Vec<BackupPart>,
}

/// Options controlling backup archive generation.
#[derive(Debug, Clone)]
pub struct BackupOptions {
    pub write_limit_bytes_per_sec: u64,
    pub compression_level: String,
    pub cancel: Option<CancellationToken>,
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self::from_global_or_default()
    }
}

impl BackupOptions {
    pub fn from_global_or_default() -> Self {
        if let Some(cfg) = crate::config::get_global() {
            Self {
                write_limit_bytes_per_sec: mib_to_bytes_per_sec(cfg.system.backups.write_limit),
                compression_level: cfg.system.backups.compression_level,
                cancel: None,
            }
        } else {
            Self {
                write_limit_bytes_per_sec: 0,
                compression_level: "best_speed".to_string(),
                cancel: None,
            }
        }
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

/// Options controlling backup & transfer archive restoration.
#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub write_limit_bytes_per_sec: u64,
    pub cancel: Option<CancellationToken>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub rootless: bool,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self::from_global_or_default()
    }
}

impl RestoreOptions {
    pub fn from_global_or_default() -> Self {
        if let Some(cfg) = crate::config::get_global() {
            let rootless = cfg.system.user.rootless.enabled;
            let (uid, gid) = if !rootless && (cfg.system.user.uid > 0 || cfg.system.user.gid > 0) {
                (Some(cfg.system.user.uid), Some(cfg.system.user.gid))
            } else {
                (None, None)
            };
            Self {
                write_limit_bytes_per_sec: mib_to_bytes_per_sec(cfg.system.backups.write_limit),
                cancel: None,
                uid,
                gid,
                rootless,
            }
        } else {
            Self {
                write_limit_bytes_per_sec: 0,
                cancel: None,
                uid: None,
                gid: None,
                rootless: true,
            }
        }
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

fn mib_to_bytes_per_sec(mib: i64) -> u64 {
    if mib <= 0 {
        0
    } else {
        (mib as u64).saturating_mul(1024 * 1024)
    }
}

/// Maps `system.backups.compression_level` to `flate2::Compression`,
/// matching Go `server/filesystem/archive.go:181-189`.
pub fn compression_from_level(level: &str) -> Compression {
    match level {
        "none" => Compression::none(),
        "best_compression" => Compression::best(),
        _ => Compression::fast(),
    }
}

pub(crate) fn compression_from_global() -> Compression {
    let level = crate::config::get_global()
        .map(|c| c.system.backups.compression_level)
        .unwrap_or_else(|| "best_speed".to_string());
    compression_from_level(&level)
}

/// Builds a dedicated HTTP client for S3 multipart uploads (2-hour timeout, default TLS).
/// Does NOT inherit the Panel client's 30s timeout or `--ignore-certificate-errors`.
pub fn build_s3_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(S3_UPLOAD_TIMEOUT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Token-bucket rate limiter matching Go `juju/ratelimit` (`NewBucketWithRate(rate, rate)`).
struct TokenBucket {
    rate_bytes_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec as f64;
        Self {
            rate_bytes_per_sec: rate,
            capacity: rate,
            tokens: rate,
            last: Instant::now(),
        }
    }

    fn take(&mut self, bytes: usize) {
        if self.rate_bytes_per_sec <= 0.0 || bytes == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.capacity);
        let needed = bytes as f64;
        if self.tokens < needed {
            let deficit = needed - self.tokens;
            let sleep_secs = deficit / self.rate_bytes_per_sec;
            if sleep_secs > 0.0 {
                std::thread::sleep(Duration::from_secs_f64(sleep_secs));
            }
            self.last = Instant::now();
            self.tokens = 0.0;
        } else {
            self.tokens -= needed;
        }
    }

    fn chunk_limit(&self) -> usize {
        ((self.capacity / 4.0) as usize).clamp(4096, 64 * 1024)
    }
}

/// Rate-limiting `io::Write` wrapper for backup creation (`system.backups.write_limit`).
pub struct RateLimitWriter<W> {
    inner: W,
    bucket: Option<TokenBucket>,
}

impl<W> RateLimitWriter<W> {
    pub fn new(inner: W, bytes_per_sec: u64) -> Self {
        Self {
            inner,
            bucket: (bytes_per_sec > 0).then(|| TokenBucket::new(bytes_per_sec)),
        }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for RateLimitWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(ref mut bucket) = self.bucket {
            let chunk_len = buf.len().min(bucket.chunk_limit());
            bucket.take(chunk_len);
            self.inner.write(&buf[..chunk_len])
        } else {
            self.inner.write(buf)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Rate-limiting `io::Read` wrapper for backup restoration (`system.backups.write_limit`).
pub struct RateLimitReader<R> {
    inner: R,
    bucket: Option<TokenBucket>,
}

impl<R> RateLimitReader<R> {
    pub fn new(inner: R, bytes_per_sec: u64) -> Self {
        Self {
            inner,
            bucket: (bytes_per_sec > 0).then(|| TokenBucket::new(bytes_per_sec)),
        }
    }
}

impl<R: Read> Read for RateLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(ref mut bucket) = self.bucket {
            let chunk_len = buf.len().min(bucket.chunk_limit());
            let n = self.inner.read(&mut buf[..chunk_len])?;
            if n > 0 {
                bucket.take(n);
            }
            Ok(n)
        } else {
            self.inner.read(buf)
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn remove_now(&mut self) {
        self.armed = false;
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Validates that `id` is a canonical 36-character lowercase hyphenated UUID.
pub fn validate_backup_uuid(id: &str) -> Result<String, ServerError> {
    let parsed = Uuid::parse_str(id).map_err(|_| ServerError::InvalidUuid(id.to_string()))?;
    let canonical = parsed.hyphenated().to_string();
    if id.len() != canonical.len() || canonical != id {
        return Err(ServerError::InvalidUuid(id.to_string()));
    }
    Ok(canonical)
}

/// Local `.tar.gz` backup stored in `SystemConfig::backup_directory`.
#[derive(Debug, Clone)]
pub struct LocalBackup {
    pub uuid: String,
    pub ignore: String,
    backup_dir: PathBuf,
}

impl LocalBackup {
    pub fn new(uuid: impl Into<String>, ignore: impl Into<String>, backup_dir: impl Into<PathBuf>) -> Self {
        Self {
            uuid: uuid.into(),
            ignore: ignore.into(),
            backup_dir: backup_dir.into(),
        }
    }

    /// Validates that `uuid` is a canonical lowercase UUID.
    pub fn validate_identifier(&self) -> Result<String, ServerError> {
        validate_backup_uuid(&self.uuid)
    }

    pub fn path(&self) -> PathBuf {
        let id = self.validate_identifier().unwrap_or_else(|_| {
            Path::new(&self.uuid)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default()
        });
        self.backup_dir.join(format!("{id}.tar.gz"))
    }

    /// Locates the local backup file on disk, validating UUID and rejecting directories
    /// (matching Go `backup.LocateLocal`).
    pub fn locate(&self) -> Result<fs::Metadata, ServerError> {
        self.validate_identifier()?;
        let meta = fs::metadata(self.path()).map_err(|e| ServerError::Other(e.to_string()))?;
        if meta.is_dir() {
            return Err(ServerError::Other("invalid archive, is directory".to_string()));
        }
        Ok(meta)
    }

    pub fn size(&self) -> Result<u64, ServerError> {
        Ok(self.locate()?.len())
    }

    pub fn checksum(&self) -> Result<String, ServerError> {
        self.validate_identifier()?;
        let mut file = File::open(self.path()).map_err(|e| ServerError::Other(e.to_string()))?;
        let mut hasher = Sha1::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = file.read(&mut buf).map_err(|e| ServerError::Other(e.to_string()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    pub fn details(&self, parts: Vec<BackupPart>) -> Result<ArchiveDetails, ServerError> {
        let checksum = self.checksum()?;
        let size = self.size()?;
        Ok(ArchiveDetails {
            checksum,
            checksum_type: "sha1".to_string(),
            size,
            parts,
        })
    }

    pub fn remove(&self) -> Result<(), ServerError> {
        self.validate_identifier()?;
        let p = self.path();
        if p.exists() {
            fs::remove_file(p).map_err(|e| ServerError::Other(e.to_string()))?;
        }
        Ok(())
    }

    /// Generates a `.tar.gz` backup of `fs`, respecting `ignore_patterns` (or `.pteroignore`),
    /// using global `write_limit` and `compression_level` settings.
    pub fn generate(&self, fs: &Filesystem, ignore_patterns: &str) -> Result<ArchiveDetails, ServerError> {
        self.generate_with_options(fs, ignore_patterns, &BackupOptions::from_global_or_default())
    }

    /// Generates a `.tar.gz` backup of `fs` with explicit `BackupOptions`.
    /// Preserves Egg `file_denylist` files, symlinks, file modes, and `mtime`.
    pub fn generate_with_options(
        &self,
        fs: &Filesystem,
        ignore_patterns: &str,
        opts: &BackupOptions,
    ) -> Result<ArchiveDetails, ServerError> {
        self.validate_identifier()?;
        fs::create_dir_all(&self.backup_dir).map_err(|e| ServerError::Other(e.to_string()))?;

        let effective_ignore = if !ignore_patterns.is_empty() {
            ignore_patterns.to_string()
        } else {
            match read_pteroignore(fs) {
                Ok(i) => i,
                Err(err) => {
                    tracing::warn!(%err, backup = %self.uuid, "failed to get server-wide ignored files from .pteroignore");
                    String::new()
                }
            }
        };

        let matcher = if effective_ignore.is_empty() {
            None
        } else {
            Some(GitIgnoreMatcher::from_str(&effective_ignore).map_err(ServerError::Other)?)
        };

        let out_path = self.path();
        let build_res: Result<(), ServerError> = (|| {
            let file = create_backup_file_0600(&out_path)?;
            let limited = RateLimitWriter::new(file, opts.write_limit_bytes_per_sec);
            let compression = compression_from_level(&opts.compression_level);
            let limited = write_tar_gz_archive(
                fs,
                limited,
                matcher.as_ref(),
                compression,
                opts.cancel.as_ref(),
                None,
            )?;
            let f = limited.into_inner();
            f.sync_all().map_err(|e| ServerError::Other(e.to_string()))?;
            Ok(())
        })();

        if let Err(err) = build_res {
            let _ = fs::remove_file(&out_path);
            return Err(err);
        }

        match self.details(Vec::new()) {
            Ok(ad) => Ok(ad),
            Err(err) => {
                let _ = fs::remove_file(&out_path);
                Err(err)
            }
        }
    }

    /// Restores the local backup into `fs`, optionally truncating existing server files first.
    pub fn restore<F>(&self, fs: &Filesystem, truncate: bool, on_entry: F) -> Result<(), ServerError>
    where
        F: FnMut(&str),
    {
        self.restore_with_options(fs, truncate, &RestoreOptions::from_global_or_default(), on_entry)
    }

    /// Restores the local backup into `fs` with explicit `RestoreOptions`.
    pub fn restore_with_options<F>(
        &self,
        fs: &Filesystem,
        truncate: bool,
        opts: &RestoreOptions,
        on_entry: F,
    ) -> Result<(), ServerError>
    where
        F: FnMut(&str),
    {
        self.locate()?;
        let file = File::open(self.path()).map_err(|e| ServerError::Other(e.to_string()))?;
        restore_from_reader_with_options(fs, file, truncate, opts, on_entry)
    }
}

fn create_backup_file_0600(path: &Path) -> Result<File, ServerError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|e| ServerError::Other(e.to_string()))
}

struct CountingCancelReader<'a, R> {
    inner: R,
    progress: Option<&'a Arc<AtomicU64>>,
    cancel: Option<&'a CancellationToken>,
}

impl<'a, R: Read> Read for CountingCancelReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(CancellationToken::is_cancelled) {
            // io::copy retries Interrupted forever, even after cancellation.
            return Err(io::Error::other("archive cancelled"));
        }
        let n = self.inner.read(buf)?;
        if n > 0
            && let Some(p) = self.progress
        {
            p.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// Shared `.tar.gz` archive builder used by both backups and outgoing server transfers.
/// Intentionally does NOT exclude Egg `file_denylist` entries; preserves symlinks, modes, and `mtime`.
pub(crate) fn write_tar_gz_archive<W: Write>(
    fs: &Filesystem,
    out: W,
    ignore: Option<&GitIgnoreMatcher>,
    compression: Compression,
    cancel: Option<&CancellationToken>,
    progress: Option<&Arc<AtomicU64>>,
) -> Result<W, ServerError> {
    let enc = GzEncoder::new(out, compression);
    let mut tar = TarBuilder::new(enc);
    let root = fs.canonical_root();

    for entry_res in WalkDir::new(root).follow_links(false) {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(ServerError::Other("archive cancelled".to_string()));
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                if e.io_error().is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound) {
                    continue;
                }
                return Err(ServerError::Other(e.to_string()));
            }
        };
        let entry_path = entry.path();
        if entry_path == root {
            continue;
        }
        let rel = entry_path
            .strip_prefix(root)
            .map_err(|e| ServerError::Other(e.to_string()))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");

        let meta = match fs::symlink_metadata(entry_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(ServerError::Other(e.to_string())),
        };

        // Directories are walked recursively; files carry their full relative path (matching Go archive.go:251).
        if meta.file_type().is_dir() {
            continue;
        }

        if let Some(matcher) = ignore {
            let check_str = format!("/{rel_str}");
            if matcher.matches_path(&check_str) {
                continue;
            }
        }

        if meta.file_type().is_symlink() {
            let target = match fs::read_link(entry_path) {
                Ok(t) => t,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    tracing::warn!(name = %rel_str, error = %e, "failed reading symlink for archive; skipping");
                    continue;
                }
            };
            let target_str = target.to_string_lossy().replace('\\', "/");
            let mut header = TarHeader::new_gnu();
            header.set_metadata_in_mode(&meta, tar::HeaderMode::Complete);
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            tar.append_link(&mut header, &rel_str, &target_str)
                .map_err(|e| ServerError::Other(e.to_string()))?;
            continue;
        }

        if !meta.file_type().is_file() {
            // Skip sockets, FIFOs, and special device files (matching Go archive.go:317).
            continue;
        }

        if Path::new(&rel_str) != rel {
            return Err(FilesystemError::bad_path_resolution(&rel_str, "ambiguous archive path").into());
        }
        let file = match fs.open_regular_read(&rel_str) {
            Ok(file) => file,
            Err(e) if e.code == crate::server::errors::FilesystemErrorCode::NotExist => continue,
            Err(e) => return Err(e.into()),
        };
        let open_meta = file.metadata().map_err(FilesystemError::from)?;
        let size = open_meta.len();
        let mut header = TarHeader::new_gnu();
        header.set_metadata_in_mode(&open_meta, tar::HeaderMode::Complete);
        header.set_entry_type(EntryType::Regular);
        header.set_size(size);

        let reader = CountingCancelReader {
            inner: file.take(size),
            progress,
            cancel,
        };
        tar.append_data(&mut header, &rel_str, reader)
            .map_err(|e| ServerError::Other(e.to_string()))?;
    }

    tar.finish().map_err(|e| ServerError::Other(e.to_string()))?;
    let enc = tar.into_inner().map_err(|e| ServerError::Other(e.to_string()))?;
    let out = enc.finish().map_err(|e| ServerError::Other(e.to_string()))?;
    Ok(out)
}

/// Shared tar.gz extraction helper used by both local/remote backup restoration and transfers.
/// Uses global `RestoreOptions` (`write_limit`, `uid`/`gid` `lchown`) and preserves Egg-denylisted files,
/// symlinks, file permissions, and modification timestamps.
pub fn restore_from_reader<R: Read, F>(
    fs: &Filesystem,
    reader: R,
    truncate: bool,
    on_entry: F,
) -> Result<(), ServerError>
where
    F: FnMut(&str),
{
    restore_from_reader_with_options(
        fs,
        reader,
        truncate,
        &RestoreOptions::from_global_or_default(),
        on_entry,
    )
}

/// Shared tar.gz extraction helper with explicit `RestoreOptions`.
pub fn restore_from_reader_with_options<R: Read, F>(
    fs: &Filesystem,
    reader: R,
    truncate: bool,
    opts: &RestoreOptions,
    mut on_entry: F,
) -> Result<(), ServerError>
where
    F: FnMut(&str),
{
    if fs.max_disk() < 0 {
        return Err(FilesystemError::disk_space().into());
    }
    if opts.cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
        return Err(ServerError::Other("restore cancelled".into()));
    }
    if truncate {
        fs.truncate_root_directory()?;
    }

    let limited = RateLimitReader::new(reader, opts.write_limit_bytes_per_sec);
    let gz = GzDecoder::new(limited);
    let mut tar = TarArchive::new(gz);

    let entries = tar.entries().map_err(|e| ServerError::Other(e.to_string()))?;
    for entry_res in entries {
        if opts.cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(ServerError::Other("restore cancelled".to_string()));
        }
        let mut entry = entry_res.map_err(|e| ServerError::Other(e.to_string()))?;
        let rel = entry
            .path()
            .map_err(|e| ServerError::Other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");

        if rel.len() > MAX_ARCHIVE_ENTRY_NAME_LENGTH {
            return Err(ServerError::Other(
                "filesystem: archive contains an entry with a name that is too long".to_string(),
            ));
        }

        let rel_path = normalize_relative_components(&rel)?;
        if rel_path.as_os_str().is_empty() {
            continue;
        }

        let entry_type = entry.header().entry_type();
        let mode_opt = entry.header().mode().ok();
        let mtime_opt = entry.header().mtime().ok();
        let link_name_opt = entry
            .link_name()
            .ok()
            .flatten()
            .map(|p| p.to_string_lossy().to_string());

        on_entry(&rel);

        let path = rel_path.to_string_lossy();
        if entry_type.is_dir() {
            fs.mkdir_all_rel(&rel_path, &path)?;
            #[cfg(unix)]
            if let Some(mode) = mode_opt {
                use std::os::unix::fs::PermissionsExt;
                let dir = fs.open_existing(&path, false, true)?;
                dir.set_permissions(fs::Permissions::from_mode((mode & 0o777) | 0o700))
                    .map_err(FilesystemError::from)?;
            }
        } else if entry_type.is_symlink() {
            let Some(target) = link_name_opt.filter(|s| !s.is_empty()) else {
                continue;
            };
            validate_symlink_containment(&path, &target)?;
            #[cfg(unix)]
            match fs.symlink_file_unchecked(&target, &path) {
                Ok(()) => {}
                Err(e) if crate::server::filesystem::is_already_exists_err(&e) => continue,
                Err(e) => return Err(e.into()),
            }
            #[cfg(windows)]
            {
                if let Some(parent) = rel_path.parent() {
                    fs.mkdir_all_rel(parent, &path)?;
                }
                let dst = fs.safe_path_nofollow(&path)?;
                match std::os::windows::fs::symlink_file(&target, &dst) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) if e.raw_os_error() == Some(1314) => {
                        tracing::warn!(path = %path, "skipping symlink restore without Windows symlink privilege");
                        continue;
                    }
                    Err(e) => return Err(FilesystemError::from(e).into()),
                }
            }
        } else if entry_type.is_file() {
            fs.unlink_if_symlink(&path)?;
            let size = entry.size();
            let mut reader = CountingCancelReader {
                inner: &mut entry,
                progress: None,
                cancel: opts.cancel.as_ref(),
            };
            let file = fs.write_reader_internal(&path, &mut reader, size, mode_opt.unwrap_or(0o644))?;
            if let Some(ts) = mtime_opt.and_then(|secs| UNIX_EPOCH.checked_add(Duration::from_secs(secs))) {
                let times = FileTimes::new().set_accessed(ts).set_modified(ts);
                let _ = file.set_times(times);
            }
        } else {
            // Hard links, devices, FIFOs and other special files are not restored.
            continue;
        }
        #[cfg(unix)]
        if !opts.rootless && unsafe { libc::geteuid() } == 0
            && let (Some(uid), Some(gid)) = (opts.uid, opts.gid)
        {
            fs.chown_path_as(&path, uid, gid)?;
        }
    }
    Ok(())
}

pub enum RestoreSource {
    Local(File),
    Remote(reqwest::Response),
}

impl RestoreSource {
    pub async fn restore(
        self,
        fs: Arc<Filesystem>,
        truncate: bool,
        events: EventBus,
    ) -> Result<(), ServerError> {
        self.restore_with_options(fs, truncate, events, RestoreOptions::from_global_or_default())
            .await
    }

    pub async fn restore_with_options(
        self,
        fs: Arc<Filesystem>,
        truncate: bool,
        events: EventBus,
        opts: RestoreOptions,
    ) -> Result<(), ServerError> {
        use futures_util::TryStreamExt;
        use tokio_util::io::{StreamReader, SyncIoBridge};
        tokio::task::spawn_blocking(move || {
            let reader: Box<dyn Read> = match self {
                Self::Local(file) => Box::new(file),
                Self::Remote(response) => {
                    let stream = response.bytes_stream().map_err(io::Error::other);
                    Box::new(SyncIoBridge::new(StreamReader::new(stream)))
                }
            };
            restore_from_reader_with_options(&fs, reader, truncate, &opts, move |entry| {
                events.publish(ServerEvent::DaemonMessage(format!("(restoring): {entry}")));
            })
        })
        .await
        .map_err(|e| ServerError::Other(e.to_string()))?
    }
}

/// S3 multipart backup uploader matching Go `server/backup/backup_s3.go`.
#[derive(Debug, Clone)]
pub struct S3Backup {
    pub uuid: String,
    pub ignore: String,
    backup_dir: PathBuf,
}

impl S3Backup {
    pub fn new(uuid: impl Into<String>, ignore: impl Into<String>, backup_dir: impl Into<PathBuf>) -> Self {
        Self {
            uuid: uuid.into(),
            ignore: ignore.into(),
            backup_dir: backup_dir.into(),
        }
    }

    /// Generates a local `.tar.gz` archive (offloaded via `spawn_blocking`), fetches presigned part URLs
    /// from the Panel, streams each part directly from disk using a dedicated 2h-timeout S3 HTTP client
    /// (with jittered exponential backoff on 5xx), removes the local temp file even on cancellation,
    /// and returns `ArchiveDetails`.
    pub async fn generate(
        &self,
        fs: &Filesystem,
        panel: &PanelClient,
        _http: &reqwest::Client,
        ignore_patterns: &str,
    ) -> Result<ArchiveDetails, ServerError> {
        let s3_http = build_s3_http_client();
        self.generate_inner(
            fs,
            panel,
            &s3_http,
            ignore_patterns,
            BackupOptions::from_global_or_default(),
        )
        .await
    }

    /// Generates and uploads an S3 backup with explicit `BackupOptions` and optional custom HTTP client.
    pub async fn generate_with_options(
        &self,
        fs: Arc<Filesystem>,
        panel: &PanelClient,
        http: Option<&reqwest::Client>,
        ignore_patterns: &str,
        opts: BackupOptions,
    ) -> Result<ArchiveDetails, ServerError> {
        let owned_client;
        let client = match http {
            Some(c) => c,
            None => {
                owned_client = build_s3_http_client();
                &owned_client
            }
        };
        self.generate_inner_arc(fs, panel, client, ignore_patterns, opts)
            .await
    }

    async fn generate_inner(
        &self,
        fs: &Filesystem,
        panel: &PanelClient,
        http: &reqwest::Client,
        ignore_patterns: &str,
        opts: BackupOptions,
    ) -> Result<ArchiveDetails, ServerError> {
        let local = LocalBackup::new(&self.uuid, &self.ignore, &self.backup_dir);
        local.validate_identifier()?;
        let archive_path = local.path();
        let mut guard = TempFileGuard::new(archive_path.clone());

        // Offload blocking archive creation to a blocking thread using a lightweight Filesystem view
        // rooted at the same canonical directory so we never block a Tokio async worker.
        let root = fs.canonical_root().to_path_buf();
        let max_disk = fs.max_disk();
        let local_clone = local.clone();
        let ignore_owned = ignore_patterns.to_string();
        let opts_clone = opts.clone();
        let mut details = tokio::task::spawn_blocking(move || {
            let fs_view = Filesystem::new(root, max_disk, &[])?;
            local_clone.generate_with_options(&fs_view, &ignore_owned, &opts_clone)
        })
        .await
        .map_err(|e| ServerError::Other(e.to_string()))??;

        let urls = panel
            .get_backup_remote_upload_urls(&self.uuid, details.size as i64)
            .await
            .map_err(|e| ServerError::Panel(e.to_string()))?;

        let parts = upload_file_parts_with_cancel(
            http,
            &archive_path,
            details.size,
            &urls.parts,
            urls.part_size,
            S3_RETRY_MAX_ELAPSED,
            opts.cancel.as_ref(),
        )
        .await?;

        guard.remove_now();
        details.parts = parts;
        Ok(details)
    }

    async fn generate_inner_arc(
        &self,
        fs: Arc<Filesystem>,
        panel: &PanelClient,
        http: &reqwest::Client,
        ignore_patterns: &str,
        opts: BackupOptions,
    ) -> Result<ArchiveDetails, ServerError> {
        let local = LocalBackup::new(&self.uuid, &self.ignore, &self.backup_dir);
        local.validate_identifier()?;
        let archive_path = local.path();
        let mut guard = TempFileGuard::new(archive_path.clone());

        let local_clone = local.clone();
        let ignore_owned = ignore_patterns.to_string();
        let opts_clone = opts.clone();
        let mut details = tokio::task::spawn_blocking(move || {
            local_clone.generate_with_options(&fs, &ignore_owned, &opts_clone)
        })
        .await
        .map_err(|e| ServerError::Other(e.to_string()))??;

        let urls = panel
            .get_backup_remote_upload_urls(&self.uuid, details.size as i64)
            .await
            .map_err(|e| ServerError::Panel(e.to_string()))?;

        let parts = upload_file_parts_with_cancel(
            http,
            &archive_path,
            details.size,
            &urls.parts,
            urls.part_size,
            S3_RETRY_MAX_ELAPSED,
            opts.cancel.as_ref(),
        )
        .await?;

        guard.remove_now();
        details.parts = parts;
        Ok(details)
    }
}

/// Streams `file_path` in chunks of `part_size` directly from disk to `part_urls`
/// (zero full-part RAM buffering) and returns ETags + 1-indexed part numbers.
pub async fn upload_file_parts(
    http: &reqwest::Client,
    file_path: &Path,
    total_size: u64,
    part_urls: &[String],
    part_size: i64,
    max_retry_elapsed: Duration,
) -> Result<Vec<BackupPart>, ServerError> {
    upload_file_parts_with_cancel(
        http,
        file_path,
        total_size,
        part_urls,
        part_size,
        max_retry_elapsed,
        None,
    )
    .await
}

/// Streams `file_path` parts to `part_urls` with cancellation support.
pub async fn upload_file_parts_with_cancel(
    http: &reqwest::Client,
    file_path: &Path,
    total_size: u64,
    part_urls: &[String],
    part_size: i64,
    max_retry_elapsed: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<BackupPart>, ServerError> {
    if part_urls.is_empty() {
        return Err(ServerError::Other(
            "backup: no S3 upload part URLs provided".to_string(),
        ));
    }
    if part_size <= 0 {
        return Err(ServerError::Other("backup: invalid S3 part_size".to_string()));
    }

    let meta = tokio::fs::metadata(file_path)
        .await
        .map_err(|e| ServerError::Other(e.to_string()))?;
    if meta.len() < total_size {
        return Err(ServerError::Other(format!(
            "backup: archive file truncated ({} < {total_size})",
            meta.len()
        )));
    }

    let mut uploaded = Vec::with_capacity(part_urls.len());
    let part_size_u64 = part_size as u64;

    for (idx, url) in part_urls.iter().enumerate() {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(ServerError::Other("backup: S3 upload cancelled".to_string()));
        }
        let offset = (idx as u64).saturating_mul(part_size_u64);
        let expected_len = if idx + 1 < part_urls.len() {
            part_size_u64
        } else {
            total_size.saturating_sub(offset)
        };

        let etag = upload_s3_part_from_file(
            http,
            url,
            file_path,
            offset,
            expected_len,
            max_retry_elapsed,
            cancel,
        )
        .await?;

        tracing::info!(part_id = idx + 1, "successfully uploaded backup part");
        uploaded.push(BackupPart {
            etag,
            part_number: (idx + 1) as i32,
        });
    }

    Ok(uploaded)
}

async fn upload_s3_part_from_file(
    http: &reqwest::Client,
    url: &str,
    file_path: &Path,
    offset: u64,
    expected_len: u64,
    max_retry_elapsed: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<String, ServerError> {
    let start = Instant::now();
    let mut current_interval = S3_BACKOFF_INITIAL;

    loop {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(ServerError::Other("backup: S3 upload cancelled".to_string()));
        }

        let mut file = tokio::fs::File::open(file_path)
            .await
            .map_err(|e| ServerError::Other(format!("backup: failed to open archive for S3 part: {e}")))?;
        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(|e| ServerError::Other(format!("backup: failed to rewind S3 part: {e}")))?;

        let body = if expected_len == 0 {
            reqwest::Body::from(Bytes::new())
        } else {
            let limited = file.take(expected_len);
            let stream = ReaderStream::with_capacity(limited, S3_STREAM_CHUNK_BYTES);
            reqwest::Body::wrap_stream(stream)
        };

        let send_fut = http
            .put(url)
            .header(reqwest::header::CONTENT_LENGTH, expected_len)
            .header(reqwest::header::CONTENT_TYPE, "application/x-gzip")
            .body(body)
            .send();

        let resp = if let Some(tok) = cancel {
            tokio::select! {
                _ = tok.cancelled() => {
                    return Err(ServerError::Other("backup: S3 upload cancelled".to_string()));
                }
                res = send_fut => res,
            }
        } else {
            send_fut.await
        };

        match resp {
            Ok(res) => {
                let status = res.status();
                if status == StatusCode::OK {
                    let etag = res
                        .headers()
                        .get(reqwest::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    return Ok(etag);
                }

                let err = ServerError::Other(format!(
                    "backup: failed to put S3 object: [HTTP/{}] {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("")
                ));
                // Only retry on 5xx errors; any 4xx or non-5xx unexpected status is permanent (Go backup_s3.go:258-267).
                if !status.is_server_error() || start.elapsed() >= max_retry_elapsed {
                    return Err(err);
                }
            }
            Err(e) => {
                if start.elapsed() >= max_retry_elapsed {
                    return Err(ServerError::Other(format!(
                        "backup: S3 HTTP request failed: {e}"
                    )));
                }
            }
        }

        let sleep_dur = jittered_backoff(current_interval);
        if let Some(tok) = cancel {
            tokio::select! {
                _ = tok.cancelled() => {
                    return Err(ServerError::Other("backup: S3 upload cancelled".to_string()));
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        } else {
            tokio::time::sleep(sleep_dur).await;
        }
        current_interval = (current_interval * 2).min(S3_BACKOFF_MAX_INTERVAL);
    }
}

/// Uploads a single in-memory S3 part with jittered exponential backoff on 5xx / transient errors,
/// requiring strictly `200 OK` and returning its ETag.
pub async fn upload_s3_part(
    http: &reqwest::Client,
    url: &str,
    data: Bytes,
    max_retry_elapsed: Duration,
) -> Result<String, ServerError> {
    let start = Instant::now();
    let mut current_interval = S3_BACKOFF_INITIAL;
    let len = data.len();

    loop {
        let resp = http
            .put(url)
            .header(reqwest::header::CONTENT_LENGTH, len)
            .header(reqwest::header::CONTENT_TYPE, "application/x-gzip")
            .body(data.clone())
            .send()
            .await;

        match resp {
            Ok(res) => {
                let status = res.status();
                if status == StatusCode::OK {
                    let etag = res
                        .headers()
                        .get(reqwest::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    return Ok(etag);
                }

                let err = ServerError::Other(format!(
                    "backup: failed to put S3 object: [HTTP/{}] {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("")
                ));
                if !status.is_server_error() || start.elapsed() >= max_retry_elapsed {
                    return Err(err);
                }
            }
            Err(e) => {
                if start.elapsed() >= max_retry_elapsed {
                    return Err(ServerError::Other(format!(
                        "backup: S3 HTTP request failed: {e}"
                    )));
                }
            }
        }

        let sleep_dur = jittered_backoff(current_interval);
        tokio::time::sleep(sleep_dur).await;
        current_interval = (current_interval * 2).min(S3_BACKOFF_MAX_INTERVAL);
    }
}

/// Jittered backoff matching `cenkalti/backoff` randomization factor `0.5` (`[0.5x, 1.5x]`).
fn jittered_backoff(base: Duration) -> Duration {
    let factor: f64 = rand::thread_rng().gen_range(0.5..=1.5);
    Duration::from_secs_f64((base.as_secs_f64() * factor).max(0.01))
}

/// Reads `.pteroignore` directly from the server root without Egg denylist blocking,
/// rejecting symlinks and enforcing `MAX_IGNORE_LENGTH` via bounded `Read::take`.
fn read_pteroignore(fs: &Filesystem) -> Result<String, FilesystemError> {
    let path = fs.canonical_root().join(".pteroignore");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(FilesystemError::from(e)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_IGNORE_LENGTH as u64 {
        return Ok(String::new());
    }
    let file = File::open(&path)?;
    let mut buf = Vec::new();
    file.take((MAX_IGNORE_LENGTH + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_IGNORE_LENGTH {
        return Ok(String::new());
    }
    let s = String::from_utf8_lossy(&buf).to_string();
    validate_ignore(&s).map_err(FilesystemError::unknown)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn backup_generate_checksum_and_restore_roundtrip() {
        let server_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();

        let fs = Filesystem::new(server_dir.path(), 0, &[]).unwrap();
        fs.write_file("world/level.dat", b"level-data").unwrap();
        fs.write_file("logs/latest.log", b"ignored-log").unwrap();
        fs.write_file(".pteroignore", b"logs/\n").unwrap();

        let uuid = Uuid::new_v4().hyphenated().to_string();
        let backup = LocalBackup::new(&uuid, "", backup_dir.path());
        let details = backup.generate(&fs, "").unwrap();

        assert_eq!(details.checksum_type, "sha1");
        assert_eq!(details.checksum.len(), 40);
        assert!(details.size > 0);

        // Truncate and restore into clean server dir
        let mut restored_entries = Vec::new();
        backup
            .restore(&fs, true, |name| restored_entries.push(name.to_string()))
            .unwrap();

        assert_eq!(fs.read_file("world/level.dat").unwrap(), b"level-data");
        assert!(fs.read_file("logs/latest.log").is_err());
        assert!(restored_entries.iter().any(|e| e == "world/level.dat"));

        backup.remove().unwrap();
        assert!(!backup.path().exists());
    }

    #[test]
    fn backup_preserves_egg_denylisted_files_and_mtime_across_create_and_restore() {
        let server_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();

        // Write a denylisted file directly on disk (representing server-owned file hidden from users).
        let secret_dir = server_dir.path().join("protected");
        fs::create_dir_all(&secret_dir).unwrap();
        let secret_file = secret_dir.join("egg.secret");
        fs::write(&secret_file, b"must-survive-backup").unwrap();
        let fixed_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(&secret_file)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();

        let fs = Filesystem::new(
            server_dir.path(),
            0,
            &["protected/".to_string(), "*.secret".to_string()],
        )
        .unwrap();
        fs.write_file("normal.txt", b"hello").unwrap();

        let uuid = Uuid::new_v4().hyphenated().to_string();
        let backup = LocalBackup::new(&uuid, "", backup_dir.path());
        backup.generate(&fs, "").unwrap();

        // Wipe and restore
        backup.restore(&fs, true, |_| {}).unwrap();
        assert_eq!(fs::read(&secret_file).unwrap(), b"must-survive-backup");
        assert_eq!(fs.read_file("normal.txt").unwrap(), b"hello");

        let restored_mtime = fs::metadata(&secret_file).unwrap().modified().unwrap();
        assert_eq!(
            restored_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1_700_000_000
        );
    }

    #[test]
    fn backup_rejects_invalid_and_uppercase_uuids_and_directories() {
        let backup_dir = TempDir::new().unwrap();
        let bad = LocalBackup::new("../evil", "", backup_dir.path());
        assert!(matches!(bad.validate_identifier(), Err(ServerError::InvalidUuid(_))));

        let upper = Uuid::new_v4().hyphenated().to_string().to_uppercase();
        let upper_bk = LocalBackup::new(&upper, "", backup_dir.path());
        assert!(matches!(
            upper_bk.validate_identifier(),
            Err(ServerError::InvalidUuid(_))
        ));

        let valid = Uuid::new_v4().hyphenated().to_string();
        let dir_bk = LocalBackup::new(&valid, "", backup_dir.path());
        fs::create_dir_all(dir_bk.path()).unwrap();
        assert!(dir_bk.locate().is_err());
    }

    #[test]
    fn backup_honors_compression_level_and_write_limit_and_cancellation() {
        assert_eq!(compression_from_level("none"), Compression::none());
        assert_eq!(compression_from_level("best_compression"), Compression::best());
        assert_eq!(compression_from_level("best_speed"), Compression::fast());
        assert_eq!(compression_from_level("anything"), Compression::fast());

        let server_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();
        let fs = Filesystem::new(server_dir.path(), 0, &[]).unwrap();
        fs.write_file("data.bin", &vec![b'A'; 16 * 1024]).unwrap();

        // Pre-cancelled token aborts cleanly and leaves no archive behind.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let uuid = Uuid::new_v4().hyphenated().to_string();
        let backup = LocalBackup::new(&uuid, "", backup_dir.path());
        let opts = BackupOptions {
            write_limit_bytes_per_sec: 0,
            compression_level: "none".to_string(),
            cancel: Some(cancel),
        };
        assert!(backup.generate_with_options(&fs, "", &opts).is_err());
        assert!(!backup.path().exists());

        // None compression produces larger archive than best_compression on repetitive data.
        let id_none = Uuid::new_v4().hyphenated().to_string();
        let id_best = Uuid::new_v4().hyphenated().to_string();
        let bk_none = LocalBackup::new(&id_none, "", backup_dir.path());
        let bk_best = LocalBackup::new(&id_best, "", backup_dir.path());
        let d_none = bk_none
            .generate_with_options(
                &fs,
                "",
                &BackupOptions {
                    write_limit_bytes_per_sec: 0,
                    compression_level: "none".into(),
                    cancel: None,
                },
            )
            .unwrap();
        let d_best = bk_best
            .generate_with_options(
                &fs,
                "",
                &BackupOptions {
                    write_limit_bytes_per_sec: 0,
                    compression_level: "best_compression".into(),
                    cancel: None,
                },
            )
            .unwrap();
        assert!(d_none.size > d_best.size);
    }

    #[test]
    fn restore_checks_write_ban_and_cancellation_before_truncating() {
        let dir = TempDir::new().unwrap();
        let fs = Filesystem::new(dir.path(), -1, &[]).unwrap();
        let path = dir.path().join("keep");
        fs::write(&path, b"keep").unwrap();
        let archive = TarBuilder::new(GzEncoder::new(Vec::new(), Compression::fast()))
            .into_inner().unwrap().finish().unwrap();
        assert!(restore_from_reader(&fs, archive.as_slice(), true, |_| {}).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs.set_disk_limit(0);
        let token = CancellationToken::new();
        token.cancel();
        let opts = RestoreOptions::default().with_cancel(token);
        assert!(restore_from_reader_with_options(&fs, archive.as_slice(), true, &opts, |_| {}).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn restore_accounts_for_protected_entries_and_rejects_growth_over_quota() {
        let dir = TempDir::new().unwrap();
        let fs = Filesystem::new(dir.path(), 4, &["protected/".into()]).unwrap();
        let mut tar = TarBuilder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, data) in [("protected/file", "1234"), ("extra", "x")] {
            let mut header = TarHeader::new_gnu();
            header.set_mode(0o644);
            header.set_size(data.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, name, data.as_bytes()).unwrap();
        }
        let archive = tar.into_inner().unwrap().finish().unwrap();
        assert!(restore_from_reader(&fs, archive.as_slice(), false, |_| {}).is_err());
        assert_eq!(fs.cached_usage(), 4);
        assert_eq!(fs::read(dir.path().join("protected/file")).unwrap(), b"1234");
        assert!(!dir.path().join("extra").exists());
    }

    #[test]
    fn restore_rejects_traversal_and_escaping_symlinks() {
        let dst_dir = TempDir::new().unwrap();
        let fs = Filesystem::new(dst_dir.path(), 0, &[]).unwrap();

        // Build a malicious tar.gz containing an escaping symlink.
        let mut buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut buf, Compression::fast());
            let mut tar = TarBuilder::new(enc);
            let mut hdr = TarHeader::new_gnu();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            tar.append_link(&mut hdr, "escape", "../../etc/passwd").unwrap();
            tar.finish().unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }

        assert!(restore_from_reader(&fs, buf.as_slice(), false, |_| {}).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn backup_sets_0600_mode_and_roundtrips_internal_symlinks_and_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let server_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();
        let fs = Filesystem::new(server_dir.path(), 0, &[]).unwrap();

        let script = server_dir.path().join("run.sh");
        fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("run.sh", server_dir.path().join("link.sh")).unwrap();

        let uuid = Uuid::new_v4().hyphenated().to_string();
        let backup = LocalBackup::new(&uuid, "", backup_dir.path());
        backup.generate(&fs, "").unwrap();

        let bk_mode = fs::metadata(backup.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(bk_mode, 0o600);

        backup.restore(&fs, true, |_| {}).unwrap();
        let restored_mode = fs::metadata(&script).unwrap().permissions().mode() & 0o777;
        assert_eq!(restored_mode, 0o755);
        assert_eq!(
            fs::read_link(server_dir.path().join("link.sh")).unwrap(),
            PathBuf::from("run.sh")
        );
    }

    #[tokio::test]
    async fn s3_part_upload_streams_from_disk_retries_5xx_and_rejects_204_and_4xx() {
        use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::put, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/part/{id}",
                put(|State(att): State<Arc<AtomicUsize>>, body: Bytes| async move {
                    let n = att.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        (StatusCode::SERVICE_UNAVAILABLE, "retry").into_response()
                    } else {
                        (
                            StatusCode::OK,
                            [(axum::http::header::ETAG, format!("\"etag-{}\"", body.len()))],
                            "",
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/forbidden",
                put(|State(att): State<Arc<AtomicUsize>>, _: Bytes| async move {
                    att.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::FORBIDDEN, "denied")
                }),
            )
            .route(
                "/nocontent",
                put(|State(att): State<Arc<AtomicUsize>>, _: Bytes| async move {
                    att.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                }),
            )
            .with_state(Arc::clone(&attempts));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("archive.tar.gz");
        std::fs::write(&file_path, b"hello-part1-hello-part2").unwrap();

        let urls = vec![
            format!("http://{addr}/part/1"),
            format!("http://{addr}/part/2"),
        ];
        let http = build_s3_http_client();
        let parts = upload_file_parts(&http, &file_path, 23, &urls, 12, Duration::from_secs(5))
            .await
            .unwrap();

        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].part_number, 1);
        assert_eq!(parts[0].etag, "\"etag-12\"");
        assert_eq!(parts[1].part_number, 2);
        assert_eq!(parts[1].etag, "\"etag-11\"");
        assert_eq!(attempts.swap(0, Ordering::SeqCst), 3);

        // 4xx must fail immediately without waiting for retry window.
        let err = upload_file_parts(
            &http,
            &file_path,
            23,
            &[format!("http://{addr}/forbidden")],
            23,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("403"));
        assert_eq!(attempts.swap(0, Ordering::SeqCst), 1);

        // Strictly 200 OK required (204 must fail immediately, matching Go backup_s3.go:258).
        let err2 = upload_file_parts(
            &http,
            &file_path,
            23,
            &[format!("http://{addr}/nocontent")],
            23,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(err2.to_string().contains("204"));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn restore_from_url_downloads_and_extracts() {
        use axum::{routing::get, Router};

        let src_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let src_fs = Filesystem::new(src_dir.path(), 0, &[]).unwrap();
        src_fs.write_file("config.yml", b"port: 25565\n").unwrap();

        let uuid = Uuid::new_v4().hyphenated().to_string();
        let local = LocalBackup::new(&uuid, "", backup_dir.path());
        local.generate(&src_fs, "").unwrap();
        let archive_bytes = std::fs::read(local.path()).unwrap();

        let app = Router::new().route(
            "/backup.tar.gz",
            get(move || async move { archive_bytes.clone() }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dst_fs = Filesystem::new(dst_dir.path(), 0, &[]).unwrap();
        let bus = EventBus::new(16);
        let dst_fs = Arc::new(dst_fs);
        let response = reqwest::get(format!("http://{addr}/backup.tar.gz"))
            .await
            .unwrap();
        RestoreSource::Remote(response)
            .restore(dst_fs.clone(), true, bus)
            .await
            .unwrap();
        assert_eq!(dst_fs.read_file("config.yml").unwrap(), b"port: 25565\n");
    }
}
