//! Sandboxed SFTP filesystem handler implementing `russh_sftp::server::Handler`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use russh_sftp::protocol::{
    Attrs, Data, File as SftpFile, FileAttributes, Handle, Name, OpenFlags, SftpHandle,
    SftpString, Status, StatusCode, Version,
};
use russh_sftp::server::Handler;

use crate::database::Database;
use crate::server::activity::{
    ACTIVITY_SFTP_CREATE, ACTIVITY_SFTP_CREATE_DIRECTORY, ACTIVITY_SFTP_DELETE,
    ACTIVITY_SFTP_RENAME, ACTIVITY_SFTP_WRITE,
};
use crate::server::errors::{FilesystemError, FilesystemErrorCode};
use crate::server::filesystem::{Filesystem, GitIgnoreMatcher};

use super::event::SftpEventLogger;
use super::permissions::{
    PERM_FILE_CREATE, PERM_FILE_DELETE, PERM_FILE_READ, PERM_FILE_READ_CONTENT, PERM_FILE_UPDATE,
    SftpSessionContext,
};

pub const MAX_OPEN_FILES: usize = 64;
pub const MAX_OPEN_DIR_HANDLES: usize = 8;
/// Number of directory entries returned per `SSH_FXP_READDIR` response packet.
pub const READDIR_CHUNK_SIZE: usize = 100;

/// Sandboxed path resolver and denylist evaluator for a server's virtual root.
#[derive(Clone)]
pub struct SftpSandbox {
    ctx: SftpSessionContext,
    denylist: GitIgnoreMatcher,
    fs: Option<Arc<crate::server::filesystem::Filesystem>>,
}

impl SftpSandbox {
    pub fn new(ctx: SftpSessionContext) -> Self {
        let denylist = GitIgnoreMatcher::from_lines(&ctx.denylist);
        Self {
            ctx,
            denylist,
            fs: None,
        }
    }

    pub fn context(&self) -> &SftpSessionContext {
        &self.ctx
    }

    fn canonical_root(&self) -> PathBuf {
        if let Some(fs) = &self.fs {
            fs.canonical_root().to_path_buf()
        } else {
            std::fs::canonicalize(&self.ctx.server_root)
                .unwrap_or_else(|_| self.ctx.server_root.clone())
        }
    }

    /// Normalize a client virtual path into `(parts, virt_path, had_trailing_slash)`.
    /// Rejects null bytes and any `..` traversal escaping the virtual root.
    fn parse_virtual_path(&self, raw_path: &str) -> Result<(Vec<String>, String, bool), StatusCode> {
        if raw_path.contains('\0') {
            return Err(StatusCode::BadMessage);
        }
        let cleaned = raw_path.replace('\\', "/");
        let trailing_slash = cleaned.ends_with('/') && cleaned != "/";
        let mut parts: Vec<String> = Vec::new();
        for comp in Path::new(&cleaned).components() {
            match comp {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    if parts.pop().is_none() {
                        return Err(StatusCode::PermissionDenied);
                    }
                }
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.contains('\0') {
                        return Err(StatusCode::BadMessage);
                    }
                    parts.push(s.to_string());
                }
            }
        }
        let virt = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        Ok((parts, virt, trailing_slash))
    }

    /// Resolve a client-supplied virtual path WITHOUT following a symlink at the final component.
    /// All parent directories are verified to stay within `canonical_root`.
    pub fn resolve_path_nofollow(
        &self,
        raw_path: &str,
    ) -> Result<(PathBuf, String, bool), StatusCode> {
        let (parts, virt, trailing_slash) = self.parse_virtual_path(raw_path)?;
        let canonical_root = self.canonical_root();

        if parts.is_empty() {
            return Ok((self.ctx.server_root.clone(), virt, false));
        }

        // Verify all parent directory components stay inside canonical_root without
        // resolving the final path component (so lstat/remove/rename act on symlinks directly).
        let (parent_parts, leaf) = parts.split_at(parts.len() - 1);
        let mut parent_host = canonical_root.clone();
        for seg in parent_parts {
            parent_host.push(seg);
        }

        // Walk up to the deepest existing ancestor of parent_host and verify containment.
        let mut ancestor = parent_host.as_path();
        let mut missing_tail: Vec<Component<'_>> = Vec::new();
        while !ancestor.exists() {
            if std::fs::symlink_metadata(ancestor)
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(StatusCode::PermissionDenied);
            }
            if let Some(comp) = ancestor.components().next_back() {
                missing_tail.push(comp);
            }
            match ancestor.parent() {
                Some(p) => ancestor = p,
                None => return Err(StatusCode::PermissionDenied),
            }
        }

        let canonical_ancestor =
            std::fs::canonicalize(ancestor).map_err(|_| StatusCode::PermissionDenied)?;
        if !canonical_ancestor.starts_with(&canonical_root) {
            return Err(StatusCode::PermissionDenied);
        }

        let rel_ancestor = canonical_ancestor
            .strip_prefix(&canonical_root)
            .map_err(|_| StatusCode::PermissionDenied)?;
        let mut host = self.ctx.server_root.join(rel_ancestor);
        for comp in missing_tail.into_iter().rev() {
            host.push(comp.as_os_str());
        }
        host.push(&leaf[0]);

        Ok((host, virt, trailing_slash))
    }

    /// Resolve a client-supplied virtual path into `(host_path, normalized_virtual_path)`.
    /// Rejects any path traversal or parent symlink that attempts to escape the virtual root.
    pub fn resolve_path(&self, raw_path: &str) -> Result<(PathBuf, String), StatusCode> {
        let (host, virt, _) = self.resolve_path_nofollow(raw_path)?;
        Ok((host, virt))
    }

    pub fn is_denylisted(&self, virt_path: &str) -> bool {
        let rel = virt_path.trim_start_matches('/');
        if rel.is_empty() {
            return false;
        }
        self.fs
            .as_ref()
            .is_some_and(|fs| fs.is_ignored(&[virt_path]).is_err())
            || self.denylist.matches_path(virt_path)
    }

    fn check_denylist_with_hint(&self, virt: &str, is_dir: bool) -> Result<(), StatusCode> {
        if self.is_denylisted(virt) {
            return Err(StatusCode::PermissionDenied);
        }
        if is_dir && virt != "/" {
            let with_slash = format!("{}/", virt.trim_end_matches('/'));
            if self.is_denylisted(&with_slash) {
                return Err(StatusCode::PermissionDenied);
            }
        }
        Ok(())
    }

    /// Resolve a path without following a final symlink and verify it is not on the denylist.
    pub fn resolve_allowed(&self, raw_path: &str) -> Result<(PathBuf, String), StatusCode> {
        let (host, virt, trailing_slash) = self.resolve_path_nofollow(raw_path)?;
        let is_dir = trailing_slash
            || std::fs::symlink_metadata(&host).is_ok_and(|m| m.is_dir());
        self.check_denylist_with_hint(&virt, is_dir)?;
        // A parent symlink may have changed the virtual path used by the Egg rules.
        let resolved = host.strip_prefix(&self.ctx.server_root)
            .map_err(|_| StatusCode::PermissionDenied)?;
        let resolved = format!("/{}", resolved.to_string_lossy().replace('\\', "/"));
        if resolved != virt {
            self.check_denylist_with_hint(&resolved, is_dir)?;
        }
        Ok((host, virt))
    }

    /// If `host` is a symlink, verify its resolved target stays inside `canonical_root`
    /// and is NOT denylisted (prevents symlink-to-denylisted-file bypass).
    #[cfg(not(target_os = "linux"))]
    fn resolve_symlink_target_allowed(
        &self,
        host: &Path,
        expect_dir: bool,
    ) -> Result<PathBuf, StatusCode> {
        let meta = match std::fs::symlink_metadata(host) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(StatusCode::NoSuchFile),
            Err(_) => return Err(StatusCode::Failure),
        };
        if !meta.file_type().is_symlink() {
            return Ok(host.to_path_buf());
        }
        let canonical_root = self.canonical_root();
        let target = std::fs::canonicalize(host).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StatusCode::NoSuchFile,
            _ => StatusCode::PermissionDenied,
        })?;
        if !target.starts_with(&canonical_root) {
            return Err(StatusCode::PermissionDenied);
        }
        let rel = target
            .strip_prefix(&canonical_root)
            .map_err(|_| StatusCode::PermissionDenied)?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let target_virt = if rel_str.is_empty() {
            "/".to_string()
        } else {
            format!("/{rel_str}")
        };
        let target_is_dir = expect_dir || target.is_dir();
        self.check_denylist_with_hint(&target_virt, target_is_dir)?;
        Ok(target)
    }

    /// Returns `StatusCode::OpUnsupported` when global SFTP `read_only` mode is enabled,
    /// matching Go `sftp/handler.go:185-187,264-266`.
    pub fn check_writable(&self) -> Result<(), StatusCode> {
        if self.ctx.is_read_only() {
            return Err(StatusCode::OpUnsupported);
        }
        Ok(())
    }

    pub fn check_perm(&self, perm: &str) -> Result<(), StatusCode> {
        if self.ctx.can(perm) {
            Ok(())
        } else {
            Err(StatusCode::PermissionDenied)
        }
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en".to_string(),
    }
}

fn metadata_to_attrs(meta: &std::fs::Metadata) -> FileAttributes {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let atime = meta
        .accessed()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(mtime, |d| d.as_secs() as u32);
    #[cfg(unix)]
    let (uid, gid, perms) = {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.gid(), meta.mode())
    };
    #[cfg(not(unix))]
    let (uid, gid, perms) = {
        let perms = if meta.is_dir() {
            0o040755
        } else if meta.file_type().is_symlink() {
            0o120777
        } else {
            0o100644
        };
        (0u32, 0u32, perms)
    };
    FileAttributes {
        size: Some(meta.len()),
        uid: Some(uid),
        user: None,
        gid: Some(gid),
        group: None,
        permissions: Some(perms),
        atime: Some(atime),
        mtime: Some(mtime),
    }
}

#[cfg(target_os = "linux")]
fn pinned_stat_to_attrs(st: crate::server::filesystem::PinnedStat) -> FileAttributes {
    FileAttributes {
        size: Some(st.size),
        uid: Some(st.uid),
        user: None,
        gid: Some(st.gid),
        group: None,
        permissions: Some(st.mode),
        atime: Some(st.atime),
        mtime: Some(st.mtime),
    }
}

fn sftp_error(err: FilesystemError) -> StatusCode {
    match err.code {
        FilesystemErrorCode::NotExist => StatusCode::NoSuchFile,
        FilesystemErrorCode::DenylistFile | FilesystemErrorCode::PathResolution => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn apply_setstat(file: &File, attrs: &FileAttributes) -> Result<(), StatusCode> {
    #[cfg(unix)]
    if let Some(raw_mode) = attrs.permissions {
        use std::os::unix::fs::PermissionsExt;
        let mut bits = raw_mode & 0o777;
        if bits == 0 {
            bits = 0o644;
        }
        if file.metadata().map_err(|_| StatusCode::Failure)?.is_dir() {
            bits = 0o755;
        }
        file.set_permissions(std::fs::Permissions::from_mode(bits))
            .map_err(|_| StatusCode::Failure)?;
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        let mut times = std::fs::FileTimes::new();
        if let Some(atime) = attrs.atime {
            times = times.set_accessed(UNIX_EPOCH + std::time::Duration::from_secs(atime.into()));
        }
        if let Some(mtime) = attrs.mtime {
            times = times.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(mtime.into()));
        }
        file.set_times(times).map_err(|_| StatusCode::Failure)?;
    }
    Ok(())
}

struct OpenFileHandle {
    file: File,
    virt_path: String,
    can_read: bool,
    can_write: bool,
    append: bool,
}

struct OpenDirHandle {
    entries: Vec<SftpFile>,
    offset: usize,
}

pub struct SftpHandler {
    sandbox: SftpSandbox,
    events: Arc<SftpEventLogger>,
    next_handle: AtomicU64,
    files: Mutex<HashMap<Vec<u8>, OpenFileHandle>>,
    dirs: Mutex<HashMap<Vec<u8>, OpenDirHandle>>,
}

impl SftpHandler {
    pub fn new(ctx: SftpSessionContext, ip: impl Into<String>) -> Self {
        Self::new_with_db(ctx, ip, None)
    }

    pub fn new_with_db(
        ctx: SftpSessionContext,
        ip: impl Into<String>,
        db: Option<Arc<Database>>,
    ) -> Self {
        let events = Arc::new(SftpEventLogger::new_with_db(
            ctx.user_uuid.clone(),
            ctx.server_uuid.clone(),
            ip.into(),
            db,
        ));
        Self {
            sandbox: SftpSandbox::new(ctx),
            events,
            next_handle: AtomicU64::new(1),
            files: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_filesystem(mut self, fs: Arc<crate::server::filesystem::Filesystem>) -> Self {
        self.sandbox.fs = Some(fs);
        self
    }

    // Standalone sessions use the same sandbox as manager-backed sessions.
    fn filesystem(&mut self) -> Result<&Filesystem, StatusCode> {
        if self.sandbox.fs.is_none() {
            let ctx = self.sandbox.context();
            let fs = Filesystem::new(&ctx.server_root, 0, &ctx.denylist).map_err(sftp_error)?;
            self.sandbox.fs = Some(Arc::new(fs));
        }
        self.sandbox.fs.as_deref().ok_or(StatusCode::Failure)
    }

    pub fn sandbox(&self) -> &SftpSandbox {
        &self.sandbox
    }

    pub fn events(&self) -> &Arc<SftpEventLogger> {
        &self.events
    }

    fn alloc_handle(&self, prefix: &str) -> Vec<u8> {
        let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{id}").into_bytes()
    }
}

impl Handler for SftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let wants_read = pflags.contains(OpenFlags::READ);
        let wants_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::APPEND)
            || pflags.contains(OpenFlags::TRUNCATE);
        let wants_create = pflags.contains(OpenFlags::CREATE);
        let is_mutating = wants_write || wants_create;

        // Global read_only returns OpUnsupported before permission/denylist checks (Go parity).
        if is_mutating {
            self.sandbox.check_writable()?;
        }

        let filename_str = filename.to_string();
        let (host, virt) = self.sandbox.resolve_allowed(&filename_str)?;

        // Check existing entry without following a final symlink.
        let existed = match std::fs::symlink_metadata(&host) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StatusCode::PermissionDenied);
                }
                true
            }
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(_) => return Err(StatusCode::Failure),
        };

        if wants_read {
            self.sandbox.check_perm(PERM_FILE_READ_CONTENT)?;
        }
        if is_mutating {
            // Creating a new file requires ONLY file.create; modifying an existing file requires file.update.
            let perm = if existed {
                PERM_FILE_UPDATE
            } else {
                PERM_FILE_CREATE
            };
            self.sandbox.check_perm(perm)?;
        }

        if existed && wants_create && pflags.contains(OpenFlags::EXCLUDE) {
            return Err(StatusCode::Failure);
        }
        if !existed && !wants_create {
            return Err(StatusCode::NoSuchFile);
        }

        {
            let guard = self.files.lock().unwrap();
            if guard.len() >= MAX_OPEN_FILES {
                return Err(StatusCode::Failure);
            }
        }

        let fs = self.filesystem()?;
        let file = if wants_write || !existed {
            fs.open_sftp_write(&virt, !existed, pflags.contains(OpenFlags::TRUNCATE))
                .map_err(sftp_error)?
        } else {
            fs.open_read(&virt).map_err(sftp_error)?.0
        };

        if is_mutating {
            if !existed {
                self.events.log(ACTIVITY_SFTP_CREATE, &virt, None);
            } else if wants_write {
                self.events.log(ACTIVITY_SFTP_WRITE, &virt, None);
            }
        }

        let handle = self.alloc_handle("file");
        self.files.lock().unwrap().insert(
            handle.clone(),
            OpenFileHandle {
                file,
                virt_path: virt,
                can_read: wants_read,
                can_write: wants_write,
                append: pflags.contains(OpenFlags::APPEND),
            },
        );
        Ok(Handle {
            id,
            handle: SftpHandle::from(handle),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key = handle.as_bytes();
        let removed_file = self.files.lock().unwrap().remove(key).is_some();
        let removed_dir = self.dirs.lock().unwrap().remove(key).is_some();
        if !removed_file && !removed_dir {
            return Err(StatusCode::Failure);
        }
        Ok(ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let mut guard = self.files.lock().unwrap();
        let entry = guard.get_mut(handle.as_bytes()).ok_or(StatusCode::Failure)?;
        if !entry.can_read || self.sandbox.is_denylisted(&entry.virt_path) {
            return Err(StatusCode::PermissionDenied);
        }
        entry
            .file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let cap = (len as usize).min(1024 * 1024);
        let mut buf = vec![0u8; cap];
        let n = entry
            .file
            .read(&mut buf)
            .map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        if self.sandbox.context().is_protected() {
            return Err(StatusCode::PermissionDenied);
        }
        let mut guard = self.files.lock().unwrap();
        let entry = guard.get_mut(handle.as_bytes()).ok_or(StatusCode::Failure)?;
        if !entry.can_write {
            return Err(StatusCode::PermissionDenied);
        }
        if self.sandbox.is_denylisted(&entry.virt_path) {
            return Err(StatusCode::PermissionDenied);
        }
        let fs = self.sandbox.fs.as_ref().ok_or(StatusCode::Failure)?;
        fs.write_at(&mut entry.file, offset, entry.append, &data)
            .map_err(sftp_error)?;
        Ok(ok_status(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.sandbox.check_perm(PERM_FILE_READ)?;
        let path_str = path.to_string();
        #[cfg(target_os = "linux")]
        {
            let (_, virt, trailing_slash) = self.sandbox.parse_virtual_path(&path_str)?;
            self.sandbox.check_denylist_with_hint(&virt, trailing_slash)?;
            let st = self.filesystem()?.sftp_lstat_pinned(&virt).map_err(sftp_error)?;
            self.sandbox.check_denylist_with_hint(&virt, trailing_slash || st.is_dir)?;
            Ok(Attrs {
                id,
                attrs: pinned_stat_to_attrs(st),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (host, _) = self.sandbox.resolve_allowed(&path_str)?;
            let meta = std::fs::symlink_metadata(&host).map_err(|e| match e.kind() {
                ErrorKind::NotFound => StatusCode::NoSuchFile,
                _ => StatusCode::Failure,
            })?;
            Ok(Attrs {
                id,
                attrs: metadata_to_attrs(&meta),
            })
        }
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.sandbox.check_perm(PERM_FILE_READ)?;
        let path_str = path.to_string();
        #[cfg(target_os = "linux")]
        {
            let (_, virt, trailing_slash) = self.sandbox.parse_virtual_path(&path_str)?;
            self.sandbox.check_denylist_with_hint(&virt, trailing_slash)?;
            let (resolved_virt, st) = self.filesystem()?.sftp_stat_pinned(&virt).map_err(sftp_error)?;
            self.sandbox.check_denylist_with_hint(&virt, trailing_slash || st.is_dir)?;
            if resolved_virt != virt {
                self.sandbox
                    .check_denylist_with_hint(&resolved_virt, trailing_slash || st.is_dir)?;
            }
            Ok(Attrs {
                id,
                attrs: pinned_stat_to_attrs(st),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (host, _) = self.sandbox.resolve_allowed(&path_str)?;
            let resolved = self.sandbox.resolve_symlink_target_allowed(&host, false)?;
            let meta = std::fs::metadata(&resolved).map_err(|e| match e.kind() {
                ErrorKind::NotFound => StatusCode::NoSuchFile,
                _ => StatusCode::Failure,
            })?;
            Ok(Attrs {
                id,
                attrs: metadata_to_attrs(&meta),
            })
        }
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        self.sandbox.check_perm(PERM_FILE_READ)?;
        let guard = self.files.lock().unwrap();
        let entry = guard.get(handle.as_bytes()).ok_or(StatusCode::Failure)?;
        let meta = entry.file.metadata().map_err(|_| StatusCode::Failure)?;
        Ok(Attrs {
            id,
            attrs: metadata_to_attrs(&meta),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_UPDATE)?;
        let path_str = path.to_string();
        let (_, virt) = self.sandbox.resolve_allowed(&path_str)?;
        let file = self.filesystem()?.open_for_attributes(&virt).map_err(sftp_error)?;
        apply_setstat(&file, &attrs)?;
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_UPDATE)?;
        let guard = self.files.lock().unwrap();
        let entry = guard.get(handle.as_bytes()).ok_or(StatusCode::Failure)?;
        if self.sandbox.is_denylisted(&entry.virt_path) {
            return Err(StatusCode::PermissionDenied);
        }
        apply_setstat(&entry.file, &attrs)?;
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        self.sandbox.check_perm(PERM_FILE_READ)?;
        let path_str = path.to_string();
        #[cfg(target_os = "linux")]
        let entries = {
            let (_, virt, _) = self.sandbox.parse_virtual_path(&path_str)?;
            self.sandbox.check_denylist_with_hint(&virt, true)?;
            {
                let guard = self.dirs.lock().unwrap();
                if guard.len() >= MAX_OPEN_DIR_HANDLES {
                    return Err(StatusCode::Failure);
                }
            }
            let (resolved_virt, raw_entries) =
                self.filesystem()?.sftp_read_dir_pinned(&virt).map_err(sftp_error)?;
            self.sandbox.check_denylist_with_hint(&resolved_virt, true)?;
            let mut entries = Vec::with_capacity(raw_entries.len());
            for (name, st) in raw_entries {
                let mut child_resolved = if resolved_virt == "/" {
                    format!("/{name}")
                } else {
                    format!("{resolved_virt}/{name}")
                };
                if st.is_dir {
                    child_resolved.push('/');
                }
                if self.sandbox.is_denylisted(&child_resolved) {
                    continue;
                }
                if virt != resolved_virt {
                    let mut child_orig = if virt == "/" {
                        format!("/{name}")
                    } else {
                        format!("{virt}/{name}")
                    };
                    if st.is_dir {
                        child_orig.push('/');
                    }
                    if self.sandbox.is_denylisted(&child_orig) {
                        continue;
                    }
                }
                entries.push(SftpFile::new(name, pinned_stat_to_attrs(st)));
            }
            entries
        };
        #[cfg(not(target_os = "linux"))]
        let entries = {
            let (host, virt) = self.sandbox.resolve_allowed(&path_str)?;
            let resolved_dir = self.sandbox.resolve_symlink_target_allowed(&host, true)?;

            {
                let guard = self.dirs.lock().unwrap();
                if guard.len() >= MAX_OPEN_DIR_HANDLES {
                    return Err(StatusCode::Failure);
                }
            }

            let read_dir = std::fs::read_dir(&resolved_dir).map_err(|_| StatusCode::Failure)?;
            let mut entries = Vec::new();
            for item in read_dir.flatten() {
                let name = item.file_name().to_string_lossy().to_string();
                let Ok(meta) = std::fs::symlink_metadata(item.path()) else {
                    continue;
                };
                let mut child_virt = if virt == "/" {
                    format!("/{name}")
                } else {
                    format!("{virt}/{name}")
                };
                if meta.is_dir() {
                    child_virt.push('/');
                }
                if self.sandbox.is_denylisted(&child_virt) {
                    continue;
                }
                entries.push(SftpFile::new(name, metadata_to_attrs(&meta)));
            }
            entries
        };

        let handle = self.alloc_handle("dir");
        self.dirs.lock().unwrap().insert(
            handle.clone(),
            OpenDirHandle { entries, offset: 0 },
        );
        Ok(Handle {
            id,
            handle: SftpHandle::from(handle),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let mut guard = self.dirs.lock().unwrap();
        let entry = guard.get_mut(handle.as_bytes()).ok_or(StatusCode::Failure)?;
        if entry.offset >= entry.entries.len() {
            return Err(StatusCode::Eof);
        }
        let end = (entry.offset + READDIR_CHUNK_SIZE).min(entry.entries.len());
        let chunk = entry.entries[entry.offset..end].to_vec();
        entry.offset = end;
        Ok(Name { id, files: chunk })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_DELETE)?;
        let filename_str = filename.to_string();
        let (host, virt) = self.sandbox.resolve_allowed(&filename_str)?;
        if virt == "/" {
            return Err(StatusCode::PermissionDenied);
        }
        let meta = std::fs::symlink_metadata(&host).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StatusCode::NoSuchFile,
            _ => StatusCode::Failure,
        })?;
        if meta.is_dir() {
            return Err(StatusCode::Failure);
        }
        self.filesystem()?.delete(&virt).map_err(sftp_error)?;
        self.events.log(ACTIVITY_SFTP_DELETE, &virt, None);
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_CREATE)?;
        let path_str = path.to_string();
        let (_, virt) = self.sandbox.resolve_allowed(&path_str)?;
        self.sandbox.check_denylist_with_hint(&virt, true)?;
        self.filesystem()?.create_directory(&virt, "/").map_err(sftp_error)?;
        self.events
            .log(ACTIVITY_SFTP_CREATE_DIRECTORY, &virt, None);
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_DELETE)?;
        let path_str = path.to_string();
        let (host, virt) = self.sandbox.resolve_allowed(&path_str)?;
        self.sandbox.check_denylist_with_hint(&virt, true)?;
        if virt == "/" {
            return Err(StatusCode::PermissionDenied);
        }
        let meta = std::fs::symlink_metadata(&host).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StatusCode::NoSuchFile,
            _ => StatusCode::Failure,
        })?;
        if !meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(StatusCode::Failure);
        }
        self.filesystem()?.delete(&virt).map_err(sftp_error)?;
        self.events.log(ACTIVITY_SFTP_DELETE, &virt, None);
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_UPDATE)?;
        let old_str = oldpath.to_string();
        let new_str = newpath.to_string();
        let (old_host, old_virt) = self.sandbox.resolve_allowed(&old_str)?;
        let (new_host, new_virt) = self.sandbox.resolve_allowed(&new_str)?;
        if old_virt == "/" || new_virt == "/" {
            return Err(StatusCode::PermissionDenied);
        }
        if old_virt == new_virt {
            return Ok(ok_status(id));
        }
        let old_meta = std::fs::symlink_metadata(&old_host).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StatusCode::NoSuchFile,
            _ => StatusCode::Failure,
        })?;
        if old_meta.is_dir() {
            self.sandbox.check_denylist_with_hint(&new_virt, true)?;
        }
        if std::fs::symlink_metadata(&new_host).is_ok() {
            return Err(StatusCode::Failure);
        }
        let fs = self.filesystem()?;
        fs.rename(&old_virt, &new_virt).map_err(sftp_error)?;
        fs.chown_if_enabled(&new_virt).map_err(sftp_error)?;
        self.events
            .log(ACTIVITY_SFTP_RENAME, &old_virt, Some(&new_virt));
        Ok(ok_status(id))
    }

    /// Creates a symbolic link matching Go `sftp/handler.go:355-362` and OpenSSH `PROTOCOL` §4.1
    /// (`SSH_FXP_SYMLINK` wire argument 1 = existing target path, wire argument 2 = new link path).
    async fn symlink(
        &mut self,
        id: u32,
        linkpath: SftpString,
        targetpath: SftpString,
    ) -> Result<Status, Self::Error> {
        self.sandbox.check_writable()?;
        self.sandbox.check_perm(PERM_FILE_CREATE)?;
        let old_target = linkpath.to_string();
        let new_link = targetpath.to_string();
        if old_target.contains('\0') || new_link.contains('\0') {
            return Err(StatusCode::BadMessage);
        }
        // Check denylist on both paths (matching Go `sftp/handler.go:267`).
        self.sandbox.resolve_allowed(&old_target)?;
        let (_, new_link_virt) = self.sandbox.resolve_allowed(&new_link)?;
        if new_link_virt == "/" {
            return Err(StatusCode::PermissionDenied);
        }

        #[cfg(unix)]
        {
            self.filesystem()?.symlink_file(&old_target, &new_link_virt).map_err(sftp_error)?;
            Ok(ok_status(id))
        }
        #[cfg(not(unix))]
        {
            let _ = id;
            Err(StatusCode::OpUnsupported)
        }
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let path_str = path.to_string();
        let (_, virt) = self.sandbox.resolve_path(&path_str)?;
        Ok(Name {
            id,
            files: vec![SftpFile::dummy(virt)],
        })
    }
}
