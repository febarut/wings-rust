//! Sandboxed server filesystem with Unix `openat`/`openat2(RESOLVE_BENEATH)` security,
//! symlink & FIFO protection, Egg file denylist, streaming disk quota tracking (`QuotaWriter`),
//! content-sniffed MIME detection, and tar/zip/single-file compression & decompression.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tar::{Archive as TarArchive, Builder as TarBuilder, EntryType, Header as TarHeader};
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::server::errors::{FilesystemError, FilesystemErrorCode};

mod archives;

pub const MAX_IGNORE_LENGTH: usize = 32 * 1024;
pub const MAX_IGNORE_PATTERNS: usize = 256;
pub const MAX_IGNORE_PATTERN_WILDCARDS: usize = 16;
pub const MAX_ARCHIVE_ENTRY_NAME_LENGTH: usize = 4096;
pub const MAX_PATH_LENGTH: usize = 4096;
pub const MAX_WALK_DEPTH: usize = 128;

pub const IGNORE_MATCH_BASE_BUDGET: Duration = Duration::from_secs(5);
pub const IGNORE_MATCH_PER_FILE_BUDGET: Duration = Duration::from_micros(250);
pub const IGNORE_MATCH_PER_PATTERN_BUDGET: Duration = Duration::from_micros(4);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStat {
    pub name: String,
    pub mode: u32,
    pub mode_bits: String,
    pub size: u64,
    pub is_file: bool,
    pub is_symlink: bool,
    pub mimetype: String,
    pub created: Option<i64>,
    pub modified: Option<i64>,
}

/// Options controlling archive compression behavior.
#[derive(Debug, Clone)]
pub struct CompressOptions {
    pub skip_denylisted: bool,
    pub write_limit_bytes_per_sec: u64,
    pub compression_level: Option<String>,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            skip_denylisted: true,
            write_limit_bytes_per_sec: 0,
            compression_level: None,
        }
    }
}

/// Returns true if `err` represents an "already exists" condition (e.g., rename target exists).
pub fn is_already_exists_err(err: &FilesystemError) -> bool {
    err.code == FilesystemErrorCode::Unknown
        && err
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("already exists"))
}

// ============================================================================
// Unix dirfd-relative UFS helpers (`openat2(RESOLVE_BENEATH)` / `openat`)
// ============================================================================

#[cfg(unix)]
mod unix_ufs {
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
    use std::path::Path;
    use std::sync::OnceLock;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::server::errors::FilesystemError;

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    #[cfg(target_os = "linux")]
    const RESOLVE_BENEATH: u64 = 0x08;

    fn should_use_openat2() -> bool {
        #[cfg(target_os = "linux")]
        {
            let mode = crate::config::get_global()
                .map(|c| c.system.openat_mode.to_ascii_lowercase())
                .unwrap_or_else(|| "auto".to_string());
            match mode.as_str() {
                "openat" => false,
                "openat2" => true,
                _ => {
                    static PROBED: OnceLock<bool> = OnceLock::new();
                    *PROBED.get_or_init(|| {
                        let c_dot = CString::new(".").unwrap();
                        let how = OpenHow {
                            flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY) as u64,
                            mode: 0,
                            resolve: RESOLVE_BENEATH,
                        };
                        let fd = unsafe {
                            libc::syscall(
                                libc::SYS_openat2,
                                libc::AT_FDCWD,
                                c_dot.as_ptr(),
                                &how as *const OpenHow,
                                std::mem::size_of::<OpenHow>(),
                            )
                        };
                        if fd >= 0 {
                            unsafe { libc::close(fd as RawFd) };
                            true
                        } else {
                            false
                        }
                    })
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    pub(super) fn cstring_from_path(p: &Path, user_path: &str) -> Result<CString, FilesystemError> {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| FilesystemError::bad_path_resolution(user_path, "<null-byte>"))
    }

    pub(super) fn errno_to_fs_err(errno: i32, user_path: &str) -> FilesystemError {
        match errno {
            libc::ENOENT => FilesystemError::not_exist(user_path),
            libc::EISDIR => FilesystemError::is_directory(user_path),
            libc::ELOOP | libc::EXDEV | libc::ENAMETOOLONG => {
                FilesystemError::bad_path_resolution(user_path, io::Error::from_raw_os_error(errno).to_string())
            }
            libc::EEXIST => FilesystemError::unknown("destination already exists"),
            other => FilesystemError::from(io::Error::from_raw_os_error(other)),
        }
    }

    fn raw_openat2(dirfd: RawFd, name: &CString, flags: i32, mode: u32) -> io::Result<RawFd> {
        #[cfg(target_os = "linux")]
        {
            let full_flags = flags | libc::O_CLOEXEC;
            #[cfg(any(target_arch = "x86", target_arch = "arm"))]
            let full_flags = full_flags | libc::O_LARGEFILE;
            let how = OpenHow {
                flags: full_flags as u64,
                mode: mode as u64,
                resolve: RESOLVE_BENEATH,
            };
            loop {
                let res = unsafe {
                    libc::syscall(
                        libc::SYS_openat2,
                        dirfd,
                        name.as_ptr(),
                        &how as *const OpenHow,
                        std::mem::size_of::<OpenHow>(),
                    )
                };
                if res >= 0 {
                    return Ok(res as RawFd);
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dirfd, name, flags, mode);
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        }
    }

    fn raw_openat(dirfd: RawFd, name: &CString, flags: i32, mode: u32) -> io::Result<RawFd> {
        let full_flags = flags | libc::O_CLOEXEC;
        loop {
            let res = unsafe { libc::openat(dirfd, name.as_ptr(), full_flags, mode as libc::c_uint) };
            if res >= 0 {
                return Ok(res);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
    }

    /// Verify that an opened fd resolves inside `canonical_root` when not using `openat2`.
    fn verify_fd_inside_root(fd: RawFd, canonical_root: &Path, user_path: &str) -> Result<(), FilesystemError> {
        #[cfg(target_os = "linux")]
        {
            let proc_path = format!("/proc/self/fd/{fd}");
            if let Ok(resolved) = std::fs::read_link(&proc_path) {
                if !resolved.starts_with(canonical_root) {
                    return Err(FilesystemError::bad_path_resolution(
                        user_path,
                        resolved.to_string_lossy(),
                    ));
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (fd, canonical_root, user_path);
        }
        Ok(())
    }

    /// Check that an opened fd refers only to a regular file or directory, then clear `O_NONBLOCK`.
    fn check_opened_type_and_clear_nonblock(fd: RawFd, user_path: &str) -> Result<libc::stat, FilesystemError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(fd, &mut st) };
        if rc != 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            return Err(errno_to_fs_err(errno, user_path));
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype != libc::S_IFREG && ftype != libc::S_IFDIR {
            return Err(FilesystemError::bad_path_resolution(
                user_path,
                "not a regular file",
            ));
        }
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fl >= 0 && (fl & libc::O_NONBLOCK) != 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK) };
        }
        Ok(st)
    }

    pub(super) fn open_root_dirfd(canonical_root: &Path) -> Result<OwnedFd, FilesystemError> {
        let c_root = cstring_from_path(canonical_root, "/")?;
        let fd = raw_openat(
            libc::AT_FDCWD,
            &c_root,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .map_err(|e| errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), "/"))?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Opens the parent directory of `rel` relative to `canonical_root` using `openat2(RESOLVE_BENEATH)`
    /// or component-by-component `openat(O_NOFOLLOW | O_DIRECTORY)`, returning `(parent_dirfd, leaf_cstr)`.
    /// If `rel` is empty, returns `(root_dirfd, ".")`.
    pub(super) fn open_parent_dirfd(
        canonical_root: &Path,
        rel: &Path,
        user_path: &str,
    ) -> Result<(OwnedFd, CString), FilesystemError> {
        let root_fd = open_root_dirfd(canonical_root)?;
        let comps: Vec<&std::ffi::OsStr> = rel.iter().collect();
        if comps.is_empty() {
            return Ok((root_fd, CString::new(".").unwrap()));
        }

        let leaf = CString::new(comps[comps.len() - 1].as_bytes())
            .map_err(|_| FilesystemError::bad_path_resolution(user_path, "<null-byte>"))?;

        if comps.len() == 1 {
            return Ok((root_fd, leaf));
        }

        let use_at2 = should_use_openat2();
        let mut cur_fd = root_fd;
        for seg in &comps[..comps.len() - 1] {
            let c_seg = CString::new(seg.as_bytes())
                .map_err(|_| FilesystemError::bad_path_resolution(user_path, "<null-byte>"))?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let next_raw = if use_at2 {
                match raw_openat2(cur_fd.as_raw_fd(), &c_seg, flags, 0) {
                    Ok(fd) => fd,
                    Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                        let fd = raw_openat(cur_fd.as_raw_fd(), &c_seg, flags, 0)
                            .map_err(|e2| errno_to_fs_err(e2.raw_os_error().unwrap_or(libc::EIO), user_path))?;
                        if let Err(err) = verify_fd_inside_root(fd, canonical_root, user_path) {
                            unsafe { libc::close(fd) };
                            return Err(err);
                        }
                        fd
                    }
                    Err(e) => {
                        return Err(errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), user_path));
                    }
                }
            } else {
                let fd = raw_openat(cur_fd.as_raw_fd(), &c_seg, flags, 0)
                    .map_err(|e| errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), user_path))?;
                if let Err(err) = verify_fd_inside_root(fd, canonical_root, user_path) {
                    unsafe { libc::close(fd) };
                    return Err(err);
                }
                fd
            };
            cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        Ok((cur_fd, leaf))
    }

    /// Safely open a leaf file relative to `dirfd` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
    /// rejecting FIFOs/sockets/devices (and directories if `reject_dir` is true).
    pub(super) fn open_leaf_file(
        canonical_root: &Path,
        dirfd: RawFd,
        leaf: &CString,
        flags: i32,
        mode: u32,
        reject_dir: bool,
        user_path: &str,
    ) -> Result<File, FilesystemError> {
        let open_flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let use_at2 = should_use_openat2();
        let fd = if use_at2 {
            match raw_openat2(dirfd, leaf, open_flags, mode) {
                Ok(fd) => fd,
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                    let fd = raw_openat(dirfd, leaf, open_flags, mode)
                        .map_err(|e2| errno_to_fs_err(e2.raw_os_error().unwrap_or(libc::EIO), user_path))?;
                    if let Err(err) = verify_fd_inside_root(fd, canonical_root, user_path) {
                        unsafe { libc::close(fd) };
                        return Err(err);
                    }
                    fd
                }
                Err(e) => return Err(errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), user_path)),
            }
        } else {
            let fd = raw_openat(dirfd, leaf, open_flags, mode)
                .map_err(|e| errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), user_path))?;
            if let Err(err) = verify_fd_inside_root(fd, canonical_root, user_path) {
                unsafe { libc::close(fd) };
                return Err(err);
            }
            fd
        };

        let st = match check_opened_type_and_clear_nonblock(fd, user_path) {
            Ok(st) => st,
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        };

        if reject_dir && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            unsafe { libc::close(fd) };
            return Err(FilesystemError::is_directory(user_path));
        }

        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub(super) fn lstat_at(dirfd: RawFd, leaf: &CString, user_path: &str) -> Result<libc::stat, FilesystemError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        loop {
            let rc = unsafe { libc::fstatat(dirfd, leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
            if rc == 0 {
                return Ok(st);
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            return Err(errno_to_fs_err(errno, user_path));
        }
    }

    pub(super) fn lchown_at(dirfd: RawFd, leaf: &CString, uid: u32, gid: u32, user_path: &str) -> Result<(), FilesystemError> {
        loop {
            let rc = unsafe {
                libc::fchownat(
                    dirfd,
                    leaf.as_ptr(),
                    uid as libc::uid_t,
                    gid as libc::gid_t,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            return Err(errno_to_fs_err(errno, user_path));
        }
    }

    pub(super) fn chmod_at_nofollow(dirfd: RawFd, leaf: &CString, mode: u32, user_path: &str) -> Result<(), FilesystemError> {
        let rc = unsafe {
            libc::fchmodat(
                dirfd,
                leaf.as_ptr(),
                (mode & 0o7777) as libc::mode_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if errno == libc::EOPNOTSUPP || errno == libc::ENOTSUP {
            // Linux kernels < 6.6 do not support AT_SYMLINK_NOFOLLOW in fchmodat;
            // fall back to Go ufs fchmodNoFollow via O_PATH + /proc/self/fd/<fd>.
            #[cfg(target_os = "linux")]
            {
                let fd = raw_openat(dirfd, leaf, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0)
                    .map_err(|e| errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), user_path))?;
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                    return Err(errno_to_fs_err(e, user_path));
                }
                if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                    return Err(FilesystemError::unknown("operation not supported on symbolic link"));
                }
                let proc_fd = CString::new(format!("/proc/self/fd/{}", owned.as_raw_fd())).unwrap();
                if unsafe { libc::chmod(proc_fd.as_ptr(), (mode & 0o7777) as libc::mode_t) } != 0 {
                    let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                    return Err(errno_to_fs_err(e, user_path));
                }
                return Ok(());
            }
        }
        Err(errno_to_fs_err(errno, user_path))
    }

    pub(super) fn mkdir_at(dirfd: RawFd, leaf: &CString, mode: u32, user_path: &str) -> Result<(), FilesystemError> {
        let rc = unsafe { libc::mkdirat(dirfd, leaf.as_ptr(), mode as libc::mode_t) };
        if rc == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        Err(errno_to_fs_err(errno, user_path))
    }

    pub(super) fn readlink_at(
        dirfd: RawFd,
        leaf: &CString,
        user_path: &str,
    ) -> Result<std::ffi::OsString, FilesystemError> {
        use std::os::unix::ffi::OsStringExt;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = unsafe {
                libc::readlinkat(
                    dirfd,
                    leaf.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len(),
                )
            };
            if n < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                if errno == libc::EINTR {
                    continue;
                }
                return Err(errno_to_fs_err(errno, user_path));
            }
            let n = n as usize;
            if n == buf.len() {
                if buf.len() >= 65536 {
                    return Err(FilesystemError::bad_path_resolution(
                        user_path,
                        "symlink target exceeds maximum length",
                    ));
                }
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            buf.truncate(n);
            return Ok(std::ffi::OsString::from_vec(buf));
        }
    }

    pub(super) fn read_dir_at(
        dir: File,
        user_path: &str,
    ) -> Result<Vec<(String, libc::stat)>, FilesystemError> {
        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }

        let raw_fd = dir.into_raw_fd();
        let dir_ptr = unsafe { libc::fdopendir(raw_fd) };
        if dir_ptr.is_null() {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            unsafe { libc::close(raw_fd) };
            return Err(errno_to_fs_err(errno, user_path));
        }
        let _guard = DirGuard(dir_ptr);
        let pinned_dirfd = unsafe { libc::dirfd(dir_ptr) };
        let mut out = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dir_ptr) };
            if ent.is_null() {
                break;
            }
            let c_name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            let bytes = c_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let Ok(c_owned) = CString::new(bytes) else {
                continue;
            };
            let Ok(st) = lstat_at(pinned_dirfd, &c_owned, user_path) else {
                continue;
            };
            let name = String::from_utf8_lossy(bytes).into_owned();
            out.push((name, st));
        }
        Ok(out)
    }

    pub(super) fn unlink_at(dirfd: RawFd, leaf: &CString, is_dir: bool, user_path: &str) -> Result<(), FilesystemError> {
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        loop {
            let rc = unsafe { libc::unlinkat(dirfd, leaf.as_ptr(), flags) };
            if rc == 0 {
                return Ok(());
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            return Err(errno_to_fs_err(errno, user_path));
        }
    }

    pub(super) fn rename_at(
        old_dirfd: RawFd,
        old_leaf: &CString,
        new_dirfd: RawFd,
        new_leaf: &CString,
        user_path: &str,
    ) -> Result<(), FilesystemError> {
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                old_dirfd,
                old_leaf.as_ptr(),
                new_dirfd,
                new_leaf.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(not(target_os = "linux"))]
        let rc = unsafe { libc::renameat(old_dirfd, old_leaf.as_ptr(), new_dirfd, new_leaf.as_ptr()) };
        if rc == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        Err(errno_to_fs_err(errno, user_path))
    }

    pub(super) fn symlink_at(target: &str, dirfd: RawFd, leaf: &CString, user_path: &str) -> Result<(), FilesystemError> {
        let c_target = CString::new(target)
            .map_err(|_| FilesystemError::bad_path_resolution(user_path, "<null-byte>"))?;
        loop {
            let rc = unsafe { libc::symlinkat(c_target.as_ptr(), dirfd, leaf.as_ptr()) };
            if rc == 0 {
                return Ok(());
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            return Err(errno_to_fs_err(errno, user_path));
        }
    }

    pub(super) fn utimens_at(dirfd: RawFd, leaf: &CString, mtime: SystemTime, user_path: &str) -> Result<(), FilesystemError> {
        let (sec, nsec) = match mtime.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as libc::time_t, d.subsec_nanos() as libc::c_long),
            Err(e) => {
                let d = e.duration();
                let secs = -(d.as_secs() as libc::time_t);
                (secs, 0)
            }
        };
        let ts = libc::timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        };
        let times = [ts, ts];
        let rc = unsafe { libc::utimensat(dirfd, leaf.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
        if rc == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        Err(errno_to_fs_err(errno, user_path))
    }

    /// Recursively chowns everything under `dirfd/name` using `dirfd`-relative `openat(O_NOFOLLOW)`
    /// and `fchownat(AT_SYMLINK_NOFOLLOW)` bounded by `max_depth`.
    pub(super) fn chown_tree_at(
        dirfd: RawFd,
        name: &CString,
        uid: u32,
        gid: u32,
        depth: usize,
        max_depth: usize,
    ) -> Result<(), FilesystemError> {
        let st = match lstat_at(dirfd, name, "") {
            Ok(s) => s,
            Err(e) if e.code == crate::server::errors::FilesystemErrorCode::NotExist => return Ok(()),
            Err(e) => return Err(e),
        };
        if st.st_uid != uid || st.st_gid != gid {
            let _ = lchown_at(dirfd, name, uid, gid, "");
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || depth >= max_depth {
            return Ok(());
        }
        let child_fd = match raw_openat(
            dirfd,
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        ) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(e) => return Err(errno_to_fs_err(e.raw_os_error().unwrap_or(libc::EIO), "")),
        };
        // fdopendir takes ownership of child_fd on success.
        let dir_ptr = unsafe { libc::fdopendir(child_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            unsafe { libc::close(child_fd) };
            return Err(errno_to_fs_err(err.raw_os_error().unwrap_or(libc::EIO), ""));
        }
        let mut names = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dir_ptr) };
            if ent.is_null() {
                break;
            }
            let c_name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            let bytes = c_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if let Ok(owned) = CString::new(bytes) {
                names.push(owned);
            }
        }
        let sub_dirfd = unsafe { libc::dirfd(dir_ptr) };
        let mut first_err = None;
        for child in names {
            if let Err(e) = chown_tree_at(sub_dirfd, &child, uid, gid, depth + 1, max_depth)
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        unsafe { libc::closedir(dir_ptr) };
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }
}

// ============================================================================
// Ignore Validation, Budget, and GitIgnoreMatcher
// ============================================================================

/// Validates a `.pteroignore` or backup ignore pattern list against Wings' limits.
pub fn validate_ignore(s: &str) -> Result<Vec<String>, String> {
    if s.len() > MAX_IGNORE_LENGTH {
        return Err(format!(
            "The ignored files list may not be larger than {} KiB.",
            MAX_IGNORE_LENGTH / 1024
        ));
    }

    let mut lines = Vec::new();
    let mut patterns = 0usize;

    for (idx, raw_line) in s.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !is_ignore_pattern(line) {
            lines.push(line.to_string());
            continue;
        }
        patterns += 1;
        if patterns > MAX_IGNORE_PATTERNS {
            return Err(format!(
                "The ignored files list may not contain more than {MAX_IGNORE_PATTERNS} patterns."
            ));
        }
        let wildcards = count_unescaped_wildcards(line);
        if wildcards > MAX_IGNORE_PATTERN_WILDCARDS {
            return Err(format!(
                "The ignored files pattern on line {} may not contain more than {MAX_IGNORE_PATTERN_WILDCARDS} wildcards.",
                idx + 1
            ));
        }
        lines.push(line.to_string());
    }

    Ok(lines)
}

/// Counts non-blank, non-comment pattern lines in an ignore list.
pub fn ignore_pattern_count(s: &str) -> usize {
    s.split('\n')
        .filter(|line| is_ignore_pattern(line))
        .count()
}

/// Time-budget tracker for evaluating ignore patterns during archive creation,
/// matching Go's `ignoreMatchBudget` (`server/filesystem/ignore.go:123-166`).
#[derive(Debug, Clone)]
pub struct IgnoreMatchBudget {
    base: Duration,
    per_file: Duration,
    spent: Duration,
    files: u64,
}

impl IgnoreMatchBudget {
    pub fn new(patterns: usize) -> Self {
        Self {
            base: IGNORE_MATCH_BASE_BUDGET,
            per_file: IGNORE_MATCH_PER_FILE_BUDGET
                + IGNORE_MATCH_PER_PATTERN_BUDGET.saturating_mul(patterns as u32),
            spent: Duration::ZERO,
            files: 0,
        }
    }

    pub fn with_limits(base: Duration, per_file: Duration) -> Self {
        Self {
            base,
            per_file,
            spent: Duration::ZERO,
            files: 0,
        }
    }

    pub fn track(&mut self, elapsed: Duration) -> Result<(), String> {
        self.spent += elapsed;
        self.files += 1;
        let allowed = (self.per_file.saturating_mul(self.files.min(u32::MAX as u64) as u32))
            .max(self.base);
        if self.spent <= allowed {
            return Ok(());
        }
        let per_file = self.spent / (self.files.max(1) as u32);
        Err(format!(
            "filesystem: ignore pattern matching exceeded its time budget: {:?} spent over {} files ({:?} per file)",
            self.spent, self.files, per_file
        ))
    }
}

fn is_ignore_pattern(line: &str) -> bool {
    let trimmed = line.strip_suffix('\r').unwrap_or(line);
    if trimmed.starts_with('#') {
        return false;
    }
    !trimmed.trim_matches(' ').is_empty()
}

fn count_unescaped_wildcards(line: &str) -> usize {
    let bytes = line.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'*' {
            count += 1;
        }
        i += 1;
    }
    count
}

#[derive(Debug, Clone)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    regex: Regex,
}

/// Gitignore-style matcher used for Egg `file_denylist` and `.pteroignore`.
#[derive(Debug, Clone, Default)]
pub struct GitIgnoreMatcher {
    rules: Vec<IgnoreRule>,
}

impl GitIgnoreMatcher {
    pub fn from_lines<S: AsRef<str>>(lines: &[S]) -> Self {
        let mut rules = Vec::new();
        for raw in lines {
            if let Some(rule) = compile_ignore_rule(raw.as_ref()) {
                rules.push(rule);
            }
        }
        Self { rules }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        let lines = validate_ignore(s)?;
        Ok(Self::from_lines(&lines))
    }

    pub fn pattern_count(&self) -> usize {
        self.rules.len()
    }

    /// Matches a cleaned virtual path (e.g. `"/server.jar"`, `"/config/a.yml"`, `"/config/"`).
    pub fn matches_path(&self, virtual_path: &str) -> bool {
        let normalized = clean_virtual_path_keep_trailing(virtual_path);
        let rel = normalized.trim_start_matches('/');
        let is_dir_hint = normalized.ends_with('/') && normalized != "/";
        let rel_no_slash = rel.trim_end_matches('/');

        let mut matched = false;
        for rule in &self.rules {
            let direct_hit = if rule.dir_only {
                is_dir_hint && rule.regex.is_match(rel_no_slash)
            } else {
                rule.regex.is_match(rel_no_slash)
            };

            if direct_hit {
                matched = !rule.negated;
                continue;
            }

            // Both `dir/` and non-trailing-slash directory rules (e.g. `logs`, `/logs`,
            // `node_modules`) match descendants whose parent directory prefix matches.
            let mut prefix_matched = false;
            for (idx, ch) in rel_no_slash.char_indices() {
                if ch == '/' && rule.regex.is_match(&rel_no_slash[..idx]) {
                    prefix_matched = true;
                    break;
                }
            }
            if prefix_matched {
                matched = !rule.negated;
            }
        }
        matched
    }

    /// Matches a virtual path while accounting evaluation time against `budget`.
    pub fn matches_path_budgeted(
        &self,
        virtual_path: &str,
        budget: &mut IgnoreMatchBudget,
    ) -> Result<bool, String> {
        let start = Instant::now();
        let hit = self.matches_path(virtual_path);
        budget.track(start.elapsed())?;
        Ok(hit)
    }
}

/// Strip unescaped trailing spaces per gitignore specification.
fn strip_unescaped_trailing_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut bs = 0;
        let mut k = end - 1;
        while k > 0 && bytes[k - 1] == b'\\' {
            bs += 1;
            k -= 1;
        }
        if bs % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

fn compile_ignore_rule(raw_line: &str) -> Option<IgnoreRule> {
    let mut line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    if line.trim_matches(' ').is_empty() || line.starts_with('#') {
        return None;
    }
    line = strip_unescaped_trailing_spaces(line);
    if line.is_empty() {
        return None;
    }

    let mut negated = false;
    if let Some(rest) = line.strip_prefix('!') {
        negated = true;
        line = rest;
    }

    let dir_only = line.ends_with('/');
    let mut pattern = line.trim_end_matches('/');

    let anchored = pattern.starts_with('/') || pattern.contains('/');
    pattern = pattern.trim_start_matches('/');
    if pattern.is_empty() {
        return None;
    }

    let regex_body = glob_to_regex(pattern);
    let full_regex = if anchored {
        format!("^{regex_body}$")
    } else {
        format!("^(?:.*/)?{regex_body}$")
    };

    Regex::new(&full_regex).ok().map(|regex| IgnoreRule {
        negated,
        dir_only,
        regex,
    })
}

fn glob_to_regex(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                if i + 1 < chars.len() {
                    out.push_str(&regex::escape(&chars[i + 1].to_string()));
                    i += 2;
                } else {
                    out.push_str("\\\\");
                    i += 1;
                }
            }
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        out.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        out.push_str(".*");
                        i += 2;
                    }
                } else {
                    out.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            '[' => {
                // Parse gitignore character class `[abc]`, `[0-9]`, `[!a-z]`, `[^a-z]`.
                let mut j = i + 1;
                let mut neg = false;
                if j < chars.len() && (chars[j] == '!' || chars[j] == '^') {
                    neg = true;
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                let mut close = None;
                while j < chars.len() {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 2;
                        continue;
                    }
                    if chars[j] == ']' {
                        close = Some(j);
                        break;
                    }
                    j += 1;
                }
                if let Some(end_idx) = close {
                    let start_body = if neg { i + 2 } else { i + 1 };
                    let inner: String = chars[start_body..end_idx].iter().collect();
                    if neg {
                        out.push_str("[^/");
                        out.push_str(&inner);
                        out.push(']');
                    } else {
                        out.push('[');
                        out.push_str(&inner);
                        out.push(']');
                    }
                    i = end_idx + 1;
                } else {
                    out.push_str("\\[");
                    i += 1;
                }
            }
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | ']' => {
                out.push('\\');
                out.push(c);
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// Cleans a virtual path like `path.Clean("/" + filepath.ToSlash(p))` in Go,
/// preserving a trailing slash if the input had one (for directory denylist matching).
pub fn clean_virtual_path_keep_trailing(p: &str) -> String {
    let slashed = p.replace('\\', "/");
    let has_trailing = slashed.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in slashed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else if has_trailing {
        format!("/{}/", parts.join("/"))
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Normalizes a relative path and rejects NUL bytes, path lengths > `MAX_PATH_LENGTH`,
/// and any `..` that would escape the virtual root.
pub(super) fn normalize_relative_components(p: &str) -> Result<PathBuf, FilesystemError> {
    if p.len() > MAX_PATH_LENGTH {
        return Err(FilesystemError::bad_path_resolution(p, "path exceeds maximum length"));
    }
    if p.contains('\0') {
        return Err(FilesystemError::bad_path_resolution(p, "<null-byte>"));
    }
    let slashed = p.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in slashed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(FilesystemError::bad_path_resolution(p, "<outside-root>"));
                }
            }
            #[cfg(windows)]
            s if s.contains(':') => return Err(FilesystemError::bad_path_resolution(p, "invalid component")),
            s => parts.push(s),
        }
    }
    let mut rel = PathBuf::new();
    for part in parts {
        rel.push(part);
    }
    if rel.as_os_str().len() > MAX_PATH_LENGTH {
        return Err(FilesystemError::bad_path_resolution(p, "path exceeds maximum length"));
    }
    Ok(rel)
}

// ============================================================================
// Content-Sniffed MIME Detection
// ============================================================================

pub(crate) fn file_mime(name: &str) -> String {
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    match mime.essence_str() {
        "text/plain" => "text/plain; charset=utf-8".into(),
        other => other.to_owned(),
    }
}

/// Sniffs initial file bytes (up to 512 bytes) for binary magic headers and UTF-8 text,
/// refining text/structured files with extension hints so extensionless text files
/// (e.g. `Dockerfile`, `Makefile`, `LICENSE`, scripts) are detected as `text/plain; charset=utf-8`.
pub fn detect_mime(name: &str, sample: &[u8]) -> String {
    let n = sample.len().min(512);
    let buf = &sample[..n];

    if buf.is_empty() {
        let guessed = mime_guess::from_path(name).first();
        return match guessed {
            Some(m) if m.essence_str() == "text/plain" => "text/plain; charset=utf-8".into(),
            Some(m) => m.essence_str().to_owned(),
            None => "text/plain; charset=utf-8".into(),
        };
    }

    // Binary magic headers
    if buf.len() >= 2 && buf[0] == 0x1F && buf[1] == 0x8B {
        return "application/gzip".into();
    }
    if buf.len() >= 3 && &buf[..3] == b"BZh" {
        return "application/x-bzip2".into();
    }
    if buf.len() >= 6 && buf[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return "application/x-xz".into();
    }
    if buf.len() >= 4 && buf[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        return "application/zstd".into();
    }
    if buf.len() >= 4 && (buf[..4] == [0x50, 0x4B, 0x03, 0x04] || buf[..4] == [0x50, 0x4B, 0x05, 0x06] || buf[..4] == [0x50, 0x4B, 0x07, 0x08]) {
        if name.to_ascii_lowercase().ends_with(".jar") {
            return "application/java-archive".into();
        }
        return "application/zip".into();
    }
    if buf.len() >= 262 && &buf[257..262] == b"ustar" {
        return "application/x-tar".into();
    }
    if buf.len() >= 6 && buf[..6] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07] {
        return "application/vnd.rar".into();
    }
    if buf.len() >= 6 && buf[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return "application/x-7z-compressed".into();
    }
    if buf.len() >= 8 && buf[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        return "image/png".into();
    }
    if buf.len() >= 3 && buf[..3] == [0xFF, 0xD8, 0xFF] {
        return "image/jpeg".into();
    }
    if buf.len() >= 6 && (&buf[..6] == b"GIF87a" || &buf[..6] == b"GIF89a") {
        return "image/gif".into();
    }
    if buf.len() >= 12 && &buf[..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        return "image/webp".into();
    }
    if buf.len() >= 5 && &buf[..5] == b"%PDF-" {
        return "application/pdf".into();
    }
    if buf.len() >= 4 && buf[..4] == [0x7F, b'E', b'L', b'F'] {
        return "application/x-elf".into();
    }
    if buf.len() >= 16 && &buf[..16] == b"SQLite format 3\0" {
        return "application/vnd.sqlite3".into();
    }
    if buf.len() >= 4 && buf[..4] == [0x00, b'a', b's', b'm'] {
        return "application/wasm".into();
    }

    // Check if content looks like valid UTF-8 text (trimming incomplete trailing UTF-8 sequence).
    let valid_text = is_utf8_text_sample(buf);
    if valid_text {
        if let Some(m) = mime_guess::from_path(name).first() {
            let ess = m.essence_str();
            if ess == "text/plain" {
                return "text/plain; charset=utf-8".into();
            }
            if ess.starts_with("text/")
                || matches!(
                    ess,
                    "application/json"
                        | "application/xml"
                        | "application/javascript"
                        | "application/x-yaml"
                        | "application/yaml"
                        | "application/toml"
                        | "application/x-sh"
                        | "application/x-shellscript"
                        | "image/svg+xml"
                )
            {
                return ess.to_owned();
            }
        }
        return "text/plain; charset=utf-8".into();
    }

    "application/octet-stream".into()
}

fn is_utf8_text_sample(buf: &[u8]) -> bool {
    if buf.contains(&0) {
        return false;
    }
    let slice = match std::str::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            // If failure is only due to an incomplete multi-byte UTF-8 sequence at the 512-byte cutoff,
            // accept the valid prefix.
            if e.error_len().is_none() && e.valid_up_to() > 0 {
                match std::str::from_utf8(&buf[..e.valid_up_to()]) {
                    Ok(s) => s,
                    Err(_) => return false,
                }
            } else {
                return false;
            }
        }
    };

    for b in slice.bytes() {
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b) {
            return false;
        }
    }
    true
}

// ============================================================================
// Disk Usage & Streaming QuotaWriter
// ============================================================================

#[derive(Debug, Default)]
struct QuotaState {
    reserved: i64,
    walking: bool,
    walk_dirty: bool,
    walk_reserved: i64,
}

#[derive(Debug)]
struct DiskUsageState {
    canonical_root: PathBuf,
    max_disk: AtomicI64,
    cached_usage: AtomicI64,
    last_lookup: Mutex<Option<Instant>>,
    disk_check_interval: Duration,
    lookup_in_progress: AtomicBool,
    walk_failed: AtomicBool,
    lookup_mu: Mutex<()>,
    quota_mu: Mutex<QuotaState>,
}

impl DiskUsageState {
    fn max_disk(&self) -> i64 {
        self.max_disk.load(Ordering::Acquire)
    }

    fn cached_usage(&self) -> i64 {
        self.cached_usage.load(Ordering::Acquire)
    }

    /// Atomically add `delta` to `cached_usage`, clamping safely to `[0, i64::MAX]` via CAS.
    fn add_usage(&self, delta: i64) -> i64 {
        if delta == 0 {
            return self.cached_usage();
        }
        loop {
            let cur = self.cached_usage.load(Ordering::Acquire);
            let next = if delta > 0 {
                cur.saturating_add(delta)
            } else if delta == i64::MIN {
                0
            } else {
                cur.saturating_sub(-delta).max(0)
            };
            if self
                .cached_usage
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }

    /// Mirrors Go `ufs.Quota.CanFit`:
    /// - `limit < 0` (`-1`): no writes allowed (`false`)
    /// - `limit == 0`: unlimited (`true`)
    /// - `limit > 0`: checks `usage + additional_bytes <= limit`
    fn can_fit(&self, additional_bytes: i64) -> bool {
        let limit = self.max_disk();
        if limit < 0 {
            return false;
        }
        if limit == 0 {
            return true;
        }
        if additional_bytes <= 0 {
            return true;
        }
        let usage = self.cached_usage();
        if usage >= limit {
            return false;
        }
        additional_bytes <= limit - usage
    }

    fn reserve_disk(&self, size: i64) -> Result<(), FilesystemError> {
        let limit = self.max_disk();
        if limit < 0 {
            return Err(FilesystemError::disk_space());
        }
        if size <= 0 {
            return Ok(());
        }
        let mut q = self.quota_mu.lock().expect("quota_mu poisoned");
        if !self.can_fit(size) {
            return Err(FilesystemError::disk_space());
        }
        self.add_usage(size);
        q.reserved = q.reserved.saturating_add(size);
        if q.walking {
            q.walk_reserved = q.walk_reserved.saturating_add(size);
        }
        Ok(())
    }

    fn release_disk(&self, reserved: i64, used: i64) {
        let reserved = reserved.max(0);
        let mut q = self.quota_mu.lock().expect("quota_mu poisoned");
        q.reserved = (q.reserved - reserved).max(0);
        if q.walking {
            q.walk_reserved = (q.walk_reserved - reserved).max(0);
            if used > 0 {
                q.walk_dirty = true;
            }
        }
        self.add_usage(used.saturating_sub(reserved));
    }

    fn adjust_disk(&self, delta: i64) -> i64 {
        if delta == 0 {
            return self.cached_usage();
        }
        let mut q = self.quota_mu.lock().expect("quota_mu poisoned");
        if q.walking && delta > 0 {
            q.walk_dirty = true;
        }
        self.add_usage(delta)
    }

    fn is_expired(&self) -> bool {
        let guard = self.last_lookup.lock().expect("last_lookup poisoned");
        match *guard {
            Some(t) => t.elapsed() >= self.disk_check_interval,
            None => true,
        }
    }

    fn walk_directory_size(root: &Path) -> Result<i64, FilesystemError> {
        let mut total: i64 = 0;
        #[cfg(unix)]
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        #[cfg(not(unix))]
        let _seen_unused: HashSet<(u64, u64)> = HashSet::new();

        for entry_res in WalkDir::new(root)
            .max_depth(MAX_WALK_DEPTH)
            .follow_links(false)
        {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    if e.io_error().is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound) {
                        continue;
                    }
                    return Err(FilesystemError::unknown(e.to_string()));
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(e) => {
                    if e.io_error().is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound) {
                        continue;
                    }
                    return Err(FilesystemError::unknown(e.to_string()));
                }
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
                    continue;
                }
                let allocated = meta.blocks().saturating_mul(512);
                let sz = meta.len().max(allocated).min(i64::MAX as u64) as i64;
                total = total.saturating_add(sz);
            }
            #[cfg(not(unix))]
            {
                total = total.saturating_add(meta.len().min(i64::MAX as u64) as i64);
            }
        }
        Ok(total)
    }

    fn walk_disk_usage(&self) -> Result<i64, FilesystemError> {
        let _walk_lock = self.lookup_mu.lock().expect("lookup_mu poisoned");
        self.lookup_in_progress.store(true, Ordering::Release);
        struct ResetFlag<'a>(&'a AtomicBool);
        impl Drop for ResetFlag<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = ResetFlag(&self.lookup_in_progress);

        let mut final_usage = self.cached_usage();
        let mut final_err: Option<FilesystemError> = None;

        for attempt in 0..2 {
            {
                let mut q = self.quota_mu.lock().expect("quota_mu poisoned");
                q.walking = true;
                q.walk_dirty = false;
                q.walk_reserved = q.reserved;
            }

            let res = Self::walk_directory_size(&self.canonical_root);

            let mut q = self.quota_mu.lock().expect("quota_mu poisoned");
            let dirty = q.walk_dirty;
            match res {
                Ok(size) => {
                    let mut usage = size.saturating_add(q.walk_reserved);
                    if dirty && attempt == 0 {
                        q.walking = false;
                        drop(q);
                        continue;
                    }
                    if dirty {
                        usage = usage.max(self.cached_usage());
                    }
                    self.walk_failed.store(false, Ordering::Release);
                    self.cached_usage.store(usage, Ordering::Release);
                    q.walking = false;
                    final_usage = usage;
                    final_err = None;
                    break;
                }
                Err(e) => {
                    let usage = self.cached_usage();
                    self.walk_failed.store(true, Ordering::Release);
                    self.cached_usage.store(usage, Ordering::Release);
                    q.walking = false;
                    final_usage = usage;
                    final_err = Some(e);
                    break;
                }
            }
        }

        *self.last_lookup.lock().expect("last_lookup poisoned") = Some(Instant::now());

        if let Some(e) = final_err {
            Err(e)
        } else {
            Ok(final_usage)
        }
    }

    fn refresh_disk_usage(&self) -> Result<i64, FilesystemError> {
        // Double-check after acquiring lookup_mu so concurrent callers share the fresh result.
        if !self.is_expired() {
            return Ok(self.cached_usage());
        }
        self.walk_disk_usage()
    }
}

/// Simple token-bucket rate limiter (bytes per second) for archive/backup streaming.
#[derive(Debug)]
struct RateLimiter {
    bytes_per_sec: u64,
    tokens: f64,
    last_refill: Instant,
}

impl RateLimiter {
    fn new(bytes_per_sec: u64) -> Self {
        Self {
            bytes_per_sec,
            tokens: bytes_per_sec as f64,
            last_refill: Instant::now(),
        }
    }

    fn wait(&mut self, bytes: usize) {
        if self.bytes_per_sec == 0 || bytes == 0 {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        let rate = self.bytes_per_sec as f64;
        self.tokens = (self.tokens + elapsed * rate).min(rate);
        self.tokens -= bytes as f64;
        if self.tokens < 0.0 {
            let deficit_secs = (-self.tokens) / rate;
            std::thread::sleep(Duration::from_secs_f64(deficit_secs));
            self.tokens = 0.0;
            self.last_refill = Instant::now();
        }
    }
}

/// Streaming writer that enforces server disk quota chunk-by-chunk via `reserve_disk`/`release_disk`,
/// optionally throttles write throughput, and tracks whether a write failed due to `DiskSpace`.
pub struct QuotaWriter<W: Write> {
    inner: W,
    disk: Arc<DiskUsageState>,
    written: i64,
    initial_size: i64,
    current_size: i64,
    quota_exceeded: bool,
    limiter: Option<RateLimiter>,
}

impl<W: Write> QuotaWriter<W> {
    fn new(inner: W, disk: Arc<DiskUsageState>, initial_size: i64, write_limit_bps: u64) -> Self {
        Self {
            inner,
            disk,
            written: 0,
            initial_size,
            current_size: initial_size,
            quota_exceeded: false,
            limiter: if write_limit_bps > 0 {
                Some(RateLimiter::new(write_limit_bps))
            } else {
                None
            },
        }
    }

    pub fn bytes_written(&self) -> i64 {
        self.written
    }

    pub fn quota_exceeded(&self) -> bool {
        self.quota_exceeded
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

impl<W: Write> Write for QuotaWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk_len = i64::try_from(buf.len())
            .map_err(|_| io::Error::other(FilesystemError::disk_space().to_string()))?;
        let new_end = self.written.saturating_add(chunk_len);
        let growth = (new_end - self.current_size).max(0);

        if let Err(e) = self.disk.reserve_disk(growth) {
            self.quota_exceeded = true;
            return Err(io::Error::other(e.to_string()));
        }

        if let Some(lim) = self.limiter.as_mut() {
            lim.wait(buf.len());
        }

        match self.inner.write(buf) {
            Ok(n) => {
                let n_i64 = n as i64;
                self.written = self.written.saturating_add(n_i64);
                let actual_growth = (self.written - self.current_size).max(0);
                if actual_growth > 0 {
                    self.current_size += actual_growth;
                }
                self.disk.release_disk(growth, actual_growth);
                Ok(n)
            }
            Err(e) => {
                self.disk.release_disk(growth, 0);
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl QuotaWriter<File> {
    /// Reconcile tracked disk usage against the final file size on disk.
    pub fn finish_and_reconcile(mut self) -> Result<File, FilesystemError> {
        self.inner.flush()?;
        if let Ok(meta) = self.inner.metadata() {
            let final_len = meta.len().min(i64::MAX as u64) as i64;
            let tracked_delta = self.current_size - self.initial_size;
            let actual_delta = final_len - self.initial_size;
            if actual_delta != tracked_delta {
                self.disk.adjust_disk(actual_delta - tracked_delta);
            }
        }
        Ok(self.inner)
    }
}

// ============================================================================
// Sandboxed Server Filesystem
// ============================================================================

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct PinnedStat {
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub atime: u32,
    pub mtime: u32,
    pub is_dir: bool,
}

#[cfg(target_os = "linux")]
impl PinnedStat {
    fn from_libc_stat(st: &libc::stat) -> Self {
        Self {
            size: st.st_size.max(0) as u64,
            uid: st.st_uid as u32,
            gid: st.st_gid as u32,
            mode: st.st_mode as u32,
            atime: u32::try_from(st.st_atime).unwrap_or(0),
            mtime: u32::try_from(st.st_mtime).unwrap_or(0),
            is_dir: (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
        }
    }
}

/// Sandboxed filesystem rooted at a server's data directory.
#[derive(Debug)]
pub struct Filesystem {
    root: PathBuf,
    canonical_root: PathBuf,
    disk: Arc<DiskUsageState>,
    denylist: RwLock<GitIgnoreMatcher>,
    write_lock: Mutex<()>,
    uid: AtomicU32,
    gid: AtomicU32,
    chown_enabled: AtomicBool,
}

impl Filesystem {
    /// Creates a new sandboxed `Filesystem` at `root`, creating the directory if needed.
    /// Note: `max_disk < 0` disables all writes (`-1`), `0` means unlimited, `> 0` is byte cap.
    pub fn new(root: impl AsRef<Path>, max_disk: i64, denylist: &[String]) -> Result<Self, FilesystemError> {
        let root_path = root.as_ref().to_path_buf();
        fs::create_dir_all(&root_path)?;
        let canonical_root = fs::canonicalize(&root_path)?;

        let global_cfg = crate::config::get_global();
        let disk_check_secs = global_cfg
            .as_ref()
            .map_or(150, |cfg| cfg.system.disk_check_interval.max(0) as u64);

        let (uid, gid, chown_enabled) = match global_cfg {
            Some(cfg) if !cfg.system.user.rootless.enabled => {
                #[cfg(unix)]
                let enabled = {
                    let euid = unsafe { libc::geteuid() };
                    euid == 0 && (cfg.system.user.uid != 0 || cfg.system.user.gid != 0)
                };
                #[cfg(not(unix))]
                let enabled = false;
                (cfg.system.user.uid, cfg.system.user.gid, enabled)
            }
            _ => (0, 0, false),
        };

        let disk = Arc::new(DiskUsageState {
            canonical_root: canonical_root.clone(),
            max_disk: AtomicI64::new(max_disk),
            cached_usage: AtomicI64::new(0),
            last_lookup: Mutex::new(None),
            disk_check_interval: Duration::from_secs(disk_check_secs),
            lookup_in_progress: AtomicBool::new(false),
            walk_failed: AtomicBool::new(false),
            lookup_mu: Mutex::new(()),
            quota_mu: Mutex::new(QuotaState::default()),
        });

        let fs_inst = Self {
            root: root_path,
            canonical_root,
            disk,
            denylist: RwLock::new(GitIgnoreMatcher::from_lines(denylist)),
            write_lock: Mutex::new(()),
            uid: AtomicU32::new(uid),
            gid: AtomicU32::new(gid),
            chown_enabled: AtomicBool::new(chown_enabled),
        };
        let _ = fs_inst.chown_if_enabled("/");
        Ok(fs_inst)
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn max_disk(&self) -> i64 {
        self.disk.max_disk()
    }

    pub fn set_disk_limit(&self, limit: i64) {
        self.disk.max_disk.store(limit, Ordering::Release);
    }

    pub fn set_denylist(&self, patterns: &[String]) {
        *self.denylist.write().unwrap() = GitIgnoreMatcher::from_lines(patterns);
    }

    /// Explicitly configure server ownership UID/GID (enabling `lchown` when running with privilege).
    pub fn set_owner(&self, uid: u32, gid: u32) {
        self.uid.store(uid, Ordering::Release);
        self.gid.store(gid, Ordering::Release);
        #[cfg(unix)]
        {
            let euid = unsafe { libc::geteuid() };
            self.chown_enabled.store(euid != uid, Ordering::Release);
        }
        #[cfg(not(unix))]
        {
            self.chown_enabled.store(false, Ordering::Release);
        }
    }

    pub fn owner(&self) -> (u32, u32) {
        (
            self.uid.load(Ordering::Acquire),
            self.gid.load(Ordering::Acquire),
        )
    }

    fn should_chown(&self) -> bool {
        if !self.chown_enabled.load(Ordering::Acquire) {
            return false;
        }
        #[cfg(unix)]
        {
            let uid = self.uid.load(Ordering::Acquire);
            unsafe { libc::geteuid() != uid }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    pub(crate) fn chown_if_enabled(&self, rel_path: &str) -> Result<(), FilesystemError> {
        if !self.should_chown() {
            return Ok(());
        }
        self.chown_path(rel_path)
    }

    /// Sets ownership (`lchown`, never following symlinks) on a single path inside the server root.
    pub fn chown_path(&self, path: &str) -> Result<(), FilesystemError> {
        let (uid, gid) = self.owner();
        self.chown_path_as(path, uid, gid)
    }

    pub(super) fn chown_path_as(&self, path: &str, uid: u32, gid: u32) -> Result<(), FilesystemError> {
        let rel = normalize_relative_components(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, path)?;
            unix_ufs::lchown_at(dirfd.as_raw_fd(), &leaf, uid, gid, path)?;
        }
        #[cfg(not(unix))]
        {
            let _ = (rel, uid, gid);
        }
        Ok(())
    }

    /// Recursively sets ownership (`lchown`, never following symlinks, bounded by `MAX_WALK_DEPTH`)
    /// on the server root and all descendants.
    pub fn chown_all(&self) -> Result<(), FilesystemError> {
        if !self.should_chown() {
            return Ok(());
        }
        let (uid, gid) = self.owner();
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::io::AsRawFd;
            let root_fd = unix_ufs::open_root_dirfd(&self.canonical_root)?;
            let dot = CString::new(".").unwrap();
            unix_ufs::chown_tree_at(root_fd.as_raw_fd(), &dot, uid, gid, 0, MAX_WALK_DEPTH)?;
        }
        #[cfg(not(unix))]
        {
            let _ = (uid, gid);
        }
        Ok(())
    }

    pub fn cached_usage(&self) -> i64 {
        self.disk.cached_usage()
    }

    pub fn walk_failed(&self) -> bool {
        self.disk.walk_failed.load(Ordering::Acquire)
    }

    pub fn reserve_disk(&self, size: i64) -> Result<(), FilesystemError> {
        self.disk.reserve_disk(size)
    }

    pub fn release_disk(&self, reserved: i64, used: i64) {
        self.disk.release_disk(reserved, used);
    }

    /// Checks whether any of `paths` is blocked by the Egg's `file_denylist`.
    /// Matches Go `Filesystem.IsIgnored` in `server/filesystem/ignore.go`.
    pub fn is_ignored(&self, paths: &[&str]) -> Result<(), FilesystemError> {
        for p in paths {
            let cleaned = clean_virtual_path_keep_trailing(p);
            if self.denylist.read().unwrap().matches_path(&cleaned) {
                return Err(FilesystemError::denylist(*p, *p));
            }
        }
        Ok(())
    }

    /// Resolves `user_path` safely inside `canonical_root`, rejecting path traversal and
    /// symlinks that escape the server root.
    pub fn safe_path(&self, user_path: &str) -> Result<PathBuf, FilesystemError> {
        let rel = normalize_relative_components(user_path)?;
        let candidate = self.canonical_root.join(&rel);

        if candidate.exists() || fs::symlink_metadata(&candidate).is_ok() {
            let resolved = match fs::canonicalize(&candidate) {
                Ok(p) => p,
                Err(_) => {
                    return self.check_ancestor_containment(user_path, &candidate);
                }
            };
            if !resolved.starts_with(&self.canonical_root) {
                return Err(FilesystemError::bad_path_resolution(
                    user_path,
                    resolved.to_string_lossy(),
                ));
            }
            return Ok(resolved);
        }

        self.check_ancestor_containment(user_path, &candidate)
    }

    /// Resolves `user_path` inside `canonical_root` WITHOUT canonicalizing the final
    /// path component (so `delete`, `rename`, `lstat`, and `chmod` act on a symlink itself,
    /// including broken internal symlinks, and never traverse a leaf symlink to a target).
    pub fn safe_path_nofollow(&self, user_path: &str) -> Result<PathBuf, FilesystemError> {
        let rel = normalize_relative_components(user_path)?;
        if rel.as_os_str().is_empty() {
            return Ok(self.canonical_root.clone());
        }

        let Some(leaf) = rel.file_name() else {
            return Ok(self.canonical_root.clone());
        };
        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        let parent_candidate = self.canonical_root.join(parent_rel);

        let canonical_parent = if parent_rel.as_os_str().is_empty() {
            self.canonical_root.clone()
        } else if parent_candidate.exists() || fs::symlink_metadata(&parent_candidate).is_ok() {
            // Reject intermediate symlink escaping root (and on Unix reject symlink parents altogether).
            let meta = fs::symlink_metadata(&parent_candidate)
                .map_err(|_| FilesystemError::bad_path_resolution(user_path, parent_candidate.to_string_lossy()))?;
            if meta.file_type().is_symlink() {
                let target = fs::canonicalize(&parent_candidate).map_err(|_| {
                    FilesystemError::bad_path_resolution(user_path, parent_candidate.to_string_lossy())
                })?;
                if !target.starts_with(&self.canonical_root) {
                    return Err(FilesystemError::bad_path_resolution(
                        user_path,
                        target.to_string_lossy(),
                    ));
                }
                target
            } else {
                let resolved = fs::canonicalize(&parent_candidate).map_err(|_| {
                    FilesystemError::bad_path_resolution(user_path, parent_candidate.to_string_lossy())
                })?;
                if !resolved.starts_with(&self.canonical_root) {
                    return Err(FilesystemError::bad_path_resolution(
                        user_path,
                        resolved.to_string_lossy(),
                    ));
                }
                resolved
            }
        } else {
            self.check_ancestor_containment(user_path, &parent_candidate)?
        };

        let out = canonical_parent.join(leaf);
        if !out.starts_with(&self.canonical_root) {
            return Err(FilesystemError::bad_path_resolution(
                user_path,
                out.to_string_lossy(),
            ));
        }
        Ok(out)
    }

    fn check_ancestor_containment(&self, user_path: &str, candidate: &Path) -> Result<PathBuf, FilesystemError> {
        let mut ancestor = candidate;
        let mut tail: Vec<Component<'_>> = Vec::new();

        while !ancestor.exists() {
            if fs::symlink_metadata(ancestor).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(FilesystemError::bad_path_resolution(
                    user_path,
                    ancestor.to_string_lossy(),
                ));
            }
            if let Some(name) = ancestor.components().next_back() {
                tail.push(name);
            }
            match ancestor.parent() {
                Some(parent) => ancestor = parent,
                None => break,
            }
        }

        let canonical_ancestor = fs::canonicalize(ancestor).map_err(|_| {
            FilesystemError::bad_path_resolution(user_path, ancestor.to_string_lossy())
        })?;

        if !canonical_ancestor.starts_with(&self.canonical_root) {
            return Err(FilesystemError::bad_path_resolution(
                user_path,
                canonical_ancestor.to_string_lossy(),
            ));
        }

        let mut out = canonical_ancestor;
        for comp in tail.into_iter().rev() {
            out.push(comp.as_os_str());
        }
        Ok(out)
    }

    /// Creates all missing directories along `rel_dir` (inside root), rejecting symlinks
    /// escaping root and `lchown`ing every newly created directory.
    pub(super) fn mkdir_all_rel(&self, rel_dir: &Path, user_path: &str) -> Result<(), FilesystemError> {
        if rel_dir.as_os_str().is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::AsRawFd;

            let mut cur_rel = PathBuf::new();
            for comp in rel_dir.iter() {
                let c_name = CString::new(comp.as_bytes())
                    .map_err(|_| FilesystemError::bad_path_resolution(user_path, "<null-byte>"))?;
                let (parent_fd, _) = if cur_rel.as_os_str().is_empty() {
                    (unix_ufs::open_root_dirfd(&self.canonical_root)?, CString::new(".").unwrap())
                } else {
                    let parent_p = cur_rel.parent().unwrap_or_else(|| Path::new(""));
                    let (pfd, _) = unix_ufs::open_parent_dirfd(&self.canonical_root, &cur_rel, user_path)?;
                    let cur_leaf = CString::new(cur_rel.file_name().unwrap().as_bytes()).unwrap();
                    let child_file = unix_ufs::open_leaf_file(
                        &self.canonical_root,
                        pfd.as_raw_fd(),
                        &cur_leaf,
                        libc::O_RDONLY | libc::O_DIRECTORY,
                        0,
                        false,
                        user_path,
                    )?;
                    let _ = parent_p;
                    (child_file.into(), CString::new(".").unwrap())
                };
                match unix_ufs::lstat_at(parent_fd.as_raw_fd(), &c_name, user_path) {
                    Ok(st) => {
                        let ftype = st.st_mode & libc::S_IFMT;
                        if ftype == libc::S_IFLNK {
                            return Err(FilesystemError::bad_path_resolution(user_path, "symlink in directory path"));
                        }
                        if ftype != libc::S_IFDIR {
                            return Err(FilesystemError::unknown("not a directory"));
                        }
                    }
                    Err(e) if e.code == FilesystemErrorCode::NotExist => {
                        unix_ufs::mkdir_at(parent_fd.as_raw_fd(), &c_name, 0o755, user_path)?;
                        if self.should_chown() {
                            let (uid, gid) = self.owner();
                            let _ = unix_ufs::lchown_at(parent_fd.as_raw_fd(), &c_name, uid, gid, user_path);
                        }
                    }
                    Err(e) => return Err(e),
                }
                cur_rel.push(comp);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let mut cur_rel = PathBuf::new();
            for comp in rel_dir.iter() {
                cur_rel.push(comp);
                let virt = cur_rel.to_string_lossy().replace('\\', "/");
                let resolved = self.safe_path_nofollow(&virt)?;
                match fs::symlink_metadata(&resolved) {
                    Ok(m) => {
                        if m.file_type().is_symlink() {
                            let target = fs::canonicalize(&resolved).map_err(|_| {
                                FilesystemError::bad_path_resolution(user_path, resolved.to_string_lossy())
                            })?;
                            if !target.starts_with(&self.canonical_root) {
                                return Err(FilesystemError::bad_path_resolution(
                                    user_path,
                                    target.to_string_lossy(),
                                ));
                            }
                            if !target.is_dir() {
                                return Err(FilesystemError::unknown("not a directory"));
                            }
                        } else if !m.is_dir() {
                            return Err(FilesystemError::unknown("not a directory"));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&resolved)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(())
        }
    }

    /// Opens an existing regular file safely without following symlinks and without blocking on FIFOs.
    pub(super) fn open_regular_read(&self, user_path: &str) -> Result<File, FilesystemError> {
        self.open_existing(user_path, false, false)
    }

    pub(super) fn open_existing(&self, user_path: &str, writable: bool, allow_dir: bool) -> Result<File, FilesystemError> {
        let rel = normalize_relative_components(user_path)?;
        if !allow_dir && rel.as_os_str().is_empty() {
            return Err(FilesystemError::is_directory(user_path));
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, user_path)?;
            unix_ufs::open_leaf_file(
                &self.canonical_root,
                dirfd.as_raw_fd(),
                &leaf,
                if writable { libc::O_RDWR } else { libc::O_RDONLY },
                0,
                !allow_dir,
                user_path,
            )
        }
        #[cfg(not(unix))]
        {
            let target = self.safe_path_nofollow(user_path)?;
            let meta = fs::symlink_metadata(&target)?;
            if meta.file_type().is_symlink() {
                return Err(FilesystemError::bad_path_resolution(
                    user_path,
                    target.to_string_lossy(),
                ));
            }
            if meta.is_dir() && !allow_dir {
                return Err(FilesystemError::is_directory(user_path));
            }
            if !meta.is_file() && !meta.is_dir() {
                return Err(FilesystemError::bad_path_resolution(
                    user_path,
                    "not a regular file",
                ));
            }
            let mut opts = File::options();
            opts.read(true).write(writable);
            #[cfg(windows)]
            if allow_dir {
                use std::os::windows::fs::OpenOptionsExt;
                opts.custom_flags(0x02000000); // FILE_FLAG_BACKUP_SEMANTICS
            }
            Ok(opts.open(&target)?)
        }
    }

    pub(crate) fn open_for_attributes(&self, path: &str) -> Result<File, FilesystemError> {
        self.is_ignored(&[path])?;
        self.open_existing(path, cfg!(windows), true)
    }

    pub(crate) fn open_sftp_write(&self, path: &str, create_new: bool, truncate: bool) -> Result<File, FilesystemError> {
        self.is_ignored(&[path])?;
        let _guard = self.write_lock.lock().unwrap();
        self.has_space_err(false)?;
        // Bind the permission decision to the open. A create-only request must
        // never reuse an entry that appeared after the directory lookup.
        if create_new {
            return self.open_regular_write(path, false, true, 0o644).map(|(file, _, _)| file);
        }
        let file = self.open_existing(path, true, false)?;
        if truncate {
            let old_size = file.metadata()?.len() as i64;
            file.set_len(0)?;
            self.disk.adjust_disk(-old_size);
        }
        #[cfg(unix)]
        if self.should_chown() {
            let (uid, gid) = self.owner();
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        }
        Ok(file)
    }

    /// Opens or creates a regular file for read/write safely without following symlinks,
    /// creating any missing parent directories and `lchown`ing newly created dirs/file.
    fn open_regular_write(
        &self,
        user_path: &str,
        truncate: bool,
        create_new: bool,
        mode: u32,
    ) -> Result<(File, bool, i64), FilesystemError> {
        let rel = normalize_relative_components(user_path)?;
        if rel.as_os_str().is_empty() {
            return Err(FilesystemError::is_directory(user_path));
        }
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.mkdir_all_rel(parent, user_path)?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, user_path)?;
            let existed = match unix_ufs::lstat_at(dirfd.as_raw_fd(), &leaf, user_path) {
                Ok(st) => {
                    let ftype = st.st_mode & libc::S_IFMT;
                    if ftype == libc::S_IFDIR {
                        return Err(FilesystemError::is_directory(user_path));
                    }
                    if ftype == libc::S_IFLNK {
                        return Err(FilesystemError::bad_path_resolution(user_path, "symbolic link"));
                    }
                    true
                }
                Err(e) if e.code == FilesystemErrorCode::NotExist => false,
                Err(e) => return Err(e),
            };
            let mut flags = libc::O_RDWR | libc::O_CREAT;
            if create_new {
                flags |= libc::O_EXCL;
            }
            let file = unix_ufs::open_leaf_file(
                &self.canonical_root,
                dirfd.as_raw_fd(),
                &leaf,
                flags,
                mode & 0o777,
                true,
                user_path,
            )?;
            let old_size = file.metadata()?.len().min(i64::MAX as u64) as i64;
            if truncate {
                file.set_len(0)?;
            }
            if self.should_chown() {
                let (uid, gid) = self.owner();
                let _ = unix_ufs::lchown_at(dirfd.as_raw_fd(), &leaf, uid, gid, user_path);
            }
            Ok((file, existed, old_size))
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            let target = self.safe_path_nofollow(user_path)?;
            let existed = match fs::symlink_metadata(&target) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return Err(FilesystemError::bad_path_resolution(
                            user_path,
                            target.to_string_lossy(),
                        ));
                    }
                    if m.is_dir() {
                        return Err(FilesystemError::is_directory(user_path));
                    }
                    if !m.is_file() {
                        return Err(FilesystemError::bad_path_resolution(
                            user_path,
                            "not a regular file",
                        ));
                    }
                    true
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                Err(e) => return Err(e.into()),
            };
            let mut opts = File::options();
            opts.read(true).write(true);
            if create_new {
                opts.create_new(true);
            } else {
                opts.create(true);
            }
            let file = opts.open(&target).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    FilesystemError::unknown("destination already exists")
                } else {
                    FilesystemError::from(e)
                }
            })?;
            let old_size = file.metadata()?.len().min(i64::MAX as u64) as i64;
            if truncate {
                file.set_len(0)?;
            }
            Ok((file, existed, old_size))
        }
    }

    /// Computes total disk usage under `dir` in bytes (deduplicating hardlinks by `(dev, ino)`
    /// and counting `max(len, blocks * 512)` on Unix, bounded by `MAX_WALK_DEPTH`).
    pub fn directory_size(&self, dir: &str) -> Result<i64, FilesystemError> {
        let resolved = self.safe_path(dir)?;
        DiskUsageState::walk_directory_size(&resolved)
    }

    /// Returns disk usage in bytes.
    /// When `allow_stale` is `true` and the cache has expired, returns the cached value
    /// immediately and spawns a background refresh thread (matching Go `disk_space.go:108-133`).
    pub fn disk_usage(&self, allow_stale: bool) -> Result<i64, FilesystemError> {
        if self.disk.disk_check_interval.is_zero() {
            return Ok(0);
        }
        if self.disk.is_expired() {
            if !allow_stale {
                return self.disk.refresh_disk_usage();
            } else if self
                .disk
                .lookup_in_progress
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let disk = Arc::clone(&self.disk);
                std::thread::spawn(move || {
                    let _ = disk.walk_disk_usage();
                });
            }
        }
        Ok(self.cached_usage())
    }

    pub fn has_space_available(&self, allow_stale: bool) -> bool {
        let res = self.disk_usage(allow_stale);
        let max = self.max_disk();
        if max == 0 {
            return true;
        }
        if max < 0 {
            return false;
        }
        match res {
            Ok(usage) if !self.walk_failed() => usage <= max,
            _ => false,
        }
    }

    pub fn has_space_err(&self, allow_stale: bool) -> Result<(), FilesystemError> {
        if !self.has_space_available(allow_stale) {
            return Err(FilesystemError::disk_space());
        }
        Ok(())
    }

    pub fn can_fit(&self, additional_bytes: i64) -> bool {
        self.disk.can_fit(additional_bytes)
    }

    /// Streaming read open: checks denylist, opens with `O_NOFOLLOW | O_NONBLOCK`,
    /// rejects directories/FIFOs/devices, stats the opened handle, and sniffs MIME bytes.
    pub fn open_read(&self, path: &str) -> Result<(File, FileStat), FilesystemError> {
        self.is_ignored(&[path])?;
        let mut file = self.open_regular_read(path)?;
        let meta = file.metadata()?;
        let mut sample = [0u8; 512];
        let n = file.read(&mut sample)?;
        file.seek(SeekFrom::Start(0))?;
        let name = Path::new(path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mime = detect_mime(&name, &sample[..n]);
        let stat = FileStat::from_metadata_with_mime(name, &meta, mime);
        Ok((file, stat))
    }

    /// Opens/creates a file for streaming quota-enforced writing (`QuotaWriter<File>`).
    pub fn open_write_quota(
        &self,
        path: &str,
        truncate: bool,
        mode: u32,
    ) -> Result<QuotaWriter<File>, FilesystemError> {
        self.is_ignored(&[path])?;
        if self.max_disk() < 0 {
            return Err(FilesystemError::disk_space());
        }
        self.disk_usage(false)?;
        let (file, _existed, old_size) = self.open_regular_write(path, false, false, mode)?;
        if truncate && old_size > 0 {
            file.set_len(0)?;
            self.disk.adjust_disk(-old_size);
            return Ok(QuotaWriter::new(file, Arc::clone(&self.disk), 0, 0));
        }
        Ok(QuotaWriter::new(file, Arc::clone(&self.disk), old_size, 0))
    }

    /// Creates (if missing, along with parent dirs) and opens a file for read/write,
    /// without checking denylist (used by Egg config parser matching Go `Filesystem.Touch`).
    pub fn touch_file(&self, path: &str) -> Result<File, FilesystemError> {
        let (file, _existed, _old) = self.open_regular_write(path, false, false, 0o644)?;
        Ok(file)
    }

    /// Rewrites an Egg configuration file enforcing disk quota (leaving the original file
    /// untouched if the new content does not fit), updating cached usage, and `lchown`ing.
    pub fn rewrite_file_for_config(&self, path: &str, data: &[u8]) -> Result<(), FilesystemError> {
        let _guard = self.write_lock.lock().unwrap();
        self.disk_usage(false)?;
        let new_size = i64::try_from(data.len()).map_err(|_| FilesystemError::disk_space())?;
        let (mut file, existed, old_size) = self.open_regular_write(path, false, false, 0o644)?;
        let delta = new_size - old_size;
        if let Err(e) = self.disk.reserve_disk(delta) {
            drop(file);
            if !existed {
                let _ = self.remove_path_internal(path);
            }
            return Err(e);
        }
        let reserved = delta.max(0);
        file.seek(SeekFrom::Start(0))?;
        file.set_len(0)?;
        let res = file.write_all(data);
        let final_len = file.metadata().map(|m| m.len() as i64).unwrap_or(0);
        self.disk.release_disk(reserved, final_len - old_size);
        res?;
        file.flush()?;
        self.chown_if_enabled(path)?;
        Ok(())
    }

    /// Stats a file/directory safely (sniffs content MIME for regular files).
    pub fn stat_file(&self, path: &str) -> Result<FileStat, FilesystemError> {
        let rel = normalize_relative_components(path)?;
        let name = rel
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_string());
        let st = self.lstat_file(path)?;
        if !st.is_file || st.is_symlink {
            return Ok(st);
        }
        let mut file = self.open_regular_read(path)?;
        let meta = file.metadata()?;
        let mut sample = [0u8; 512];
        let n = file.read(&mut sample)?;
        let mime = detect_mime(&name, &sample[..n]);
        Ok(FileStat::from_metadata_with_mime(name, &meta, mime))
    }

    /// Lstats a path without following a final symlink.
    pub fn lstat_file(&self, path: &str) -> Result<FileStat, FilesystemError> {
        let rel = normalize_relative_components(path)?;
        let name = rel
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_string());
        let target = self.safe_path_nofollow(path)?;
        let meta = fs::symlink_metadata(&target)?;
        Ok(FileStat::from_metadata(name, &meta))
    }

    #[cfg(target_os = "linux")]
    fn rel_to_virt(rel: &Path) -> String {
        if rel.as_os_str().is_empty() {
            "/".to_string()
        } else {
            format!("/{}", rel.to_string_lossy().replace('\\', "/"))
        }
    }

    #[cfg(target_os = "linux")]
    fn resolve_symlink_target_rel(
        &self,
        current_rel: &Path,
        target: &std::ffi::OsStr,
        user_path: &str,
    ) -> Result<PathBuf, FilesystemError> {
        use std::os::unix::ffi::OsStrExt;
        let target_str = target.to_string_lossy();
        if target.is_empty() {
            return Err(FilesystemError::not_exist(user_path));
        }
        if target.as_bytes().contains(&0) {
            return Err(FilesystemError::bad_path_resolution(user_path, "<null-byte>"));
        }
        let target_path = Path::new(target);
        if target_path.is_absolute() {
            let mut cleaned = PathBuf::new();
            for comp in target_path.components() {
                match comp {
                    Component::RootDir => cleaned.push(comp.as_os_str()),
                    Component::CurDir => {}
                    Component::ParentDir => {
                        cleaned.pop();
                    }
                    Component::Normal(s) => cleaned.push(s),
                    Component::Prefix(p) => cleaned.push(p.as_os_str()),
                }
            }
            let rel = cleaned
                .strip_prefix(&self.canonical_root)
                .or_else(|_| cleaned.strip_prefix(&self.root))
                .map_err(|_| FilesystemError::bad_path_resolution(user_path, target_str.as_ref()))?;
            return Ok(rel.to_path_buf());
        }
        let mut parts: Vec<std::ffi::OsString> = current_rel
            .parent()
            .map(|p| p.iter().map(|s| s.to_os_string()).collect())
            .unwrap_or_default();
        for comp in target_path.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if parts.pop().is_none() {
                        return Err(FilesystemError::bad_path_resolution(user_path, target_str.as_ref()));
                    }
                }
                Component::Normal(s) => parts.push(s.to_os_string()),
                Component::RootDir | Component::Prefix(_) => {}
            }
        }
        let mut out = PathBuf::new();
        for part in parts {
            out.push(part);
        }
        Ok(out)
    }

    #[cfg(target_os = "linux")]
    fn resolve_pinned_leaf(
        &self,
        user_path: &str,
        follow_symlinks: bool,
    ) -> Result<(std::os::unix::io::OwnedFd, std::ffi::CString, libc::stat, String), FilesystemError> {
        use std::collections::VecDeque;
        use std::ffi::{CString, OsString};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, OwnedFd};

        const MAX_SYMLINK_DEPTH: usize = 40;
        const MAX_WALK_STEPS: usize = 4096;

        let initial_rel = normalize_relative_components(user_path)?;
        let mut cur_fd = unix_ufs::open_root_dirfd(&self.canonical_root)?;
        let mut cur_rel = PathBuf::new();
        let mut remaining: VecDeque<OsString> =
            initial_rel.iter().map(|s| s.to_os_string()).collect();
        let mut symlink_hops = 0usize;
        let mut walk_steps = 0usize;

        while let Some(seg) = remaining.pop_front() {
            walk_steps += 1;
            if walk_steps > MAX_WALK_STEPS {
                return Err(FilesystemError::bad_path_resolution(
                    user_path,
                    "path traversal depth exceeded",
                ));
            }

            let is_last = remaining.is_empty();
            let next_rel = cur_rel.join(&seg);
            let next_virt = Self::rel_to_virt(&next_rel);
            self.is_ignored(&[&next_virt])?;
            if !is_last {
                let dir_virt = format!("{next_virt}/");
                self.is_ignored(&[&dir_virt])?;
            }

            let c_seg = CString::new(seg.as_bytes())
                .map_err(|_| FilesystemError::bad_path_resolution(user_path, "<null-byte>"))?;
            let st = unix_ufs::lstat_at(cur_fd.as_raw_fd(), &c_seg, user_path)?;
            let ftype = st.st_mode & libc::S_IFMT;

            if ftype == libc::S_IFLNK && (!is_last || follow_symlinks) {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_DEPTH {
                    return Err(FilesystemError::bad_path_resolution(
                        user_path,
                        "too many levels of symbolic links",
                    ));
                }
                let target = unix_ufs::readlink_at(cur_fd.as_raw_fd(), &c_seg, user_path)?;
                let resolved_rel = self.resolve_symlink_target_rel(&next_rel, &target, user_path)?;
                let mut next_remaining: VecDeque<OsString> =
                    resolved_rel.iter().map(|s| s.to_os_string()).collect();
                next_remaining.append(&mut remaining);
                remaining = next_remaining;
                cur_fd = unix_ufs::open_root_dirfd(&self.canonical_root)?;
                cur_rel = PathBuf::new();
                continue;
            }

            if !is_last {
                let dir_file = unix_ufs::open_leaf_file(
                    &self.canonical_root,
                    cur_fd.as_raw_fd(),
                    &c_seg,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                    0,
                    false,
                    user_path,
                )?;
                cur_fd = OwnedFd::from(dir_file);
                cur_rel = next_rel;
                continue;
            }

            if ftype == libc::S_IFDIR && next_virt != "/" {
                let dir_virt = format!("{next_virt}/");
                self.is_ignored(&[&dir_virt])?;
            }
            return Ok((cur_fd, c_seg, st, next_virt));
        }

        let dot = CString::new(".").unwrap();
        let st = unix_ufs::lstat_at(cur_fd.as_raw_fd(), &dot, user_path)?;
        Ok((cur_fd, dot, st, "/".to_string()))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sftp_lstat_pinned(&self, path: &str) -> Result<PinnedStat, FilesystemError> {
        let (_, _, st, _) = self.resolve_pinned_leaf(path, false)?;
        Ok(PinnedStat::from_libc_stat(&st))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sftp_stat_pinned(&self, path: &str) -> Result<(String, PinnedStat), FilesystemError> {
        let (_, _, st, resolved_virt) = self.resolve_pinned_leaf(path, true)?;
        Ok((resolved_virt, PinnedStat::from_libc_stat(&st)))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sftp_read_dir_pinned(
        &self,
        path: &str,
    ) -> Result<(String, Vec<(String, PinnedStat)>), FilesystemError> {
        use std::os::unix::io::AsRawFd;
        let orig_virt = clean_virtual_path_keep_trailing(path);
        let orig_virt = orig_virt.trim_end_matches('/');
        let orig_virt = if orig_virt.is_empty() { "/" } else { orig_virt };
        let (dirfd, leaf, _, resolved_virt) = self.resolve_pinned_leaf(path, true)?;
        let dir_file = unix_ufs::open_leaf_file(
            &self.canonical_root,
            dirfd.as_raw_fd(),
            &leaf,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
            false,
            path,
        )?;
        let raw = unix_ufs::read_dir_at(dir_file, path)?;
        let mut out = Vec::with_capacity(raw.len());
        for (name, st) in raw {
            let pstat = PinnedStat::from_libc_stat(&st);
            let mut child_resolved = join_virtual(&resolved_virt, &name);
            if pstat.is_dir {
                child_resolved.push('/');
            }
            if self.is_ignored(&[&child_resolved]).is_err() {
                continue;
            }
            if orig_virt != resolved_virt {
                let mut child_orig = join_virtual(orig_virt, &name);
                if pstat.is_dir {
                    child_orig.push('/');
                }
                if self.is_ignored(&[&child_orig]).is_err() {
                    continue;
                }
            }
            out.push((name, pstat));
        }
        Ok((resolved_virt, out))
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    pub fn symlink_file(&self, target: &str, link_path: &str) -> Result<(), FilesystemError> {
        self.is_ignored(&[link_path])?;
        self.symlink_file_unchecked(target, link_path)
    }

    pub(super) fn symlink_file_unchecked(&self, target: &str, link_path: &str) -> Result<(), FilesystemError> {
        let rel = normalize_relative_components(link_path)?;
        if rel.as_os_str().is_empty() {
            return Err(FilesystemError::bad_path_resolution(link_path, "cannot symlink root"));
        }
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.mkdir_all_rel(parent, link_path)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, link_path)?;
            unix_ufs::symlink_at(target, dirfd.as_raw_fd(), &leaf, link_path)?;
            if self.should_chown() {
                let (uid, gid) = self.owner();
                let _ = unix_ufs::lchown_at(dirfd.as_raw_fd(), &leaf, uid, gid, link_path);
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            let dst = self.safe_path_nofollow(link_path)?;
            std::os::windows::fs::symlink_file(target, &dst).map_err(Into::into)
        }
    }

    /// Changes permissions on `path` without following symlinks (refusing symlinks on Unix).
    pub fn chmod_file_nofollow(&self, path: &str, mode: u32) -> Result<(), FilesystemError> {
        self.is_ignored(&[path])?;
        let rel = normalize_relative_components(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, path)?;
            unix_ufs::chmod_at_nofollow(dirfd.as_raw_fd(), &leaf, mode, path)
        }
        #[cfg(not(unix))]
        {
            let _ = (rel, mode);
            let target = self.safe_path_nofollow(path)?;
            let meta = fs::symlink_metadata(&target)?;
            if meta.file_type().is_symlink() {
                return Err(FilesystemError::unknown("operation not supported on symbolic link"));
            }
            Ok(())
        }
    }

    /// Sets modification time on `path` without following symlinks.
    pub fn chtimes_file(&self, path: &str, mtime: SystemTime) -> Result<(), FilesystemError> {
        let rel = normalize_relative_components(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, path)?;
            unix_ufs::utimens_at(dirfd.as_raw_fd(), &leaf, mtime, path)
        }
        #[cfg(not(unix))]
        {
            let _ = rel;
            let target = self.safe_path_nofollow(path)?;
            let meta = fs::symlink_metadata(&target)?;
            if meta.is_file() && !meta.file_type().is_symlink() {
                let f = File::options().write(true).open(&target)?;
                let _ = f.set_modified(mtime);
            }
            Ok(())
        }
    }

    /// Streams a copy of `path` to `<stem> copy<ext>` (handling `.tar.*` double extensions,
    /// `copy` / `copy 1`..`50` / `copy.<RFC3339>` collision loop, `O_CREAT|O_EXCL`,
    /// disk quota reservation, mode preservation, and `lchown`), returning the new virtual path.
    pub fn copy_file_streaming(&self, path: &str) -> Result<String, FilesystemError> {
        self.is_ignored(&[path])?;
        let rel = normalize_relative_components(path)?;
        if rel.as_os_str().is_empty() {
            return Err(FilesystemError::not_exist(path));
        }

        let mut source = match self.open_regular_read(path) {
            Ok(f) => f,
            Err(e) if e.code == FilesystemErrorCode::IsDirectory => {
                return Err(FilesystemError::not_exist(path));
            }
            Err(e) => return Err(e),
        };
        let meta = source.metadata()?;
        if meta.is_dir() || !meta.is_file() {
            return Err(FilesystemError::not_exist(path));
        }
        let current_size = meta.len().min(i64::MAX as u64) as i64;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::MetadataExt;
            meta.mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = 0o644u32;

        self.disk_usage(false)?;
        self.disk.reserve_disk(current_size)?;

        struct ReleaseGuard<'a> {
            disk: &'a DiskUsageState,
            reserved: i64,
            used: i64,
        }
        impl Drop for ReleaseGuard<'_> {
            fn drop(&mut self) {
                self.disk.release_disk(self.reserved, self.used);
            }
        }
        let mut guard = ReleaseGuard {
            disk: &self.disk,
            reserved: current_size,
            used: 0,
        };

        let base = rel
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent_virt = rel
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        let (base_name, extension) = split_copy_name_and_ext(&base);

        let mut dst_rel = String::new();
        let mut dst_file: Option<File> = None;

        for attempt in 0..=10 {
            let candidate_name = self.find_copy_suffix(&parent_virt, &base_name, &extension)?;
            let candidate_rel = join_virtual(&parent_virt, &candidate_name);
            self.is_ignored(&[&candidate_rel])?;

            match self.open_regular_write(&candidate_rel, false, true, mode) {
                Ok((f, _, _)) => {
                    dst_rel = candidate_rel;
                    dst_file = Some(f);
                    break;
                }
                Err(e) if is_already_exists_err(&e) && attempt < 10 => continue,
                Err(e) => return Err(e),
            }
        }

        let mut dst = dst_file.ok_or_else(|| FilesystemError::unknown("failed to allocate copy destination"))?;
        let copied = io::copy(&mut Read::by_ref(&mut source).take(current_size as u64), &mut dst)?;
        dst.flush()?;
        drop(dst);
        guard.used = copied.min(i64::MAX as u64) as i64;

        #[cfg(unix)]
        let _ = self.chmod_file_nofollow(&dst_rel, mode);
        let _ = self.chown_if_enabled(&dst_rel);

        Ok(dst_rel)
    }

    fn find_copy_suffix(
        &self,
        parent_virt: &str,
        base_name: &str,
        extension: &str,
    ) -> Result<String, FilesystemError> {
        let mut suffix = " copy".to_string();
        for i in 0..=50 {
            if i > 0 {
                suffix = format!(" copy {i}");
            }
            let candidate = format!("{base_name}{suffix}{extension}");
            let rel = join_virtual(parent_virt, &candidate);
            match self.lstat_file(&rel) {
                Err(e) if e.code == FilesystemErrorCode::NotExist => return Ok(candidate),
                Ok(_) => {
                    if i == 50 {
                        let ts = chrono::Utc::now().to_rfc3339();
                        suffix = format!("copy.{ts}");
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(format!("{base_name}{suffix}{extension}"))
    }

    pub fn write_at(&self, file: &mut File, offset: u64, append: bool, data: &[u8]) -> Result<(), FilesystemError> {
        let _guard = self.write_lock.lock().unwrap();
        self.disk_usage(false)?;
        let old = file.metadata()?.len();
        let start = if append { old } else { offset };
        let end = start
            .checked_add(data.len() as u64)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(FilesystemError::disk_space)?;
        let growth = end.saturating_sub(old) as i64;
        self.disk.reserve_disk(growth)?;
        file.seek(SeekFrom::Start(start))?;
        let result = file.write_all(data);
        let final_len = file.metadata()?.len() as i64;
        self.disk.release_disk(growth, final_len - old as i64);
        result.map_err(Into::into)
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, FilesystemError> {
        self.is_ignored(&[path])?;
        let mut file = self.open_regular_read(path)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<(), FilesystemError> {
        self.write_reader(path, data, data.len() as u64)
    }

    pub fn write_reader(&self, path: &str, mut reader: impl Read, size: u64) -> Result<(), FilesystemError> {
        self.is_ignored(&[path])?;
        self.write_reader_internal(path, &mut reader, size, 0o644).map(drop)
    }

    // Restore also uses this path for Egg-protected files. Enforce quota and
    // containment independently of the caller's denylist policy.
    pub(super) fn write_reader_internal(
        &self,
        path: &str,
        reader: &mut dyn Read,
        size: u64,
        mode: u32,
    ) -> Result<File, FilesystemError> {
        if self.max_disk() < 0 {
            return Err(FilesystemError::disk_space());
        }
        let _guard = self.write_lock.lock().unwrap();
        self.disk_usage(false)?;
        let new_size = i64::try_from(size).map_err(|_| FilesystemError::disk_space())?;
        let (mut output, existed, old_size) = self.open_regular_write(path, false, false, mode)?;
        let delta = new_size - old_size;
        if let Err(e) = self.disk.reserve_disk(delta) {
            drop(output);
            if !existed {
                let _ = self.remove_path_internal(path);
            }
            return Err(e);
        }
        let reserved = delta.max(0);
        let copy_res = output.set_len(0)
            .and_then(|_| io::copy(&mut reader.take(size), &mut output));
        let final_len = output.metadata().map(|m| m.len() as i64).unwrap_or(0);
        self.disk.release_disk(reserved, final_len - old_size);
        if !matches!(copy_res, Ok(n) if n == size) {
            drop(output);
            if !existed {
                let _ = self.remove_path_internal(path);
            }
            copy_res?;
            return Err(FilesystemError::unknown("incomplete file"));
        }
        output.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            output.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
        Ok(output)
    }

    /// Streams `reader` (unknown length) into `path` via `QuotaWriter`, deleting the
    /// file if quota is exceeded or an error occurs (matching Go `Filesystem.WriteFrom`).
    fn write_from_quota(
        &self,
        path: &str,
        reader: &mut dyn Read,
        mode: u32,
    ) -> Result<i64, FilesystemError> {
        if self.max_disk() < 0 {
            return Err(FilesystemError::disk_space());
        }
        let (file, _existed, old_size) = self.open_regular_write(path, false, false, mode)?;
        if old_size > 0 {
            file.set_len(0)?;
            self.disk.adjust_disk(-old_size);
        }
        let mut qw = QuotaWriter::new(file, Arc::clone(&self.disk), 0, 0);
        let copy_res = io::copy(reader, &mut qw);
        let quota_hit = qw.quota_exceeded();
        let written = qw.bytes_written();
        match copy_res {
            Ok(_) => {
                let _ = qw.finish_and_reconcile()?;
                #[cfg(unix)]
                let _ = self.chmod_file_nofollow(path, mode);
                let _ = self.chown_if_enabled(path);
                Ok(written)
            }
            Err(e) => {
                drop(qw);
                let _ = self.remove_path_internal(path);
                if quota_hit {
                    Err(FilesystemError::disk_space())
                } else {
                    Err(FilesystemError::from(e))
                }
            }
        }
    }

    pub fn create_directory(&self, name: &str, root: &str) -> Result<(), FilesystemError> {
        let joined = if root == "/" || root.is_empty() {
            name.to_string()
        } else {
            format!("{}/{}", root.trim_end_matches('/'), name.trim_start_matches('/'))
        };
        self.is_ignored(&[&joined])?;
        let rel = normalize_relative_components(&joined)?;
        self.mkdir_all_rel(&rel, &joined)
    }

    /// Removes `path` (file, symlink, or directory tree) without following symlinks,
    /// clamping decremented usage at 0 and counting `0` freed bytes for hardlinks (`nlink > 1`).
    pub fn delete(&self, path: &str) -> Result<(), FilesystemError> {
        self.is_ignored(&[path])?;
        self.remove_path_internal(path)
    }

    pub(super) fn unlink_if_symlink(&self, path: &str) -> Result<(), FilesystemError> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let rel = normalize_relative_components(path)?;
            let (dir, leaf) = match unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, path) {
                Err(e) if e.code == FilesystemErrorCode::NotExist => return Ok(()),
                other => other?,
            };
            match unix_ufs::lstat_at(dir.as_raw_fd(), &leaf, path) {
                Ok(st) if st.st_mode & libc::S_IFMT == libc::S_IFLNK => {
                    unix_ufs::unlink_at(dir.as_raw_fd(), &leaf, false, path)?;
                }
                Err(e) if e.code != FilesystemErrorCode::NotExist => return Err(e),
                _ => {}
            }
        }
        #[cfg(not(unix))]
        {
            let dst = self.safe_path_nofollow(path)?;
            if dst.is_symlink() {
                fs::remove_file(dst)?;
            }
        }
        Ok(())
    }

    fn remove_path_internal(&self, path: &str) -> Result<(), FilesystemError> {
        let rel = normalize_relative_components(path)?;
        if rel.as_os_str().is_empty() {
            return Err(FilesystemError::bad_path_resolution(path, "cannot delete root directory"));
        }
        #[cfg(unix)]
        use std::os::unix::io::AsRawFd;
        #[cfg(unix)]
        let (dirfd, leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &rel, path)?;
        // Keep recursive deletion anchored to the verified parent even if it is renamed.
        #[cfg(target_os = "linux")]
        let resolved = PathBuf::from(format!("/proc/self/fd/{}", dirfd.as_raw_fd()))
            .join(rel.file_name().unwrap());
        #[cfg(not(target_os = "linux"))]
        let resolved = self.safe_path_nofollow(path)?;
        let meta = fs::symlink_metadata(&resolved)?;

        if meta.is_dir() {
            let freed = freed_bytes_for_dir(&resolved);
            fs::remove_dir_all(&resolved)?;
            self.disk.adjust_disk(-freed);
        } else {
            let freed = freed_bytes_for_file(&meta);
            #[cfg(unix)]
            {
                unix_ufs::unlink_at(dirfd.as_raw_fd(), &leaf, false, path)?;
            }
            #[cfg(not(unix))]
            {
                if meta.file_type().is_symlink() && fs::remove_file(&resolved).is_err() {
                    fs::remove_dir(&resolved)?;
                } else if !meta.file_type().is_symlink() {
                    fs::remove_file(&resolved)?;
                }
            }
            self.disk.adjust_disk(-freed);
        }
        Ok(())
    }

    /// Renames `from` to `to` without following symlinks, refusing to overwrite an existing
    /// destination (matching Go `internal/ufs/fs_unix.go:466-540`).
    pub fn rename(&self, from: &str, to: &str) -> Result<(), FilesystemError> {
        self.is_ignored(&[from, to])?;
        let from_rel = normalize_relative_components(from)?;
        let to_rel = normalize_relative_components(to)?;
        if from_rel == to_rel {
            return Ok(());
        }
        if from_rel.as_os_str().is_empty() || to_rel.as_os_str().is_empty() {
            return Err(FilesystemError::bad_path_resolution(from, "cannot rename root directory"));
        }

        if let Some(parent) = to_rel.parent()
            && !parent.as_os_str().is_empty()
        {
            self.mkdir_all_rel(parent, to)?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let (old_dirfd, old_leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &from_rel, from)?;
            // Source must exist (lstat).
            let _ = unix_ufs::lstat_at(old_dirfd.as_raw_fd(), &old_leaf, from)?;
            let (new_dirfd, new_leaf) = unix_ufs::open_parent_dirfd(&self.canonical_root, &to_rel, to)?;
            // Refuse overwriting an existing target.
            match unix_ufs::lstat_at(new_dirfd.as_raw_fd(), &new_leaf, to) {
                Ok(_) => return Err(FilesystemError::unknown("destination already exists")),
                Err(e) if e.code == FilesystemErrorCode::NotExist => {}
                Err(e) => return Err(e),
            }
            unix_ufs::rename_at(
                old_dirfd.as_raw_fd(),
                &old_leaf,
                new_dirfd.as_raw_fd(),
                &new_leaf,
                from,
            )
        }
        #[cfg(not(unix))]
        {
            let src = self.safe_path_nofollow(from)?;
            let dst = self.safe_path_nofollow(to)?;
            if fs::symlink_metadata(&src).is_err() {
                return Err(FilesystemError::not_exist(from));
            }
            if fs::symlink_metadata(&dst).is_ok() {
                return Err(FilesystemError::unknown("destination already exists"));
            }
            fs::rename(&src, &dst)?;
            Ok(())
        }
    }

    pub fn list_directory(&self, dir: &str) -> Result<Vec<FileStat>, FilesystemError> {
        let resolved = self.safe_path(dir)?;
        let mut out = Vec::new();
        for entry_res in fs::read_dir(&resolved)? {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let name = entry.file_name().to_string_lossy().to_string();
            let mut virtual_path = join_virtual(dir, &name);
            if meta.is_dir() {
                virtual_path.push('/');
            }
            if self.is_ignored(&[&virtual_path]).is_ok() {
                let mime = if meta.is_dir() {
                    "inode/directory".to_string()
                } else if meta.is_file() && !meta.file_type().is_symlink() {
                    let mut sample = [0u8; 512];
                    match self.open_regular_read(&virtual_path).and_then(|mut f| {
                        let n = f.read(&mut sample)?;
                        Ok(detect_mime(&name, &sample[..n]))
                    }) {
                        Ok(m) => m,
                        Err(_) => file_mime(&name),
                    }
                } else {
                    "application/octet-stream".to_string()
                };
                out.push(FileStat::from_metadata_with_mime(name, &meta, mime));
            }
        }
        out.sort_by(|a, b| {
            b.is_dir_or_file()
                .cmp(&a.is_dir_or_file())
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(out)
    }

    pub fn truncate_root_directory(&self) -> Result<(), FilesystemError> {
        for entry in fs::read_dir(&self.canonical_root)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                #[cfg(unix)]
                let _ = fs::remove_file(&path);
                #[cfg(not(unix))]
                if fs::remove_file(&path).is_err() {
                    let _ = fs::remove_dir(&path);
                }
            } else if ft.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
        }
        let reserved = self.disk.quota_mu.lock().expect("quota_mu poisoned").reserved;
        self.disk.cached_usage.store(reserved, Ordering::Release);
        Ok(())
    }

    /// Compresses `paths` (relative to `dir`) into `archive-<timestamp>.tar.gz` inside `dir`,
    /// skipping denylisted files/directories, enforcing disk quota via `QuotaWriter`, and
    /// preserving symlinks.
    pub fn compress_files(&self, dir: &str, paths: &[&str]) -> Result<FileStat, FilesystemError> {
        self.compress_files_with_options(dir, paths, CompressOptions::default())
    }

    /// Compresses `paths` (relative to `dir`) with configurable denylist filtering,
    /// compression level, and write rate limiting.
    pub fn compress_files_with_options(
        &self,
        dir: &str,
        paths: &[&str],
        opts: CompressOptions,
    ) -> Result<FileStat, FilesystemError> {
        self.has_space_err(true)?;
        let base_dir = self.safe_path(dir)?;
        let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H%M%SZ").to_string();
        let base_name = format!("archive-{timestamp}");

        let mut archive_rel = String::new();
        let mut archive_path = PathBuf::new();
        let mut file_handle: Option<File> = None;

        for i in 0..=100 {
            let filename = if i == 0 {
                format!("{base_name}.tar.gz")
            } else {
                format!("{base_name}-{i}.tar.gz")
            };
            let rel = if dir == "/" || dir.is_empty() {
                filename.clone()
            } else {
                format!("{}/{}", dir.trim_end_matches('/'), filename)
            };
            match self.open_regular_write(&rel, false, true, 0o644) {
                Ok((f, _, _)) => {
                    archive_path = self.safe_path_nofollow(&rel)?;
                    archive_rel = rel;
                    file_handle = Some(f);
                    break;
                }
                Err(e) if is_already_exists_err(&e) && i < 100 => continue,
                Err(e) => return Err(e),
            }
        }

        let file = file_handle
            .ok_or_else(|| FilesystemError::unknown("failed to allocate archive file"))?;
        let compression = resolve_gzip_compression(opts.compression_level.as_deref());
        let qw = QuotaWriter::new(file, Arc::clone(&self.disk), 0, opts.write_limit_bytes_per_sec);
        let encoder = GzEncoder::new(qw, compression);
        let mut tar = TarBuilder::new(encoder);
        tar.follow_symlinks(false);

        let write_result: Result<File, FilesystemError> = (|| {
            for rel_target in paths {
                let target_virtual = if dir == "/" || dir.is_empty() {
                    (*rel_target).to_string()
                } else {
                    format!(
                        "{}/{}",
                        dir.trim_end_matches('/'),
                        rel_target.trim_start_matches('/')
                    )
                };

                if opts.skip_denylisted && self.is_ignored(&[&target_virtual]).is_err() {
                    continue;
                }

                let resolved_target = match self.safe_path_nofollow(&target_virtual) {
                    Ok(p) => p,
                    Err(e) if e.code == FilesystemErrorCode::PathResolution => return Err(e),
                    Err(_) => continue,
                };

                if fs::symlink_metadata(&resolved_target).is_err() {
                    continue;
                }

                for entry_res in WalkDir::new(&resolved_target)
                    .max_depth(MAX_WALK_DEPTH)
                    .follow_links(false)
                {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(e) => {
                            if e.io_error().is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound) {
                                continue;
                            }
                            return Err(FilesystemError::unknown(e.to_string()));
                        }
                    };
                    let entry_path = entry.path();
                    if entry_path == archive_path {
                        continue;
                    }

                    let rel_from_root = entry_path
                        .strip_prefix(&self.canonical_root)
                        .map_err(|_| {
                            FilesystemError::bad_path_resolution(
                                *rel_target,
                                entry_path.to_string_lossy(),
                            )
                        })?;
                    let virtual_str = rel_from_root.to_string_lossy().replace('\\', "/");
                    let virtual_check = if entry.file_type().is_dir() {
                        format!("{virtual_str}/")
                    } else {
                        virtual_str.clone()
                    };

                    if opts.skip_denylisted && self.is_ignored(&[&virtual_check]).is_err() {
                        continue;
                    }

                    let rel_in_archive = entry_path.strip_prefix(&base_dir).map_err(|_| {
                        FilesystemError::bad_path_resolution(*rel_target, entry_path.to_string_lossy())
                    })?;
                    let archive_name = rel_in_archive.to_string_lossy().replace('\\', "/");
                    if archive_name.is_empty() {
                        continue;
                    }

                    let ft = entry.file_type();
                    if ft.is_symlink() {
                        if let Ok(link_target) = fs::read_link(entry_path) {
                            let mut header = TarHeader::new_gnu();
                            header.set_entry_type(EntryType::Symlink);
                            header.set_size(0);
                            header.set_mode(0o777);
                            if let Err(e) = tar.append_link(&mut header, &archive_name, &link_target) {
                                return Err(map_tar_quota_err(e, tar));
                            }
                        }
                    } else if ft.is_file() {
                        let mut f = match self.open_regular_read(&virtual_str) {
                            Ok(f) => f,
                            Err(e) if e.code == FilesystemErrorCode::NotExist => continue,
                            Err(e) => return Err(e),
                        };
                        if let Err(e) = tar.append_file(&archive_name, &mut f) {
                            return Err(map_tar_quota_err(e, tar));
                        }
                    }
                }
            }
            if let Err(e) = tar.finish() {
                return Err(map_tar_quota_err(e, tar));
            }
            let encoder = match tar.into_inner() {
                Ok(enc) => enc,
                Err(e) => return Err(map_io_quota_err(e)),
            };
            let qw = match encoder.finish() {
                Ok(qw) => qw,
                Err(e) => return Err(map_io_quota_err(e)),
            };
            if qw.quota_exceeded() {
                return Err(FilesystemError::disk_space());
            }
            let f = qw.finish_and_reconcile()?;
            f.sync_all()?;
            Ok(f)
        })();

        let file = match write_result {
            Ok(f) => f,
            Err(err) => {
                let _ = self.remove_path_internal(&archive_rel);
                return Err(err);
            }
        };

        let meta = file.metadata()?;
        drop(file);
        let _ = self.chown_if_enabled(&archive_rel);

        let name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or(archive_rel);

        Ok(FileStat::from_metadata_with_mime(
            name,
            &meta,
            "application/tar+gzip".into(),
        ))
    }

    /// Pre-checks whether decompressing `dir/file` fits within the server's disk quota.
    pub fn space_available_for_decompression(
        &self,
        dir: &str,
        file: &str,
    ) -> Result<(), FilesystemError> {
        let max = self.max_disk();
        if max == 0 {
            return Ok(());
        }
        if max < 0 {
            return Err(FilesystemError::disk_space());
        }
        self.disk_usage(false)?;

        let rel_archive = join_virtual(dir, file);
        let mut f = self.open_regular_read(&rel_archive)?;
        let fmt = identify_archive_format(file, &mut f)?;
        f.seek(SeekFrom::Start(0))?;

        let mut total: i64 = 0;
        let check_add = |total: &mut i64, entry_name: &str, size: u64| -> Result<(), FilesystemError> {
            validate_archive_entry_path(dir, entry_name)?;
            let sz = i64::try_from(size).map_err(|_| FilesystemError::disk_space())?;
            if sz > 0 {
                *total = total
                    .checked_add(sz)
                    .ok_or_else(FilesystemError::disk_space)?;
                if !self.can_fit(*total) {
                    return Err(FilesystemError::disk_space());
                }
            }
            Ok(())
        };

        match fmt {
            ArchiveFormat::Zip => {
                let mut zip =
                    ZipArchive::new(f).map_err(|e| FilesystemError::unknown(e.to_string()))?;
                for i in 0..zip.len() {
                    let entry = zip
                        .by_index(i)
                        .map_err(|e| FilesystemError::unknown(e.to_string()))?;
                    check_add(&mut total, entry.name(), entry.size())?;
                }
            }
            ArchiveFormat::Tar => check_tar_space(f, dir, &mut total, check_add)?,
            ArchiveFormat::TarGz => check_tar_space(GzDecoder::new(f), dir, &mut total, check_add)?,
            ArchiveFormat::TarXz => {
                check_tar_space(xz2::read::XzDecoder::new(f), dir, &mut total, check_add)?
            }
            ArchiveFormat::TarBz2 => {
                check_tar_space(bzip2::read::BzDecoder::new(f), dir, &mut total, check_add)?
            }
            ArchiveFormat::TarZst => {
                let dec = zstd::Decoder::new(f)?;
                check_tar_space(dec, dir, &mut total, check_add)?;
            }
            ArchiveFormat::TarLz4 => {
                check_tar_space(archives::lz4_decoder(f), dir, &mut total, check_add)?;
            }
            ArchiveFormat::TarBr => {
                check_tar_space(archives::brotli_decoder(f), dir, &mut total, check_add)?;
            }
            ArchiveFormat::Rar => {
                archives::check_rar_space(f, &mut total, check_add)?;
            }
            ArchiveFormat::SevenZ => {
                archives::check_7z_space(f, &mut total, check_add)?;
            }
            ArchiveFormat::SingleGz
            | ArchiveFormat::SingleBz2
            | ArchiveFormat::SingleXz
            | ArchiveFormat::SingleZst => {
                let sz = f.metadata()?.len();
                check_add(&mut total, file, sz)?;
            }
        }
        Ok(())
    }

    /// Decompresses a `.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.xz`/`.txz`, `.tar.bz2`/`.tbz2`,
    /// `.tar.zst`/`.tzst`, or single-file `.gz`/`.bz2`/`.xz`/`.zst` (including extensionless)
    /// archive inside `dir` using magic-byte + extension detection, zip-slip protection,
    /// chunk-by-chunk quota enforcement, symlink safety, permission/mtime preservation, and `lchown`.
    pub fn decompress_file(&self, dir: &str, file: &str) -> Result<(), FilesystemError> {
        self.space_available_for_decompression(dir, file)?;

        let rel_archive = join_virtual(dir, file);
        let mut f = self.open_regular_read(&rel_archive)?;
        let fmt = identify_archive_format(file, &mut f)?;
        f.seek(SeekFrom::Start(0))?;
        let dest_dir = self.safe_path(dir)?;

        match fmt {
            ArchiveFormat::Zip => self.extract_zip(dir, &dest_dir, f, false),
            ArchiveFormat::Tar => self.extract_tar_reader_opts(dir, &dest_dir, f, false),
            ArchiveFormat::TarGz => {
                self.extract_tar_reader_opts(dir, &dest_dir, GzDecoder::new(f), false)
            }
            ArchiveFormat::TarXz => self.extract_tar_reader_opts(
                dir,
                &dest_dir,
                xz2::read::XzDecoder::new(f),
                false,
            ),
            ArchiveFormat::TarBz2 => self.extract_tar_reader_opts(
                dir,
                &dest_dir,
                bzip2::read::BzDecoder::new(f),
                false,
            ),
            ArchiveFormat::TarZst => {
                self.extract_tar_reader_opts(dir, &dest_dir, zstd::Decoder::new(f)?, false)
            }
            ArchiveFormat::TarLz4 => self.extract_tar_reader_opts(
                dir,
                &dest_dir,
                archives::lz4_decoder(f),
                false,
            ),
            ArchiveFormat::TarBr => self.extract_tar_reader_opts(
                dir,
                &dest_dir,
                archives::brotli_decoder(f),
                false,
            ),
            ArchiveFormat::Rar => self.extract_rar(dir, &dest_dir, f, false),
            ArchiveFormat::SevenZ => self.extract_7z(dir, &dest_dir, f, false),
            ArchiveFormat::SingleGz => {
                self.decompress_single_file(dir, file, ".gz", GzDecoder::new(f))
            }
            ArchiveFormat::SingleBz2 => {
                self.decompress_single_file(dir, file, ".bz2", bzip2::read::BzDecoder::new(f))
            }
            ArchiveFormat::SingleXz => {
                self.decompress_single_file(dir, file, ".xz", xz2::read::XzDecoder::new(f))
            }
            ArchiveFormat::SingleZst => {
                self.decompress_single_file(dir, file, ".zst", zstd::Decoder::new(f)?)
            }
        }
    }

    /// Extracts a `.tar.gz` archive stream into `dir`.
    /// When `keep_denylist` is `true` (used by backups & server transfers), Egg-denylisted
    /// files are preserved instead of skipped.
    pub fn extract_archive_stream<R: Read>(
        &self,
        dir: &str,
        reader: R,
        keep_denylist: bool,
    ) -> Result<(), FilesystemError> {
        let dest_dir = self.safe_path(dir)?;
        let gz = GzDecoder::new(reader);
        self.extract_tar_reader_opts(dir, &dest_dir, gz, keep_denylist)
    }

    fn decompress_single_file<R: Read>(
        &self,
        dir: &str,
        file: &str,
        ext: &str,
        mut reader: R,
    ) -> Result<(), FilesystemError> {
        let out_name = if file.len() > ext.len()
            && file[file.len() - ext.len()..].eq_ignore_ascii_case(ext)
        {
            file[..file.len() - ext.len()].to_string()
        } else {
            file.to_string()
        };
        let src_rel = join_virtual(dir, file);
        let mut dst_rel = join_virtual(dir, &out_name);
        if clean_virtual_path_keep_trailing(&dst_rel) == clean_virtual_path_keep_trailing(&src_rel) {
            dst_rel = format!("{src_rel}.decompressed");
        }
        if self.is_ignored(&[&dst_rel]).is_err() {
            return Ok(());
        }
        self.write_from_quota(&dst_rel, &mut reader, 0o644)?;
        Ok(())
    }

    fn extract_zip(
        &self,
        dir: &str,
        dest_dir: &Path,
        file: File,
        keep_denylist: bool,
    ) -> Result<(), FilesystemError> {
        let mut zip = ZipArchive::new(file).map_err(|e| FilesystemError::unknown(e.to_string()))?;
        let mut deferred_dirs: Vec<(String, Option<u32>, Option<SystemTime>)> = Vec::new();

        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| FilesystemError::unknown(e.to_string()))?;
            let name = entry.name().to_string();
            validate_archive_entry_path(dir, &name)?;

            let target_rel = join_virtual(dir, &name);
            let ignore_check = if entry.is_dir() {
                format!("{}/", target_rel.trim_end_matches('/'))
            } else {
                target_rel.clone()
            };
            if !keep_denylist && self.is_ignored(&[&ignore_check]).is_err() {
                continue;
            }
            let out_path = self.safe_path_nofollow(&target_rel)?;
            if !out_path.starts_with(dest_dir) {
                return Err(FilesystemError::bad_path_resolution(
                    &name,
                    out_path.to_string_lossy(),
                ));
            }

            let mtime = entry.last_modified().and_then(zip_datetime_to_system_time);
            let is_symlink = entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000);

            if is_symlink {
                let mut link_buf = Vec::new();
                entry
                    .by_ref()
                    .take((MAX_PATH_LENGTH + 1) as u64)
                    .read_to_end(&mut link_buf)?;
                let link_target = String::from_utf8_lossy(&link_buf).replace('\\', "/");
                if link_target.is_empty() {
                    continue;
                }
                validate_symlink_containment(&target_rel, &link_target)?;
                self.unlink_if_symlink(&target_rel)?;
                self.symlink_file_unchecked(&link_target, &target_rel)?;
                if let Some(st) = mtime {
                    let _ = self.chtimes_file(&target_rel, st);
                }
                continue;
            }

            if entry.is_dir() {
                let rel = normalize_relative_components(&target_rel)?;
                self.mkdir_all_rel(&rel, &target_rel)?;
                if !rel.as_os_str().is_empty() {
                    let dir_mode = entry.unix_mode().map(|m| m & 0o777).filter(|&m| m != 0);
                    if dir_mode.is_some() || mtime.is_some() {
                        let clean_rel = rel.to_string_lossy().replace('\\', "/");
                        deferred_dirs.push((clean_rel, dir_mode, mtime));
                    }
                }
            } else {
                let mode = entry.unix_mode().map(|m| m & 0o777).filter(|&m| m != 0).unwrap_or(0o644);
                self.write_from_quota(&target_rel, &mut entry, mode)?;
                if let Some(st) = mtime {
                    let _ = self.chtimes_file(&target_rel, st);
                }
            }
        }

        // Apply directory permissions and timestamps deepest-first so restrictive
        // modes (e.g. 0o555) or child extractions do not block or clobber parents.
        deferred_dirs.sort_by(|a, b| {
            let depth_a = a.0.matches('/').count();
            let depth_b = b.0.matches('/').count();
            depth_b.cmp(&depth_a)
        });
        for (dir_rel, dir_mode, dir_mtime) in deferred_dirs {
            if let Some(mode) = dir_mode {
                let _ = self.chmod_file_nofollow(&dir_rel, mode);
            }
            if let Some(st) = dir_mtime {
                let _ = self.chtimes_file(&dir_rel, st);
            }
        }

        Ok(())
    }

    fn extract_tar_reader_opts<R: Read>(
        &self,
        dir: &str,
        dest_dir: &Path,
        reader: R,
        keep_denylist: bool,
    ) -> Result<(), FilesystemError> {
        let mut tar = TarArchive::new(reader);
        let entries = tar
            .entries()
            .map_err(|e| FilesystemError::unknown(e.to_string()))?;

        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| FilesystemError::unknown(e.to_string()))?;
            let path_in_tar = entry
                .path()
                .map_err(|e| FilesystemError::unknown(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");

            validate_archive_entry_path(dir, &path_in_tar)?;
            let target_rel = join_virtual(dir, &path_in_tar);
            if !keep_denylist && self.is_ignored(&[&target_rel]).is_err() {
                continue;
            }
            let out_path = self.safe_path_nofollow(&target_rel)?;
            if !out_path.starts_with(dest_dir) {
                return Err(FilesystemError::bad_path_resolution(
                    &path_in_tar,
                    out_path.to_string_lossy(),
                ));
            }

            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                let rel = normalize_relative_components(&target_rel)?;
                self.mkdir_all_rel(&rel, &target_rel)?;
            } else if entry_type.is_symlink() {
                if let Ok(Some(link_name)) = entry.link_name() {
                    let link_target = link_name.to_string_lossy().replace('\\', "/");
                    if !link_target.is_empty() {
                        validate_symlink_containment(&target_rel, &link_target)?;
                        let _ = self.symlink_file_unchecked(&link_target, &target_rel);
                    }
                }
            } else if entry_type.is_file() {
                let mode = entry
                    .header()
                    .mode()
                    .ok()
                    .map(|m| m & 0o777)
                    .filter(|&m| m != 0)
                    .unwrap_or(0o644);
                let mtime = entry
                    .header()
                    .mtime()
                    .ok()
                    .map(|secs| UNIX_EPOCH + Duration::from_secs(secs));
                self.write_from_quota(&target_rel, &mut entry, mode)?;
                if let Some(mt) = mtime {
                    let _ = self.chtimes_file(&target_rel, mt);
                }
            }
            // Hard links, FIFOs, block/char devices are intentionally skipped.
        }
        Ok(())
    }
}

// ============================================================================
// Helpers for FileStat, Archives, Copy, Hardlinks, Symlinks
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveFormat {
    Zip,
    Tar,
    TarGz,
    TarXz,
    TarBz2,
    TarZst,
    TarLz4,
    TarBr,
    Rar,
    SevenZ,
    SingleGz,
    SingleBz2,
    SingleXz,
    SingleZst,
}

fn identify_archive_format(file_name: &str, f: &mut File) -> Result<ArchiveFormat, FilesystemError> {
    let mut magic = [0u8; 265];
    f.seek(SeekFrom::Start(0))?;
    let n = f.read(&mut magic)?;
    let hdr = &magic[..n];
    let lower = file_name.to_ascii_lowercase();

    // Explicitly reject lzip archives (matching Go `isLzip`).
    if (hdr.len() >= 4 && &hdr[..4] == b"LZIP") || lower.ends_with(".lz") || lower.ends_with(".tar.lz") {
        return Err(FilesystemError::unknown_archive());
    }

    if hdr.len() >= 4
        && (hdr[..4] == [0x50, 0x4B, 0x03, 0x04]
            || hdr[..4] == [0x50, 0x4B, 0x05, 0x06]
            || hdr[..4] == [0x50, 0x4B, 0x07, 0x08])
    {
        return Ok(ArchiveFormat::Zip);
    }

    if hdr.len() >= 2 && hdr[0] == 0x1F && hdr[1] == 0x8B {
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || is_tar_inside_gz(f) {
            return Ok(ArchiveFormat::TarGz);
        }
        return Ok(ArchiveFormat::SingleGz);
    }

    if hdr.len() >= 3 && &hdr[..3] == b"BZh" {
        if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || is_tar_inside_bz2(f) {
            return Ok(ArchiveFormat::TarBz2);
        }
        return Ok(ArchiveFormat::SingleBz2);
    }

    if hdr.len() >= 6 && hdr[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        if lower.ends_with(".tar.xz") || lower.ends_with(".txz") || is_tar_inside_xz(f) {
            return Ok(ArchiveFormat::TarXz);
        }
        return Ok(ArchiveFormat::SingleXz);
    }

    if hdr.len() >= 4 && hdr[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") || is_tar_inside_zst(f) {
            return Ok(ArchiveFormat::TarZst);
        }
        return Ok(ArchiveFormat::SingleZst);
    }

    if (hdr.len() >= 7 && hdr[..7] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00])
        || (hdr.len() >= 8 && hdr[..8] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00])
    {
        return Ok(ArchiveFormat::Rar);
    }

    if hdr.len() >= 6 && hdr[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Ok(ArchiveFormat::SevenZ);
    }

    if hdr.len() >= 4
        && (hdr[..4] == [0x04, 0x22, 0x4D, 0x18] || hdr[..4] == [0x02, 0x21, 0x4C, 0x18])
        && (lower.ends_with(".tar.lz4") || lower.ends_with(".tlz4") || is_tar_inside_lz4(f))
    {
        return Ok(ArchiveFormat::TarLz4);
    }

    if (hdr.len() >= 262 && &hdr[257..262] == b"ustar") || lower.ends_with(".tar") {
        return Ok(ArchiveFormat::Tar);
    }

    // Extension fallback for empty/short archives
    if lower.ends_with(".zip") {
        return Ok(ArchiveFormat::Zip);
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Ok(ArchiveFormat::TarGz);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        return Ok(ArchiveFormat::TarXz);
    }
    if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") {
        return Ok(ArchiveFormat::TarBz2);
    }
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        return Ok(ArchiveFormat::TarZst);
    }
    if lower.ends_with(".tar.lz4") || lower.ends_with(".tlz4") {
        return Ok(ArchiveFormat::TarLz4);
    }
    if lower.ends_with(".tar.br") || lower.ends_with(".tbr") {
        return Ok(ArchiveFormat::TarBr);
    }
    if lower.ends_with(".rar") {
        return Ok(ArchiveFormat::Rar);
    }
    if lower.ends_with(".7z") {
        return Ok(ArchiveFormat::SevenZ);
    }

    Err(FilesystemError::unknown_archive())
}

fn peek_tar_magic<R: Read>(mut dec: R) -> bool {
    let mut buf = [0u8; 265];
    let mut read_total = 0;
    while read_total < buf.len() {
        match dec.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(_) => return false,
        }
    }
    read_total >= 262 && &buf[257..262] == b"ustar"
}

fn is_tar_inside_gz(f: &mut File) -> bool {
    f.seek(SeekFrom::Start(0)).is_ok() && peek_tar_magic(GzDecoder::new(&*f))
}

fn is_tar_inside_bz2(f: &mut File) -> bool {
    f.seek(SeekFrom::Start(0)).is_ok() && peek_tar_magic(bzip2::read::BzDecoder::new(&*f))
}

fn is_tar_inside_xz(f: &mut File) -> bool {
    f.seek(SeekFrom::Start(0)).is_ok() && peek_tar_magic(xz2::read::XzDecoder::new(&*f))
}

fn is_tar_inside_zst(f: &mut File) -> bool {
    if f.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    zstd::Decoder::new(&*f).is_ok_and(peek_tar_magic)
}

fn is_tar_inside_lz4(f: &mut File) -> bool {
    f.seek(SeekFrom::Start(0)).is_ok() && peek_tar_magic(archives::lz4_decoder(&*f))
}

fn check_tar_space<R: Read, F>(
    reader: R,
    _dir: &str,
    total: &mut i64,
    mut check_add: F,
) -> Result<(), FilesystemError>
where
    F: FnMut(&mut i64, &str, u64) -> Result<(), FilesystemError>,
{
    let mut tar = TarArchive::new(reader);
    let entries = tar
        .entries()
        .map_err(|e| FilesystemError::unknown(e.to_string()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| FilesystemError::unknown(e.to_string()))?;
        let name = entry
            .path()
            .map_err(|e| FilesystemError::unknown(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        check_add(total, &name, entry.header().size().unwrap_or(0))?;
    }
    Ok(())
}

fn map_io_quota_err(e: io::Error) -> FilesystemError {
    if e.to_string().contains("not enough disk space") {
        return FilesystemError::disk_space();
    }
    FilesystemError::from(e)
}

fn map_tar_quota_err(e: io::Error, tar: TarBuilder<GzEncoder<QuotaWriter<File>>>) -> FilesystemError {
    if e.to_string().contains("not enough disk space") {
        return FilesystemError::disk_space();
    }
    if let Ok(enc) = tar.into_inner()
        && enc.get_ref().quota_exceeded()
    {
        return FilesystemError::disk_space();
    }
    FilesystemError::from(e)
}

fn resolve_gzip_compression(override_level: Option<&str>) -> Compression {
    let cfg_level = crate::config::get_global().map(|c| c.system.backups.compression_level);
    let level = override_level.or(cfg_level.as_deref()).unwrap_or("best_speed");
    match level {
        "none" => Compression::none(),
        "best_compression" => Compression::best(),
        _ => Compression::fast(),
    }
}

fn zip_datetime_to_system_time(dt: zip::DateTime) -> Option<SystemTime> {
    let date = chrono::NaiveDate::from_ymd_opt(dt.year() as i32, dt.month() as u32, dt.day() as u32)?;
    let naive = date.and_hms_opt(dt.hour() as u32, dt.minute() as u32, dt.second() as u32)?;
    let ts = naive.and_utc().timestamp();
    if ts >= 0 {
        Some(UNIX_EPOCH + Duration::from_secs(ts as u64))
    } else {
        None
    }
}

/// Validates that a symlink at `link_rel` pointing to `link_target` resolves strictly inside
/// the virtual server root (rejecting absolute targets and `..` escapes).
pub(super) fn validate_symlink_containment(link_rel: &str, link_target: &str) -> Result<(), FilesystemError> {
    if link_target.contains('\0') || link_target.len() > MAX_PATH_LENGTH {
        return Err(FilesystemError::bad_path_resolution(link_rel, link_target));
    }
    let slashed = link_target.replace('\\', "/");
    if slashed.starts_with('/') {
        return Err(FilesystemError::bad_path_resolution(link_rel, link_target));
    }
    let mut parts: Vec<&str> = Vec::new();
    let parent_slashed = link_rel.replace('\\', "/");
    let link_segs: Vec<&str> = parent_slashed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if link_segs.len() > 1 {
        parts.extend_from_slice(&link_segs[..link_segs.len() - 1]);
    }
    for seg in slashed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(FilesystemError::bad_path_resolution(link_rel, link_target));
                }
            }
            s => parts.push(s),
        }
    }
    Ok(())
}

fn split_copy_name_and_ext(base: &str) -> (String, String) {
    // Match Go `filepath.Ext` + `.tar.*` double-extension handling (`filesystem.go:475-485`).
    let ext = match base.rfind('.') {
        Some(dot) => &base[dot..],
        None => "",
    };
    let mut base_name = base[..base.len() - ext.len()].to_string();
    let mut extension = ext.to_string();
    if base_name.ends_with(".tar") {
        extension = format!(".tar{extension}");
        base_name.truncate(base_name.len() - 4);
    }
    (base_name, extension)
}

fn freed_bytes_for_file(meta: &fs::Metadata) -> i64 {
    if !meta.is_file() || meta.file_type().is_symlink() {
        return 0;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return 0;
        }
    }
    meta.len().min(i64::MAX as u64) as i64
}

fn freed_bytes_for_dir(dir: &Path) -> i64 {
    let mut total: i64 = 0;
    for entry in WalkDir::new(dir)
        .max_depth(MAX_WALK_DEPTH)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file()
            && let Ok(meta) = entry.metadata()
        {
            total = total.saturating_add(freed_bytes_for_file(&meta));
        }
    }
    total
}

impl FileStat {
    pub(crate) fn from_metadata(name: String, meta: &fs::Metadata) -> Self {
        let mimetype = if meta.is_dir() {
            "inode/directory".to_string()
        } else if meta.is_file() && !meta.file_type().is_symlink() {
            file_mime(&name)
        } else {
            "application/octet-stream".to_string()
        };
        Self::from_metadata_with_mime(name, meta, mimetype)
    }

    pub(crate) fn from_metadata_with_mime(name: String, meta: &fs::Metadata, mimetype: String) -> Self {
        #[cfg(unix)]
        let (mode, mode_bits, created) = {
            use std::os::unix::fs::MetadataExt;
            let raw = meta.mode();
            let perms = raw & 0o777;
            let mut bits = String::with_capacity(12);
            match raw & libc::S_IFMT {
                libc::S_IFDIR => bits.push('d'),
                libc::S_IFLNK => bits.push('L'),
                libc::S_IFIFO => bits.push('p'),
                libc::S_IFSOCK => bits.push('S'),
                libc::S_IFBLK => bits.push('D'),
                libc::S_IFCHR => bits.push_str("Dc"),
                _ => {}
            }
            if raw & libc::S_ISUID != 0 {
                bits.push('u');
            }
            if raw & libc::S_ISGID != 0 {
                bits.push('g');
            }
            if raw & libc::S_ISVTX != 0 {
                bits.push('t');
            }
            if bits.is_empty() {
                bits.push('-');
            }
            for (bit, letter) in "rwxrwxrwx".chars().enumerate() {
                bits.push(if perms & (0o400 >> bit) != 0 { letter } else { '-' });
            }
            (perms, bits, Some(meta.ctime()))
        };
        #[cfg(not(unix))]
        let (mode, mode_bits, created) = {
            let perms = if meta.is_dir() { 0o755 } else { 0o644 };
            let mut bits = String::from(if meta.file_type().is_symlink() {
                "L"
            } else if meta.is_dir() {
                "d"
            } else {
                "-"
            });
            for (bit, letter) in "rwxrwxrwx".chars().enumerate() {
                bits.push(if perms & (0o400 >> bit) != 0 { letter } else { '-' });
            }
            let created = meta
                .created()
                .ok()
                .and_then(system_time_to_unix_secs);
            (perms, bits, created)
        };

        Self {
            name,
            mode,
            mode_bits,
            size: meta.len(),
            is_file: !meta.is_dir(),
            is_symlink: meta.file_type().is_symlink(),
            mimetype,
            created,
            modified: meta.modified().ok().and_then(system_time_to_unix_secs),
        }
    }

    fn is_dir_or_file(&self) -> u8 {
        if self.is_file { 0 } else { 1 }
    }
}

fn system_time_to_unix_secs(t: SystemTime) -> Option<i64> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_secs() as i64),
        Err(e) => Some(-(e.duration().as_secs() as i64)),
    }
}

fn validate_archive_entry_name(name: &str) -> Result<(), FilesystemError> {
    if name.len() > MAX_ARCHIVE_ENTRY_NAME_LENGTH {
        return Err(FilesystemError::unknown(
            "archive contains an entry with a name that is too long",
        ));
    }
    if name.contains('\0') {
        return Err(FilesystemError::bad_path_resolution(name, "<null-byte>"));
    }
    for seg in name.replace('\\', "/").split('/') {
        if seg == ".." {
            return Err(FilesystemError::bad_path_resolution(name, "<zip-slip>"));
        }
    }
    Ok(())
}

fn validate_archive_entry_path(dir: &str, name: &str) -> Result<(), FilesystemError> {
    validate_archive_entry_name(name)?;
    let joined = join_virtual(dir, name);
    if joined.len() > MAX_ARCHIVE_ENTRY_NAME_LENGTH {
        return Err(FilesystemError::unknown(
            "archive contains an entry with a name that is too long",
        ));
    }
    Ok(())
}

fn join_virtual(dir: &str, name: &str) -> String {
    let d = dir.trim_matches('/');
    let n = name.trim_start_matches('/');
    if d.is_empty() {
        n.to_string()
    } else if n.is_empty() {
        d.to_string()
    } else {
        format!("{d}/{n}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn denylist_matches_resolved_paths_like_go() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["/server.jar".into(), "config/".into()]).unwrap();

        for denied in [
            "server.jar",
            "/server.jar",
            "./server.jar",
            "/./server.jar",
            "//server.jar",
            "/sub/../server.jar",
            "../server.jar",
            "config/a.yml",
            "/x/../config/a.yml",
            "/config/",
            "config/",
            "/x/../config/",
        ] {
            let err = fs
                .is_ignored(&[denied])
                .expect_err(&format!("expected {denied} to be denied"));
            assert_eq!(err.code, FilesystemErrorCode::DenylistFile);
        }

        for allowed in ["sub/server.jar", "/server.jar.bak", "/configs/a.yml"] {
            fs.is_ignored(&[allowed])
                .expect(&format!("expected {allowed} to be allowed"));
        }
    }

    #[test]
    fn gitignore_matches_non_trailing_slash_dirs_and_char_classes() {
        let matcher = GitIgnoreMatcher::from_str("logs\n/cache\nworld[0-9]/\n*.[oa]\n!logs/keep.log\n").unwrap();
        assert!(matcher.matches_path("/logs"));
        assert!(matcher.matches_path("/logs/latest.log"));
        assert!(matcher.matches_path("/sub/logs/debug.log"));
        assert!(!matcher.matches_path("/logs2/latest.log"));
        assert!(matcher.matches_path("/cache/item.bin"));
        assert!(!matcher.matches_path("/sub/cache/item.bin"));
        assert!(matcher.matches_path("/world1/level.dat"));
        assert!(!matcher.matches_path("/worlda/level.dat"));
        assert!(matcher.matches_path("/main.o"));
        assert!(matcher.matches_path("/lib.a"));
        assert!(!matcher.matches_path("/main.c"));
        assert!(!matcher.matches_path("/logs/keep.log"));
    }

    #[test]
    fn ignore_match_budget_tracks_base_and_per_file() {
        let mut b = IgnoreMatchBudget::with_limits(Duration::from_millis(10), Duration::from_millis(1));
        assert!(b.track(Duration::from_millis(9)).is_ok());
        assert!(b.track(Duration::from_millis(2)).is_err());

        let mut b2 = IgnoreMatchBudget::with_limits(Duration::from_millis(10), Duration::from_millis(1));
        for _ in 0..100 {
            assert!(b2.track(Duration::from_micros(900)).is_ok());
        }
        assert!(b2.track(Duration::from_millis(20)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn external_directory_symlinks_block_writes_and_nested_directories() {
        let tmp = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("external_dir")).unwrap();

        for result in [
            fs.write_file("external_dir/foo.txt", b"testing"),
            fs.create_directory("my_dir", "external_dir"),
            fs.create_directory("my/nested/dir", "external_dir/foo/bar"),
        ] {
            assert_eq!(result.unwrap_err().code, FilesystemErrorCode::PathResolution);
        }
        assert_eq!(outside.path().read_dir().unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn internal_symlink_does_not_bypass_denylist_and_delete_removes_link_only() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["/server.jar".into()]).unwrap();
        std::fs::write(tmp.path().join("server.jar"), b"secret").unwrap();
        std::os::unix::fs::symlink("server.jar", tmp.path().join("link.txt")).unwrap();
        std::os::unix::fs::symlink("nonexistent", tmp.path().join("broken_link")).unwrap();

        // Reading or writing through symlink must fail (O_NOFOLLOW)
        assert_eq!(fs.read_file("link.txt").unwrap_err().code, FilesystemErrorCode::PathResolution);
        assert_eq!(
            fs.write_file("link.txt", b"pwn").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(std::fs::read(tmp.path().join("server.jar")).unwrap(), b"secret");

        // Deleting symlink removes only the link, leaving target intact
        fs.delete("link.txt").unwrap();
        assert!(tmp.path().join("server.jar").exists());
        assert!(fs::symlink_metadata(tmp.path().join("link.txt")).is_err());

        // Broken internal symlink can be deleted cleanly
        fs.delete("broken_link").unwrap();
        assert!(fs::symlink_metadata(tmp.path().join("broken_link")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn named_pipe_fifo_never_blocks_reads_or_writes() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();
        let fifo = std::ffi::CString::new(tmp.path().join("pipe").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);

        assert!(fs.read_file("pipe").is_err());
        assert!(fs.write_file("pipe", b"abc").is_err());
        assert!(fs.copy_file_streaming("pipe").is_err());
    }

    #[test]
    fn safe_path_blocks_traversal_null_bytes_and_overlong_paths() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        assert_eq!(
            fs.safe_path("../outside.txt").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(
            fs.safe_path("sub/../../outside.txt").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(
            fs.safe_path("bad\0name").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        let too_long = "a".repeat(MAX_PATH_LENGTH + 1);
        assert_eq!(
            fs.safe_path(&too_long).unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );

        let ok = fs.safe_path("/sub/file.txt").unwrap();
        assert!(ok.starts_with(fs.canonical_root()));
    }

    #[test]
    fn negative_disk_limit_forbids_all_writes_and_usage_never_underflows() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), -1, &[]).unwrap();
        assert_eq!(fs.max_disk(), -1);
        assert!(!fs.can_fit(0));
        assert!(!fs.has_space_available(false));
        assert_eq!(
            fs.write_file("a.txt", b"x").unwrap_err().code,
            FilesystemErrorCode::DiskSpace
        );

        // Underflow protection
        fs.set_disk_limit(100);
        fs.write_file("a.txt", b"hello").unwrap();
        fs.disk.adjust_disk(-10_000);
        assert_eq!(fs.cached_usage(), 0);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn rename_syscall_rejects_destination_created_after_precheck() {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        let parent = unix_ufs::open_root_dirfd(dir.path()).unwrap();
        let fd = parent.as_raw_fd();
        fs::write(dir.path().join("from"), b"source").unwrap();
        fs::write(dir.path().join("to"), b"destination").unwrap();
        let from = CString::new("from").unwrap();
        let to = CString::new("to").unwrap();
        let err = unix_ufs::rename_at(fd, &from, fd, &to, "from").unwrap_err();
        assert!(is_already_exists_err(&err));
        assert_eq!(fs::read(dir.path().join("to")).unwrap(), b"destination");
        assert_eq!(fs::read(dir.path().join("from")).unwrap(), b"source");
    }

    #[test]
    fn write_read_rename_no_overwrite_copy_collision_and_quota() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 1024, &["/secret.txt".into()]).unwrap();

        assert_eq!(
            fs.write_file("/secret.txt", b"nope").unwrap_err().code,
            FilesystemErrorCode::DenylistFile
        );

        fs.write_file("hello.txt", b"world").unwrap();
        assert_eq!(fs.read_file("hello.txt").unwrap(), b"world");

        // Rename same path is no-op
        fs.rename("hello.txt", "hello.txt").unwrap();

        // Rename refuses to overwrite existing destination
        fs.write_file("existing.txt", b"keep").unwrap();
        let err = fs.rename("hello.txt", "existing.txt").unwrap_err();
        assert!(is_already_exists_err(&err));
        assert_eq!(fs.read_file("existing.txt").unwrap(), b"keep");

        // Streaming copy with collision suffix & double `.tar.gz` extension
        let c1 = fs.copy_file_streaming("hello.txt").unwrap();
        assert_eq!(c1, "hello copy.txt");
        let c2 = fs.copy_file_streaming("hello.txt").unwrap();
        assert_eq!(c2, "hello copy 1.txt");

        fs.write_file("backup.tar.gz", b"tarball").unwrap();
        let tc = fs.copy_file_streaming("backup.tar.gz").unwrap();
        assert_eq!(tc, "backup copy.tar.gz");

        // Quota exceeded
        assert_eq!(
            fs.write_file("big.bin", &[0u8; 2000]).unwrap_err().code,
            FilesystemErrorCode::DiskSpace
        );
        assert!(fs.lstat_file("big.bin").is_err());
    }

    #[test]
    fn content_sniffed_mime_detects_extensionless_text_and_magic_binaries() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        fs.write_file("Dockerfile", b"FROM alpine:3.20\nRUN echo hi\n").unwrap();
        fs.write_file("binary.txt", &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0]).unwrap();

        let entries = fs.list_directory("/").unwrap();
        let df = entries.iter().find(|e| e.name == "Dockerfile").unwrap();
        assert_eq!(df.mimetype, "text/plain; charset=utf-8");

        let bin = entries.iter().find(|e| e.name == "binary.txt").unwrap();
        assert_eq!(bin.mimetype, "image/png");
    }

    #[test]
    fn compress_enforces_quota_returns_tar_gzip_mime_and_cleans_up_on_over_limit() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["blocked.txt".into(), "protected/".into()]).unwrap();

        fs.write_file("open.txt", b"public").unwrap();
        fs.write_file("sub/ok.txt", b"public2").unwrap();
        std::fs::write(tmp.path().join("blocked.txt"), b"secret").unwrap();
        std::fs::create_dir_all(tmp.path().join("protected")).unwrap();
        std::fs::write(tmp.path().join("protected/a.txt"), b"secret").unwrap();
        std::fs::write(tmp.path().join("sub/blocked.txt"), b"secret").unwrap();

        let stat = fs
            .compress_files("/", &["blocked.txt", "protected", "open.txt", "sub"])
            .unwrap();
        assert_eq!(stat.mimetype, "application/tar+gzip");

        let archive_file = File::open(tmp.path().join(&stat.name)).unwrap();
        let gz = GzDecoder::new(archive_file);
        let mut tar = TarArchive::new(gz);
        let mut names: Vec<String> = tar
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        names.sort();
        assert_eq!(names, vec!["open.txt", "sub/ok.txt"]);

        fs.create_directory("extracted", "/").unwrap();
        fs.rename(&stat.name, &format!("extracted/{}", stat.name)).unwrap();
        fs.decompress_file("extracted", &stat.name).unwrap();
        assert_eq!(fs.read_file("extracted/open.txt").unwrap(), b"public");
        assert_eq!(fs.read_file("extracted/sub/ok.txt").unwrap(), b"public2");

        // Quota enforcement during compress deletes partial archive
        let tmp2 = TempDir::new().unwrap();
        let fs2 = Filesystem::new(tmp2.path(), 0, &[]).unwrap();
        let payload: Vec<u8> = (0..16_384).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        fs2.write_file("noise.bin", &payload).unwrap();
        fs2.disk_usage(false).unwrap();
        // Set limit just 10 bytes above current usage so compressed output cannot fit
        fs2.set_disk_limit(fs2.cached_usage() + 10);
        let err = fs2.compress_files("/", &["noise.bin"]).unwrap_err();
        assert_eq!(err.code, FilesystemErrorCode::DiskSpace);
        let archives: Vec<_> = fs::read_dir(tmp2.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("archive-"))
            .collect();
        assert!(archives.is_empty(), "partial over-limit archive must be deleted");
    }

    #[test]
    fn decompress_single_file_gzip_uppercase_extensionless_and_rejects_lzip() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"log-payload").unwrap();
        let gz_bytes = enc.finish().unwrap();

        fs.write_file("LOG.GZ", &gz_bytes).unwrap();
        fs.decompress_file("/", "LOG.GZ").unwrap();
        assert_eq!(fs.read_file("LOG").unwrap(), b"log-payload");
        assert!(fs.lstat_file("LOG.GZ").is_ok());

        fs.write_file("level.dat", &gz_bytes).unwrap();
        fs.decompress_file("/", "level.dat").unwrap();
        assert_eq!(fs.read_file("level.dat.decompressed").unwrap(), b"log-payload");
        assert_eq!(fs.read_file("level.dat").unwrap(), gz_bytes);

        fs.write_file("bad.lz", b"LZIP\x01\x0c").unwrap();
        assert_eq!(
            fs.decompress_file("/", "bad.lz").unwrap_err().code,
            FilesystemErrorCode::UnknownArchive
        );
    }

    #[test]
    fn decompress_tar_xz_bzip2_and_zstd() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();
        let mut tar = TarBuilder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "file", &b"data"[..]).unwrap();
        let raw = tar.into_inner().unwrap();
        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(&raw).unwrap();
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&raw).unwrap();
        for (ext, compressed) in [
            ("xz", xz.finish().unwrap()),
            ("bz2", bz.finish().unwrap()),
            ("zst", zstd::encode_all(raw.as_slice(), 1).unwrap()),
        ] {
            let archive = format!("archive.tar.{ext}");
            fs.write_file(&archive, &compressed).unwrap();
            fs.decompress_file("/", &archive).unwrap();
            assert_eq!(fs.read_file("file").unwrap(), b"data");
            fs.delete("file").unwrap();
        }
    }

    #[test]
    fn extract_archive_stream_keep_denylist_preserves_server_files() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["denied.txt".into()]).unwrap();

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = TarBuilder::new(&mut enc);
            for (name, body) in [("allowed.txt", b"ok".as_slice()), ("denied.txt", b"keep".as_slice())] {
                let mut hdr = TarHeader::new_gnu();
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tar.append_data(&mut hdr, name, body).unwrap();
            }
            tar.finish().unwrap();
        }
        let archive = enc.finish().unwrap();

        fs.extract_archive_stream("/", archive.as_slice(), true).unwrap();
        assert_eq!(std::fs::read(tmp.path().join("allowed.txt")).unwrap(), b"ok");
        assert_eq!(std::fs::read(tmp.path().join("denied.txt")).unwrap(), b"keep");
    }

    #[test]
    fn decompress_blocks_zip_slip_and_enforces_quota_on_zip() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        let zip_path = tmp.path().join("evil.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../evil.txt", opts).unwrap();
            zw.write_all(b"pwned").unwrap();
            zw.finish().unwrap();
        }

        let err = fs.decompress_file("/", "evil.zip").unwrap_err();
        assert_eq!(err.code, FilesystemErrorCode::PathResolution);
        assert!(!tmp.path().parent().unwrap().join("evil.txt").exists());

        // Quota exceeded during zip extraction
        let big_zip = tmp.path().join("big.zip");
        {
            let f = File::create(&big_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("payload.bin", opts).unwrap();
            zw.write_all(&vec![b'A'; 4096]).unwrap();
            zw.finish().unwrap();
        }
        fs.set_disk_limit(500);
        let qerr = fs.decompress_file("/", "big.zip").unwrap_err();
        assert_eq!(qerr.code, FilesystemErrorCode::DiskSpace);
        assert!(!tmp.path().join("payload.bin").exists());
    }

    #[cfg(unix)]
    #[test]
    fn decompress_zip_preserves_internal_symlinks_permissions_and_timestamps() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        let ts_secs = |y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32| -> SystemTime {
            let naive = chrono::NaiveDate::from_ymd_opt(y, m, d)
                .unwrap()
                .and_hms_opt(hh, mm, ss)
                .unwrap();
            UNIX_EPOCH + Duration::from_secs(naive.and_utc().timestamp() as u64)
        };

        let zip_path = tmp.path().join("meta.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);

            let dir_dt = zip::DateTime::from_date_and_time(2024, 3, 15, 10, 20, 30).unwrap();
            zw.add_directory(
                "sub/",
                zip::write::SimpleFileOptions::default()
                    .unix_permissions(0o750)
                    .last_modified_time(dir_dt),
            )
            .unwrap();

            let ro_dt = zip::DateTime::from_date_and_time(2024, 3, 15, 10, 20, 32).unwrap();
            zw.add_directory(
                "ro_dir/",
                zip::write::SimpleFileOptions::default()
                    .unix_permissions(0o555)
                    .last_modified_time(ro_dt),
            )
            .unwrap();

            let inner_dt = zip::DateTime::from_date_and_time(2024, 3, 15, 10, 20, 34).unwrap();
            zw.start_file(
                "ro_dir/inner.txt",
                zip::write::SimpleFileOptions::default()
                    .unix_permissions(0o640)
                    .last_modified_time(inner_dt),
            )
            .unwrap();
            zw.write_all(b"inside-ro").unwrap();

            let script_dt = zip::DateTime::from_date_and_time(2024, 3, 15, 10, 20, 36).unwrap();
            zw.start_file(
                "sub/run.sh",
                zip::write::SimpleFileOptions::default()
                    .unix_permissions(0o104755)
                    .last_modified_time(script_dt),
            )
            .unwrap();
            zw.write_all(b"#!/bin/sh\n").unwrap();

            let link_dt = zip::DateTime::from_date_and_time(2024, 3, 15, 10, 20, 38).unwrap();
            zw.add_symlink(
                "sub/link.sh",
                "run.sh",
                zip::write::SimpleFileOptions::default().last_modified_time(link_dt),
            )
            .unwrap();

            zw.add_symlink(
                "sub/up_link.txt",
                "../ro_dir/inner.txt",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();

            zw.finish().unwrap();
        }

        fs.decompress_file("/", "meta.zip").unwrap();

        let sub_meta = fs::symlink_metadata(tmp.path().join("sub")).unwrap();
        assert!(sub_meta.is_dir());
        assert_eq!(sub_meta.permissions().mode() & 0o7777, 0o750);
        assert_eq!(sub_meta.modified().unwrap(), ts_secs(2024, 3, 15, 10, 20, 30));

        let ro_meta = fs::symlink_metadata(tmp.path().join("ro_dir")).unwrap();
        assert!(ro_meta.is_dir());
        assert_eq!(ro_meta.permissions().mode() & 0o7777, 0o555);
        assert_eq!(ro_meta.modified().unwrap(), ts_secs(2024, 3, 15, 10, 20, 32));

        let inner_meta = fs::symlink_metadata(tmp.path().join("ro_dir/inner.txt")).unwrap();
        assert_eq!(inner_meta.permissions().mode() & 0o7777, 0o640);
        assert_eq!(inner_meta.modified().unwrap(), ts_secs(2024, 3, 15, 10, 20, 34));
        assert_eq!(fs::read(tmp.path().join("ro_dir/inner.txt")).unwrap(), b"inside-ro");

        let script_meta = fs::symlink_metadata(tmp.path().join("sub/run.sh")).unwrap();
        // Setuid bit (0o4000) must be stripped while preserving 0o755.
        assert_eq!(script_meta.permissions().mode() & 0o7777, 0o755);
        assert_eq!(script_meta.modified().unwrap(), ts_secs(2024, 3, 15, 10, 20, 36));

        let link_meta = fs::symlink_metadata(tmp.path().join("sub/link.sh")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(fs::read_link(tmp.path().join("sub/link.sh")).unwrap(), Path::new("run.sh"));
        assert_eq!(link_meta.modified().unwrap(), ts_secs(2024, 3, 15, 10, 20, 38));

        let up_meta = fs::symlink_metadata(tmp.path().join("sub/up_link.txt")).unwrap();
        assert!(up_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(tmp.path().join("sub/up_link.txt")).unwrap(),
            Path::new("../ro_dir/inner.txt")
        );

        // Restore writable mode so TempDir cleanup succeeds for non-root users.
        fs.chmod_file_nofollow("ro_dir", 0o755).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn decompress_zip_blocks_escaping_symlinks_and_respects_denylist() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["blocked.txt".into(), "protected/".into()]).unwrap();

        let escape_zip = tmp.path().join("escape.zip");
        {
            let f = File::create(&escape_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.add_symlink(
                "sub/escape",
                "../../outside.txt",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            fs.decompress_file("/", "escape.zip").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert!(fs::symlink_metadata(tmp.path().join("sub/escape")).is_err());

        let abs_zip = tmp.path().join("abs.zip");
        {
            let f = File::create(&abs_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.add_symlink(
                "abs",
                "/etc/passwd",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(
            fs.decompress_file("/", "abs.zip").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert!(fs::symlink_metadata(tmp.path().join("abs")).is_err());

        let deny_zip = tmp.path().join("deny.zip");
        {
            let f = File::create(&deny_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.add_directory("protected", opts).unwrap();
            zw.start_file("protected/secret.txt", opts).unwrap();
            zw.write_all(b"secret").unwrap();
            zw.start_file("blocked.txt", opts).unwrap();
            zw.write_all(b"blocked").unwrap();
            zw.start_file("ok.txt", opts).unwrap();
            zw.write_all(b"allowed").unwrap();
            zw.finish().unwrap();
        }
        fs.decompress_file("/", "deny.zip").unwrap();
        assert_eq!(fs::read(tmp.path().join("ok.txt")).unwrap(), b"allowed");
        assert!(fs::symlink_metadata(tmp.path().join("blocked.txt")).is_err());
        assert!(fs::symlink_metadata(tmp.path().join("protected")).is_err());
    }

    #[test]
    fn validate_ignore_enforces_limits() {
        assert!(validate_ignore("*.log\n!keep.log\n").is_ok());
        let too_big = "a\n".repeat(MAX_IGNORE_LENGTH);
        assert!(validate_ignore(&too_big).is_err());

        let too_many_patterns = "file\n".repeat(MAX_IGNORE_PATTERNS + 1);
        assert!(validate_ignore(&too_many_patterns).is_err());

        let too_many_wildcards = "*".repeat(MAX_IGNORE_PATTERN_WILDCARDS + 1);
        assert!(validate_ignore(&too_many_wildcards).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sftp_pinned_dirfd_survives_parent_replacement() {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;

        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();

        let root = TempDir::new().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("sub/inside.txt"), b"inside").unwrap();

        let fs = Filesystem::new(root.path(), 0, &[]).unwrap();
        let (pinned_dirfd, leaf) =
            unix_ufs::open_parent_dirfd(fs.canonical_root(), Path::new("sub/inside.txt"), "/sub/inside.txt")
                .unwrap();

        // Replace `sub` with a symlink pointing outside server root after pinning `dirfd`.
        std::fs::rename(root.path().join("sub"), root.path().join("sub_old")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();

        // Pinned dirfd continues to operate on the original directory inode.
        let st = unix_ufs::lstat_at(pinned_dirfd.as_raw_fd(), &leaf, "/sub/inside.txt").unwrap();
        assert_eq!(st.st_size, 6);
        let secret_cstr = CString::new("secret.txt").unwrap();
        let missing = unix_ufs::lstat_at(pinned_dirfd.as_raw_fd(), &secret_cstr, "/sub/secret.txt")
            .unwrap_err();
        assert_eq!(missing.code, FilesystemErrorCode::NotExist);

        // New pinned lookups reject the replaced symlink parent.
        assert_eq!(
            fs.sftp_lstat_pinned("/sub/secret.txt").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(
            fs.sftp_stat_pinned("/sub/secret.txt").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(
            fs.sftp_read_dir_pinned("/sub").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sftp_pinned_walk_allows_nested_dir_links_and_blocks_escapes_and_denylist() {
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();

        let root = TempDir::new().unwrap();
        std::fs::create_dir_all(root.path().join("sub/nested")).unwrap();
        std::fs::create_dir_all(root.path().join("protected")).unwrap();
        std::fs::write(root.path().join("sub/inside.txt"), b"hello").unwrap();
        std::fs::write(root.path().join("sub/nested/deep.txt"), b"deep").unwrap();
        std::fs::write(root.path().join("sub/nested/deep.secret"), b"secret").unwrap();
        std::fs::write(root.path().join("protected/x.txt"), b"denied").unwrap();

        std::os::unix::fs::symlink("sub", root.path().join("dir_link")).unwrap();
        std::os::unix::fs::symlink("nested", root.path().join("sub/nested_link")).unwrap();
        std::os::unix::fs::symlink("inside.txt", root.path().join("sub/file_link")).unwrap();
        std::os::unix::fs::symlink("protected", root.path().join("prot_link")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub/out_link")).unwrap();

        let fs = Filesystem::new(root.path(), 0, &["*.secret".into(), "protected/".into()]).unwrap();

        // Positive nested directory link lookups.
        let st_inside = fs.sftp_stat_pinned("/dir_link/inside.txt").unwrap();
        assert_eq!(st_inside.0, "/sub/inside.txt");
        assert_eq!(st_inside.1.size, 5);
        assert_eq!(fs.sftp_lstat_pinned("/dir_link/inside.txt").unwrap().size, 5);

        let lst_nested = fs.sftp_lstat_pinned("/dir_link/nested_link/deep.txt").unwrap();
        assert_eq!(lst_nested.size, 4);
        let st_nested = fs.sftp_stat_pinned("/dir_link/nested_link/deep.txt").unwrap();
        assert_eq!(st_nested.0, "/sub/nested/deep.txt");
        assert_eq!(st_nested.1.size, 4);

        let lst_file_link = fs.sftp_lstat_pinned("/dir_link/file_link").unwrap();
        assert_eq!(lst_file_link.mode & libc::S_IFMT, libc::S_IFLNK);
        let st_file_link = fs.sftp_stat_pinned("/dir_link/file_link").unwrap();
        assert_eq!(st_file_link.0, "/sub/inside.txt");
        assert_eq!(st_file_link.1.size, 5);

        let (resolved_dir, entries) = fs.sftp_read_dir_pinned("/dir_link/nested_link").unwrap();
        assert_eq!(resolved_dir, "/sub/nested");
        let names: Vec<_> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"deep.txt"));
        assert!(!names.contains(&"deep.secret"));

        // Blocked denylist and escaping targets through directory links.
        assert_eq!(
            fs.sftp_stat_pinned("/dir_link/nested_link/deep.secret").unwrap_err().code,
            FilesystemErrorCode::DenylistFile
        );
        assert_eq!(
            fs.sftp_lstat_pinned("/dir_link/nested_link/deep.secret").unwrap_err().code,
            FilesystemErrorCode::DenylistFile
        );
        assert_eq!(
            fs.sftp_stat_pinned("/prot_link/x.txt").unwrap_err().code,
            FilesystemErrorCode::DenylistFile
        );
        assert_eq!(
            fs.sftp_lstat_pinned("/prot_link/x.txt").unwrap_err().code,
            FilesystemErrorCode::DenylistFile
        );
        assert_eq!(
            fs.sftp_read_dir_pinned("/prot_link").unwrap_err().code,
            FilesystemErrorCode::DenylistFile
        );
        assert_eq!(
            fs.sftp_stat_pinned("/dir_link/out_link/secret.txt").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(
            fs.sftp_lstat_pinned("/dir_link/out_link/secret.txt").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert_eq!(
            fs.sftp_read_dir_pinned("/dir_link/out_link").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
    }

    fn test_crc32(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    fn push_rar4_block(out: &mut Vec<u8>, head_type: u8, flags: u16, body: &[u8]) {
        let header_size = (7 + body.len()) as u16;
        let start = out.len();
        out.extend_from_slice(&[0u8; 2]); // CRC placeholder
        out.push(head_type);
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(body);
        let crc = (test_crc32(&out[start + 2..]) & 0xffff) as u16;
        out[start..start + 2].copy_from_slice(&crc.to_le_bytes());
    }

    fn build_test_rar4(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"Rar!\x1a\x07\x00");
        push_rar4_block(&mut out, 0x73, 0, &[0u8; 6]);
        for &(name, attr, data) in entries {
            let mut body = Vec::with_capacity(25 + name.len());
            let sz = data.len() as u32;
            body.extend_from_slice(&sz.to_le_bytes());
            body.extend_from_slice(&sz.to_le_bytes());
            body.push(3); // HostOs::Unix
            body.extend_from_slice(&test_crc32(data).to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes()); // mtime
            body.push(29); // unpack_version
            body.push(0x30); // Method::Store
            body.extend_from_slice(&(name.len() as u16).to_le_bytes());
            body.extend_from_slice(&attr.to_le_bytes());
            body.extend_from_slice(name.as_bytes());
            push_rar4_block(&mut out, 0x74, 0x8000, &body);
            out.extend_from_slice(data);
        }
        push_rar4_block(&mut out, 0x7b, 0, &[]);
        out
    }

    #[test]
    fn decompress_rar_positive() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        let rar_bytes = build_test_rar4(&[
            ("sub", 0o040755, b""),
            ("sub/hello.txt", 0o100644, b"rar-payload"),
            ("sub/link.txt", 0o120777, b"hello.txt"),
        ]);
        fs.write_file("test.rar", &rar_bytes).unwrap();
        fs.decompress_file("/", "test.rar").unwrap();
        assert_eq!(fs.read_file("sub/hello.txt").unwrap(), b"rar-payload");
        #[cfg(unix)]
        assert!(fs.lstat_file("sub/link.txt").unwrap().is_symlink);
        #[cfg(not(unix))]
        match fs.lstat_file("sub/link.txt") {
            Ok(stat) => assert!(stat.is_symlink),
            Err(err) => assert_eq!(err.code, FilesystemErrorCode::NotExist),
        }

        // Self-contained synthetic RAR4 archive covering root file, nested dir/file, symlink, and empty dir.
        let synthetic_rar = build_test_rar4(&[
            ("test.txt", 0o100644, b"synthetic-rar-root-1"),
            ("testdir", 0o040755, b""),
            ("testdir/test.txt", 0o100644, b"synthetic-rar-nested"),
            ("testlink", 0o120777, b"test.txt"),
            ("testemptydir", 0o040755, b""),
        ]);
        fs.create_directory("synthetic_out", "/").unwrap();
        fs.write_file("synthetic_out/synthetic.rar", &synthetic_rar).unwrap();
        fs.decompress_file("synthetic_out", "synthetic.rar").unwrap();
        assert_eq!(
            fs.read_file("synthetic_out/test.txt").unwrap(),
            b"synthetic-rar-root-1"
        );
        assert_eq!(
            fs.read_file("synthetic_out/testdir/test.txt").unwrap(),
            b"synthetic-rar-nested"
        );
        #[cfg(unix)]
        assert!(fs.lstat_file("synthetic_out/testlink").unwrap().is_symlink);
        #[cfg(not(unix))]
        match fs.lstat_file("synthetic_out/testlink") {
            Ok(stat) => assert!(stat.is_symlink),
            Err(err) => assert_eq!(err.code, FilesystemErrorCode::NotExist),
        }
        assert!(fs.lstat_file("synthetic_out/testemptydir").is_ok());
        assert!(tmp.path().join("synthetic_out/testemptydir").is_dir());
    }

    #[test]
    fn decompress_7z_positive() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        let mut writer = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_directory("empty_dir"),
                None::<std::io::Cursor<&[u8]>>,
            )
            .unwrap();
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("sub/hello.txt"),
                Some(&b"sevenz-payload"[..]),
            )
            .unwrap();
        let bytes = writer.finish().unwrap().into_inner();

        fs.write_file("archive.7z", &bytes).unwrap();
        fs.decompress_file("/", "archive.7z").unwrap();
        assert_eq!(fs.read_file("sub/hello.txt").unwrap(), b"sevenz-payload");
        assert!(fs.lstat_file("empty_dir").is_ok());
    }

    #[test]
    fn decompress_tar_lz4_and_tar_br_positive() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &[]).unwrap();

        let mut tar = TarBuilder::new(Vec::new());
        let mut header = TarHeader::new_gnu();
        header.set_size(7);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "sub/file.txt", &b"payload"[..])
            .unwrap();
        let raw_tar = tar.into_inner().unwrap();

        let mut lz4_enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
        lz4_enc.write_all(&raw_tar).unwrap();
        let lz4_bytes = lz4_enc.finish().unwrap();

        let mut br_bytes = Vec::new();
        {
            let mut br_enc = brotli::CompressorWriter::new(&mut br_bytes, 4096, 1, 22);
            br_enc.write_all(&raw_tar).unwrap();
        }

        for (archive_name, bytes) in [
            ("archive.tar.lz4", lz4_bytes.as_slice()),
            ("archive.tlz4", lz4_bytes.as_slice()),
            ("noext_lz4", lz4_bytes.as_slice()),
            ("archive.tar.br", br_bytes.as_slice()),
            ("archive.tbr", br_bytes.as_slice()),
        ] {
            fs.create_directory("out", "/").unwrap();
            fs.write_file(&format!("out/{archive_name}"), bytes).unwrap();
            fs.decompress_file("out", archive_name).unwrap();
            assert_eq!(fs.read_file("out/sub/file.txt").unwrap(), b"payload");
            fs.delete("out").unwrap();
        }
    }

    #[test]
    fn decompress_rar_rejects_traversal_unsafe_links_denylist_and_quota() {
        // Traversal
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["denied.txt".into()]).unwrap();
        let evil_rar = build_test_rar4(&[("../evil.txt", 0o100644, b"pwn")]);
        fs.write_file("evil.rar", &evil_rar).unwrap();
        assert_eq!(
            fs.decompress_file("/", "evil.rar").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert!(!tmp.path().parent().unwrap().join("evil.txt").exists());

        // Unsafe symlink
        let link_rar = build_test_rar4(&[("badlink", 0o120777, b"../outside")]);
        fs.write_file("link.rar", &link_rar).unwrap();
        assert_eq!(
            fs.decompress_file("/", "link.rar").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert!(fs.lstat_file("badlink").is_err());

        // Denylist skips denied.txt while extracting allowed.txt
        let deny_rar = build_test_rar4(&[
            ("denied.txt", 0o100644, b"secret"),
            ("allowed.txt", 0o100644, b"ok"),
        ]);
        fs.write_file("deny.rar", &deny_rar).unwrap();
        fs.decompress_file("/", "deny.rar").unwrap();
        assert_eq!(fs.read_file("allowed.txt").unwrap(), b"ok");
        assert!(fs.lstat_file("denied.txt").is_err());

        // Quota exceeded
        let tmp_q = TempDir::new().unwrap();
        let fs_q = Filesystem::new(tmp_q.path(), 0, &[]).unwrap();
        let big_rar = build_test_rar4(&[("big.bin", 0o100644, &vec![b'A'; 4096])]);
        fs_q.write_file("big.rar", &big_rar).unwrap();
        fs_q.set_disk_limit(500);
        assert_eq!(
            fs_q.decompress_file("/", "big.rar").unwrap_err().code,
            FilesystemErrorCode::DiskSpace
        );
        assert!(fs_q.lstat_file("big.bin").is_err());

        // Corrupt RAR
        fs.write_file("corrupt.rar", b"Rar!\x1a\x07\x00corrupt").unwrap();
        assert!(fs.decompress_file("/", "corrupt.rar").is_err());
    }

    #[test]
    fn decompress_7z_rejects_traversal_unsafe_links_denylist_and_quota() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["denied.txt".into()]).unwrap();

        // Traversal
        let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("../evil.txt"),
            Some(&b"pwn"[..]),
        )
        .unwrap();
        fs.write_file("evil.7z", &w.finish().unwrap().into_inner())
            .unwrap();
        assert_eq!(
            fs.decompress_file("/", "evil.7z").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert!(!tmp.path().parent().unwrap().join("evil.txt").exists());

        // Unsafe symlink
        let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        let mut link_entry = sevenz_rust2::ArchiveEntry::new_file("badlink");
        link_entry.has_windows_attributes = true;
        link_entry.windows_attributes = 0x8000 | (0o120777 << 16);
        w.push_archive_entry(link_entry, Some(&b"../outside"[..]))
            .unwrap();
        fs.write_file("link.7z", &w.finish().unwrap().into_inner())
            .unwrap();
        assert_eq!(
            fs.decompress_file("/", "link.7z").unwrap_err().code,
            FilesystemErrorCode::PathResolution
        );
        assert!(fs.lstat_file("badlink").is_err());

        // Denylist
        let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("denied.txt"),
            Some(&b"secret"[..]),
        )
        .unwrap();
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("allowed.txt"),
            Some(&b"ok"[..]),
        )
        .unwrap();
        fs.write_file("deny.7z", &w.finish().unwrap().into_inner())
            .unwrap();
        fs.decompress_file("/", "deny.7z").unwrap();
        assert_eq!(fs.read_file("allowed.txt").unwrap(), b"ok");
        assert!(fs.lstat_file("denied.txt").is_err());

        // Quota exceeded
        let tmp_q = TempDir::new().unwrap();
        let fs_q = Filesystem::new(tmp_q.path(), 0, &[]).unwrap();
        let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("big.bin"),
            Some(&vec![b'B'; 4096][..]),
        )
        .unwrap();
        fs_q.write_file("big.7z", &w.finish().unwrap().into_inner())
            .unwrap();
        fs_q.set_disk_limit(500);
        assert_eq!(
            fs_q.decompress_file("/", "big.7z").unwrap_err().code,
            FilesystemErrorCode::DiskSpace
        );
        assert!(fs_q.lstat_file("big.bin").is_err());
    }

    #[test]
    fn decompress_tar_lz4_and_tar_br_reject_traversal_unsafe_links_denylist_and_quota() {
        let tmp = TempDir::new().unwrap();
        let fs = Filesystem::new(tmp.path(), 0, &["denied.txt".into()]).unwrap();

        let make_tar_bytes = |build: &dyn Fn(&mut TarBuilder<Vec<u8>>)| -> Vec<u8> {
            let mut tar = TarBuilder::new(Vec::new());
            build(&mut tar);
            tar.into_inner().unwrap()
        };

        let evil_tar = {
            let mut hdr = TarHeader::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_size(3);
            hdr.set_mode(0o644);
            hdr.as_mut_bytes()[..11].copy_from_slice(b"../evil.txt");
            hdr.set_cksum();
            let mut out = Vec::with_capacity(2048);
            out.extend_from_slice(hdr.as_bytes());
            let mut data = [0u8; 512];
            data[..3].copy_from_slice(b"pwn");
            out.extend_from_slice(&data);
            out.extend_from_slice(&[0u8; 1024]);
            out
        };
        let link_tar = make_tar_bytes(&|tar| {
            let mut hdr = TarHeader::new_gnu();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            tar.append_link(&mut hdr, "badlink", "../outside").unwrap();
        });
        let deny_tar = make_tar_bytes(&|tar| {
            for (name, body) in [("denied.txt", b"secret".as_slice()), ("allowed.txt", b"ok".as_slice())] {
                let mut hdr = TarHeader::new_gnu();
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tar.append_data(&mut hdr, name, body).unwrap();
            }
        });
        let big_tar = make_tar_bytes(&|tar| {
            let body = vec![b'C'; 4096];
            let mut hdr = TarHeader::new_gnu();
            hdr.set_size(body.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "big.bin", body.as_slice()).unwrap();
        });

        let encode_lz4 = |raw: &[u8]| -> Vec<u8> {
            let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
            enc.write_all(raw).unwrap();
            enc.finish().unwrap()
        };
        let encode_br = |raw: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 1, 22);
            enc.write_all(raw).unwrap();
            drop(enc);
            out
        };

        for (ext, evil, link, deny, big) in [
            (
                "tar.lz4",
                encode_lz4(&evil_tar),
                encode_lz4(&link_tar),
                encode_lz4(&deny_tar),
                encode_lz4(&big_tar),
            ),
            (
                "tar.br",
                encode_br(&evil_tar),
                encode_br(&link_tar),
                encode_br(&deny_tar),
                encode_br(&big_tar),
            ),
        ] {
            let evil_name = format!("evil.{ext}");
            fs.write_file(&evil_name, &evil).unwrap();
            assert_eq!(
                fs.decompress_file("/", &evil_name).unwrap_err().code,
                FilesystemErrorCode::PathResolution
            );
            assert!(!tmp.path().parent().unwrap().join("evil.txt").exists());

            let link_name = format!("link.{ext}");
            fs.write_file(&link_name, &link).unwrap();
            assert_eq!(
                fs.decompress_file("/", &link_name).unwrap_err().code,
                FilesystemErrorCode::PathResolution
            );
            assert!(fs.lstat_file("badlink").is_err());

            let deny_name = format!("deny.{ext}");
            fs.write_file(&deny_name, &deny).unwrap();
            fs.decompress_file("/", &deny_name).unwrap();
            assert_eq!(fs.read_file("allowed.txt").unwrap(), b"ok");
            assert!(fs.lstat_file("denied.txt").is_err());
            fs.delete("allowed.txt").unwrap();

            let tmp_q = TempDir::new().unwrap();
            let fs_q = Filesystem::new(tmp_q.path(), 0, &[]).unwrap();
            let big_name = format!("big.{ext}");
            fs_q.write_file(&big_name, &big).unwrap();
            fs_q.set_disk_limit(500);
            assert_eq!(
                fs_q.decompress_file("/", &big_name).unwrap_err().code,
                FilesystemErrorCode::DiskSpace
            );
            assert!(fs_q.lstat_file("big.bin").is_err());
        }
    }
}
