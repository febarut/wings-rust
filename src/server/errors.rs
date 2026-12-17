//! Server and filesystem error types matching Pterodactyl Wings.

use std::fmt;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("server is running")]
    IsRunning,

    #[error("server is currently in a suspended state")]
    Suspended,

    #[error("server is currently installing")]
    IsInstalling,

    #[error("server is currently being transferred")]
    IsTransferring,

    #[error("server is currently being restored")]
    IsRestoring,

    #[error("server has crashed too soon after the last detected crash")]
    CrashTooFrequent,

    #[error("server does not exist on remote system")]
    DoesNotExist,

    #[error("could not acquire lock on power action within timeout")]
    PowerLockTimeout,

    #[error("failed to acquire exclusive lock for power actions")]
    PowerLockBusy,

    #[error("server power lock has been destroyed")]
    LockerDestroyed,

    #[error("invalid power action: {0}")]
    InvalidPowerAction(String),

    #[error("invalid server uuid: {0}")]
    InvalidUuid(String),

    #[error("filesystem error: {0}")]
    Filesystem(#[from] FilesystemError),

    #[error("panel communication error: {0}")]
    Panel(String),

    #[error("environment error: {0}")]
    Environment(String),

    #[error("server error: {0}")]
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemErrorCode {
    IsDirectory,
    DiskSpace,
    UnknownArchive,
    PathResolution,
    DenylistFile,
    NotExist,
    Unknown,
}

impl FilesystemErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IsDirectory => "E_ISDIR",
            Self::DiskSpace => "E_NODISK",
            Self::UnknownArchive => "E_UNKNFMT",
            Self::PathResolution => "E_BADPATH",
            Self::DenylistFile => "E_DENYLIST",
            Self::NotExist => "E_NOTEXIST",
            Self::Unknown => "E_UNKNOWN",
        }
    }
}

impl fmt::Display for FilesystemErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error)]
pub struct FilesystemError {
    pub code: FilesystemErrorCode,
    pub path: String,
    pub resolved: String,
    pub detail: Option<String>,
}

impl FilesystemError {
    pub fn new(code: FilesystemErrorCode) -> Self {
        Self {
            code,
            path: String::new(),
            resolved: String::new(),
            detail: None,
        }
    }

    pub fn is_directory(resolved: impl Into<String>) -> Self {
        Self {
            code: FilesystemErrorCode::IsDirectory,
            path: String::new(),
            resolved: resolved.into(),
            detail: None,
        }
    }

    pub fn disk_space() -> Self {
        Self::new(FilesystemErrorCode::DiskSpace)
    }

    pub fn unknown_archive() -> Self {
        Self::new(FilesystemErrorCode::UnknownArchive)
    }

    pub fn bad_path_resolution(path: impl Into<String>, resolved: impl Into<String>) -> Self {
        Self {
            code: FilesystemErrorCode::PathResolution,
            path: path.into(),
            resolved: resolved.into(),
            detail: None,
        }
    }

    pub fn denylist(path: impl Into<String>, resolved: impl Into<String>) -> Self {
        Self {
            code: FilesystemErrorCode::DenylistFile,
            path: path.into(),
            resolved: resolved.into(),
            detail: None,
        }
    }

    pub fn not_exist(path: impl Into<String>) -> Self {
        Self {
            code: FilesystemErrorCode::NotExist,
            path: path.into(),
            resolved: String::new(),
            detail: None,
        }
    }

    pub fn unknown(detail: impl Into<String>) -> Self {
        Self {
            code: FilesystemErrorCode::Unknown,
            path: String::new(),
            resolved: String::new(),
            detail: Some(detail.into()),
        }
    }

    pub fn io(err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::NotFound {
            Self {
                code: FilesystemErrorCode::NotExist,
                path: String::new(),
                resolved: String::new(),
                detail: Some(err.to_string()),
            }
        } else {
            Self::unknown(err.to_string())
        }
    }
}

impl fmt::Display for FilesystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            FilesystemErrorCode::IsDirectory => {
                write!(f, "filesystem: cannot perform action: [{}] is a directory", self.resolved)
            }
            FilesystemErrorCode::DiskSpace => write!(f, "filesystem: not enough disk space"),
            FilesystemErrorCode::UnknownArchive => write!(f, "filesystem: unknown archive format"),
            FilesystemErrorCode::DenylistFile => {
                let r = if self.resolved.is_empty() { "<empty>" } else { &self.resolved };
                write!(f, "filesystem: file access prohibited: [{r}] is on the denylist")
            }
            FilesystemErrorCode::PathResolution => {
                let r = if self.resolved.is_empty() { "<empty>" } else { &self.resolved };
                write!(
                    f,
                    "filesystem: server path [{}] resolves to a location outside the server root: {r}",
                    self.path
                )
            }
            FilesystemErrorCode::NotExist => write!(f, "filesystem: does not exist"),
            FilesystemErrorCode::Unknown => {
                let d = self.detail.as_deref().unwrap_or("unknown error");
                write!(f, "filesystem: an error occurred: {d}")
            }
        }
    }
}

impl From<std::io::Error> for FilesystemError {
    fn from(err: std::io::Error) -> Self {
        Self::io(err)
    }
}
