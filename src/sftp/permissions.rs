//! SFTP permission constants and session context.

use std::path::PathBuf;
use std::sync::Arc;

pub const PERM_FILE_READ: &str = "file.read";
pub const PERM_FILE_READ_CONTENT: &str = "file.read-content";
pub const PERM_FILE_CREATE: &str = "file.create";
pub const PERM_FILE_UPDATE: &str = "file.update";
pub const PERM_FILE_DELETE: &str = "file.delete";

#[derive(Clone)]
pub struct SftpSessionContext {
    pub user_uuid: String,
    pub server_uuid: String,
    pub server_root: PathBuf,
    pub permissions: Vec<String>,
    pub read_only: bool,
    pub protected_state: bool,
    pub protected_check: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub denylist: Vec<String>,
}

impl std::fmt::Debug for SftpSessionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpSessionContext")
            .field("user_uuid", &self.user_uuid)
            .field("server_uuid", &self.server_uuid)
            .field("server_root", &self.server_root)
            .field("permissions", &self.permissions)
            .field("read_only", &self.read_only)
            .field("protected_state", &self.protected_state)
            .field("denylist", &self.denylist)
            .finish()
    }
}

impl SftpSessionContext {
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn is_protected(&self) -> bool {
        self.protected_state || self.protected_check.as_ref().is_some_and(|f| f())
    }

    /// Returns true if the session has the requested permission, respecting read-only
    /// mode and server protected state (suspended/installing/restoring/transferring).
    pub fn can(&self, perm: &str) -> bool {
        if self.is_protected() {
            return false;
        }
        if self.read_only
            && matches!(
                perm,
                PERM_FILE_CREATE | PERM_FILE_UPDATE | PERM_FILE_DELETE
            )
        {
            return false;
        }
        self.permissions.iter().any(|p| p == "*" || p == perm)
    }
}
