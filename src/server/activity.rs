//! Server activity logging types and SQLite `NewActivity` builders (matching Go `server/activity.go`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::database::{Database, NewActivity};
use crate::system::WingsError;

pub const ACTIVITY_POWER_PREFIX: &str = "server:power.";
pub const ACTIVITY_POWER_START: &str = "server:power.start";
pub const ACTIVITY_POWER_STOP: &str = "server:power.stop";
pub const ACTIVITY_POWER_RESTART: &str = "server:power.restart";
pub const ACTIVITY_POWER_KILL: &str = "server:power.kill";
pub const ACTIVITY_CONSOLE_COMMAND: &str = "server:console.command";
pub const ACTIVITY_SFTP_WRITE: &str = "server:sftp.write";
pub const ACTIVITY_SFTP_CREATE: &str = "server:sftp.create";
pub const ACTIVITY_SFTP_CREATE_DIRECTORY: &str = "server:sftp.create-directory";
pub const ACTIVITY_SFTP_RENAME: &str = "server:sftp.rename";
pub const ACTIVITY_SFTP_DELETE: &str = "server:sftp.delete";
pub const ACTIVITY_FILE_UPLOADED: &str = "server:file.uploaded";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityRecord {
    pub server: String,
    pub user: String,
    pub ip: String,
    pub event: String,
    pub metadata: Value,
}

impl ActivityRecord {
    /// Convert this record into a database-ready [`NewActivity`] entry.
    pub fn into_new_activity(self) -> NewActivity {
        NewActivity::new(self.server, self.event)
            .with_user(Some(self.user))
            .with_ip(self.ip)
            .with_metadata(self.metadata)
    }

    /// Borrow-based conversion into a database-ready [`NewActivity`] entry.
    pub fn to_new_activity(&self) -> NewActivity {
        NewActivity::new(&self.server, &self.event)
            .with_user(Some(self.user.clone()))
            .with_ip(&self.ip)
            .with_metadata(self.metadata.clone())
    }
}

impl From<ActivityRecord> for NewActivity {
    fn from(record: ActivityRecord) -> Self {
        record.into_new_activity()
    }
}

#[derive(Debug, Clone)]
pub struct RequestActivity {
    pub server: String,
    pub user: String,
    pub ip: String,
}

impl RequestActivity {
    pub fn new(server: impl Into<String>, user: impl Into<String>, ip: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            user: user.into(),
            ip: ip.into(),
        }
    }

    pub fn with_user(&self, user: impl Into<String>) -> Self {
        Self {
            server: self.server.clone(),
            user: user.into(),
            ip: self.ip.clone(),
        }
    }

    pub fn into_record(&self, event: impl Into<String>, metadata: Value) -> ActivityRecord {
        ActivityRecord {
            server: self.server.clone(),
            user: self.user.clone(),
            ip: self.ip.clone(),
            event: event.into(),
            metadata,
        }
    }

    /// Build a [`NewActivity`] directly for the given `event` and `metadata`.
    pub fn to_new_activity(&self, event: impl Into<String>, metadata: Value) -> NewActivity {
        self.into_record(event, metadata).into_new_activity()
    }

    /// Build a `server:power.<action>` activity (e.g. `start`, `stop`, `restart`, `kill`).
    pub fn power_activity(&self, action: &str) -> NewActivity {
        let event = if action.starts_with(ACTIVITY_POWER_PREFIX) {
            action.to_string()
        } else {
            format!("{ACTIVITY_POWER_PREFIX}{action}")
        };
        self.to_new_activity(event, json!({}))
    }

    /// Build a `server:console.command` activity.
    pub fn console_command_activity(&self, command: &str) -> NewActivity {
        self.to_new_activity(ACTIVITY_CONSOLE_COMMAND, json!({ "command": command }))
    }

    /// Build a `server:file.uploaded` activity.
    pub fn file_uploaded_activity(&self, directory: &str, files: Vec<String>) -> NewActivity {
        self.to_new_activity(
            ACTIVITY_FILE_UPLOADED,
            json!({ "directory": directory, "files": files }),
        )
    }

    /// Persist an activity event directly into the SQLite [`Database`].
    pub fn record_to_db(
        &self,
        db: &Database,
        event: impl Into<String>,
        metadata: Value,
    ) -> Result<i64, WingsError> {
        let activity = self.to_new_activity(event, metadata);
        db.insert_activity(&activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_activity_builders_convert_to_db_rows() {
        let db = Database::open_in_memory().expect("db");
        let req = RequestActivity::new("srv-uuid", "usr-uuid", "192.0.2.10:44321");

        let pwr = req.power_activity("start");
        assert_eq!(pwr.event, ACTIVITY_POWER_START);
        assert_eq!(pwr.ip, "192.0.2.10");
        assert_eq!(pwr.user.as_deref(), Some("usr-uuid"));
        db.insert_activity(&pwr).expect("insert power");

        let cmd = req.console_command_activity("say hi");
        assert_eq!(cmd.event, ACTIVITY_CONSOLE_COMMAND);
        assert_eq!(cmd.metadata, json!({ "command": "say hi" }));
        db.insert_activity(&cmd).expect("insert cmd");

        let upl = req.file_uploaded_activity("/plugins", vec!["a.jar".into()]);
        assert_eq!(upl.event, ACTIVITY_FILE_UPLOADED);
        assert_eq!(
            upl.metadata,
            json!({ "directory": "/plugins", "files": ["a.jar"] })
        );
        db.insert_activity(&upl).expect("insert upload");

        let rows = db.fetch_pending_non_sftp_activities(10).expect("fetch");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].event, "server:power.start");
        assert_eq!(rows[1].event, "server:console.command");
        assert_eq!(rows[2].event, "server:file.uploaded");
    }
}
