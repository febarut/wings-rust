//! SFTP activity event logger with per-minute write deduplication and SQLite persistence.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde_json::json;

use crate::database::{Database, NewActivity};
use crate::server::activity::{ACTIVITY_SFTP_CREATE, ACTIVITY_SFTP_WRITE};

const MAX_DEDUP_ENTRIES: usize = 4096;
/// Maximum in-memory events retained when no database sink is attached (e.g. unit tests).
const MAX_RECORDED_IN_MEMORY: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpFileEvent {
    pub event: String,
    pub entity: String,
    pub target: Option<String>,
    pub user: String,
    pub server: String,
    pub ip: String,
}

pub struct SftpEventLogger {
    user: String,
    server: String,
    ip: String,
    db: Option<Arc<Database>>,
    recent_minute: Mutex<String>,
    recent_writes: Mutex<HashSet<String>>,
    recorded: Mutex<Vec<SftpFileEvent>>,
}

impl SftpEventLogger {
    pub fn new(user: impl Into<String>, server: impl Into<String>, ip: impl Into<String>) -> Self {
        Self::new_with_db(user, server, ip, None)
    }

    pub fn new_with_db(
        user: impl Into<String>,
        server: impl Into<String>,
        ip: impl Into<String>,
        db: Option<Arc<Database>>,
    ) -> Self {
        Self {
            user: user.into(),
            server: server.into(),
            ip: ip.into(),
            db,
            recent_minute: Mutex::new(String::new()),
            recent_writes: Mutex::new(HashSet::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn is_duplicate_write(&self, event: &str, entity: &str, target: Option<&str>) -> bool {
        if target.is_some() || (event != ACTIVITY_SFTP_WRITE && event != ACTIVITY_SFTP_CREATE) {
            return false;
        }
        let minute = Utc::now().format("%Y-%m-%dT%H:%M").to_string();
        let key = format!("{event}\0{entity}");

        let mut min_guard = self.recent_minute.lock().unwrap();
        let mut set_guard = self.recent_writes.lock().unwrap();
        if *min_guard != minute || set_guard.len() >= MAX_DEDUP_ENTRIES {
            set_guard.clear();
            *min_guard = minute;
        }
        !set_guard.insert(key)
    }

    pub fn log(&self, event: &str, entity: &str, target: Option<&str>) {
        if self.is_duplicate_write(event, entity, target) {
            return;
        }
        if let Some(ref db) = self.db {
            let metadata = match target {
                Some(to) => json!({ "files": [{ "from": entity, "to": to }] }),
                None => json!({ "files": [entity] }),
            };
            let activity = NewActivity::new(&self.server, event)
                .with_user(Some(self.user.clone()))
                .with_ip(&self.ip)
                .with_metadata(metadata);
            if let Err(e) = db.insert_activity(&activity) {
                tracing::warn!(error = %e, event = %event, "sftp: failed to record activity event");
            }
            // Do not retain unbounded in-memory history when persisted to SQLite.
            return;
        }
        let mut guard = self.recorded.lock().unwrap();
        if guard.len() >= MAX_RECORDED_IN_MEMORY {
            let drain_count = guard.len() + 1 - MAX_RECORDED_IN_MEMORY;
            guard.drain(..drain_count);
        }
        guard.push(SftpFileEvent {
            event: event.to_string(),
            entity: entity.to_string(),
            target: target.map(str::to_string),
            user: self.user.clone(),
            server: self.server.clone(),
            ip: self.ip.clone(),
        });
    }

    pub fn recorded_events(&self) -> Vec<SftpFileEvent> {
        self.recorded.lock().unwrap().clone()
    }
}
