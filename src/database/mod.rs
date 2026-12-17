//! Local SQLite persistence for activity logs and daemon state.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::system::WingsError;

/// Maximum number of unsent activity rows kept per server.
pub const MAX_STORED_ACTIVITY_PER_SERVER: i64 = 10_000;

/// Maximum total number of unsent activity rows kept across all servers.
pub const MAX_STORED_ACTIVITY_GLOBAL: i64 = 100_000;

/// Returns whether `ip` is a valid IPv4 or IPv6 address string (matching Go `net.ParseIP != nil`).
pub fn is_valid_ip(ip: &str) -> bool {
    ip.trim().parse::<IpAddr>().is_ok()
}

/// Activity log event persisted locally before batched delivery to the Panel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Activity {
    #[serde(skip_serializing, default)]
    pub id: i64,
    pub user: Option<String>,
    pub server: String,
    pub event: String,
    pub metadata: Value,
    pub ip: String,
    pub timestamp: DateTime<Utc>,
}

/// Input payload for inserting a new activity log entry.
#[derive(Debug, Clone)]
pub struct NewActivity {
    pub user: Option<String>,
    pub server: String,
    pub event: String,
    pub metadata: Value,
    pub ip: String,
    pub timestamp: Option<DateTime<Utc>>,
}

impl NewActivity {
    pub fn new(server: impl Into<String>, event: impl Into<String>) -> Self {
        Self {
            user: None,
            server: server.into(),
            event: event.into(),
            metadata: Value::Object(serde_json::Map::new()),
            ip: String::new(),
            timestamp: None,
        }
    }

    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user.filter(|u| !u.is_empty());
        self
    }

    pub fn with_ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = normalize_ip(&ip.into());
        self
    }

    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = if metadata.is_null() {
            Value::Object(serde_json::Map::new())
        } else {
            metadata
        };
        self
    }
}

fn normalize_ip(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    trimmed.to_string()
}

fn serialize_metadata(metadata: &Value) -> Result<String, WingsError> {
    if metadata.is_null() {
        return Ok("{}".to_string());
    }
    serde_json::to_string(metadata)
        .map_err(|e| WingsError::Database(format!("failed to serialize metadata: {e}")))
}

fn map_activity_rows(
    mut stmt: rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
) -> Result<Vec<Activity>, WingsError> {
    let rows = stmt
        .query_map(params, |row| {
            let id: i64 = row.get(0)?;
            let user: Option<String> = row.get(1)?;
            let server: String = row.get(2)?;
            let event: String = row.get(3)?;
            let meta_str: String = row.get(4)?;
            let ip: String = row.get(5)?;
            let ts_str: String = row.get(6)?;
            Ok((id, user, server, event, meta_str, ip, ts_str))
        })
        .map_err(|e| WingsError::Database(format!("failed to map activities: {e}")))?;

    let mut out = Vec::new();
    for row in rows {
        let (id, user, server, event, meta_str, ip, ts_str) =
            row.map_err(|e| WingsError::Database(format!("row read error: {e}")))?;
        let metadata: Value = serde_json::from_str(&meta_str)
            .ok()
            .filter(|v: &Value| !v.is_null())
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        let timestamp = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        out.push(Activity {
            id,
            user,
            server,
            event,
            metadata,
            ip,
            timestamp,
        });
    }
    Ok(out)
}

/// Thread-safe SQLite database handle for Wings.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    /// Open (or create) the SQLite database at `path` and run schema migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WingsError> {
        let p = path.as_ref();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(p)
            .map_err(|e| WingsError::Database(format!("failed to open sqlite db: {e}")))?;
        Self::init_connection(conn)
    }

    /// Open an in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self, WingsError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| WingsError::Database(format!("failed to open in-memory db: {e}")))?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, WingsError> {
        conn.execute_batch(
            "
            PRAGMA synchronous = OFF;
            PRAGMA journal_mode = MEMORY;
            CREATE TABLE IF NOT EXISTS activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user TEXT,
                server TEXT NOT NULL,
                event TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}',
                ip TEXT NOT NULL DEFAULT '',
                timestamp TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_activities_server ON activities(server);
            CREATE INDEX IF NOT EXISTS idx_activities_event ON activities(event);
            ",
        )
        .map_err(|e| WingsError::Database(format!("failed to migrate database: {e}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Insert a single activity entry and return its row ID.
    pub fn insert_activity(&self, item: &NewActivity) -> Result<i64, WingsError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let ts = item.timestamp.unwrap_or_else(Utc::now).to_rfc3339();
        let meta = serialize_metadata(&item.metadata)?;
        let user = item.user.as_deref().filter(|u| !u.is_empty());
        let ip = normalize_ip(&item.ip);

        conn.execute(
            "INSERT INTO activities (user, server, event, metadata, ip, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![user, item.server, item.event, meta, ip, ts],
        )
        .map_err(|e| WingsError::Database(format!("failed to insert activity: {e}")))?;

        Ok(conn.last_insert_rowid())
    }

    /// Insert multiple activity entries in a single transaction.
    pub fn insert_activities(&self, items: &[NewActivity]) -> Result<(), WingsError> {
        if items.is_empty() {
            return Ok(());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let tx = conn
            .transaction()
            .map_err(|e| WingsError::Database(format!("failed to start transaction: {e}")))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO activities (user, server, event, metadata, ip, timestamp)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|e| WingsError::Database(format!("failed to prepare insert: {e}")))?;

            for item in items {
                let ts = item.timestamp.unwrap_or_else(Utc::now).to_rfc3339();
                let meta = serialize_metadata(&item.metadata)?;
                let user = item.user.as_deref().filter(|u| !u.is_empty());
                let ip = normalize_ip(&item.ip);
                stmt.execute(params![user, item.server, item.event, meta, ip, ts])
                    .map_err(|e| WingsError::Database(format!("failed to insert activity: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| WingsError::Database(format!("failed to commit transaction: {e}")))?;
        Ok(())
    }

    /// Fetch up to `limit` oldest pending activity entries (all event types).
    pub fn fetch_pending_activities(&self, limit: usize) -> Result<Vec<Activity>, WingsError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let stmt = conn
            .prepare(
                "SELECT id, user, server, event, metadata, ip, timestamp
                 FROM activities
                 ORDER BY id ASC
                 LIMIT ?1",
            )
            .map_err(|e| WingsError::Database(format!("failed to query activities: {e}")))?;
        map_activity_rows(stmt, params![limit as i64])
    }

    /// Fetch up to `limit` oldest pending non-SFTP activity entries (`event NOT LIKE 'server:sftp.%'`).
    pub fn fetch_pending_non_sftp_activities(
        &self,
        limit: usize,
    ) -> Result<Vec<Activity>, WingsError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let stmt = conn
            .prepare(
                "SELECT id, user, server, event, metadata, ip, timestamp
                 FROM activities
                 WHERE event NOT LIKE 'server:sftp.%'
                 ORDER BY id ASC
                 LIMIT ?1",
            )
            .map_err(|e| WingsError::Database(format!("failed to query non-sftp activities: {e}")))?;
        map_activity_rows(stmt, params![limit as i64])
    }

    /// Fetch up to `limit` pending SFTP activity entries (`event LIKE 'server:sftp.%'`).
    pub fn fetch_pending_sftp_activities(&self, limit: usize) -> Result<Vec<Activity>, WingsError> {
        self.fetch_pending_sftp_activities_offset(0, limit)
    }

    /// Fetch up to `limit` pending SFTP activity entries starting at `offset`
    /// (matching Go `sftp_cron.go:fetchRecords`).
    pub fn fetch_pending_sftp_activities_offset(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Activity>, WingsError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let stmt = conn
            .prepare(
                "SELECT id, user, server, event, metadata, ip, timestamp
                 FROM activities
                 WHERE event LIKE 'server:sftp.%'
                 ORDER BY event DESC, id ASC
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| WingsError::Database(format!("failed to query sftp activities: {e}")))?;
        map_activity_rows(stmt, params![limit as i64, offset as i64])
    }

    /// Delete activity entries by their row IDs after successful delivery to Panel.
    pub fn delete_activities_by_ids(&self, ids: &[i64]) -> Result<usize, WingsError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let tx = conn
            .transaction()
            .map_err(|e| WingsError::Database(format!("failed to start transaction: {e}")))?;
        let mut deleted = 0usize;
        {
            let mut stmt = tx
                .prepare("DELETE FROM activities WHERE id = ?1")
                .map_err(|e| WingsError::Database(format!("failed to prepare delete: {e}")))?;
            for id in ids {
                deleted += stmt
                    .execute(params![id])
                    .map_err(|e| WingsError::Database(format!("failed to delete activity: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| WingsError::Database(format!("failed to commit delete: {e}")))?;
        Ok(deleted)
    }

    /// Count stored activity entries for a specific server UUID.
    pub fn count_server_activity(&self, server_uuid: &str) -> Result<i64, WingsError> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        conn.query_row(
            "SELECT COUNT(*) FROM activities WHERE server = ?1",
            params![server_uuid],
            |row| row.get(0),
        )
        .map_err(|e| WingsError::Database(format!("failed to count server activity: {e}")))
    }

    /// Remove the oldest activity rows for `server_uuid` if count exceeds `limit`.
    pub fn prune_server_activity(
        &self,
        server_uuid: &str,
        limit: i64,
    ) -> Result<usize, WingsError> {
        if limit < 0 || server_uuid.is_empty() {
            return Ok(0);
        }
        let conn = self
            .conn
            .lock()
            .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM activities WHERE server = ?1",
                params![server_uuid],
                |row| row.get(0),
            )
            .map_err(|e| WingsError::Database(format!("failed to count activity: {e}")))?;

        if count <= limit {
            return Ok(0);
        }
        let excess = count - limit;
        let deleted = conn
            .execute(
                "DELETE FROM activities WHERE id IN (
                    SELECT id FROM activities WHERE server = ?1 ORDER BY id ASC LIMIT ?2
                 )",
                params![server_uuid, excess],
            )
            .map_err(|e| WingsError::Database(format!("failed to prune activity: {e}")))?;
        Ok(deleted)
    }

    /// Enforces per-server (`MAX_STORED_ACTIVITY_PER_SERVER`) and global (`max_total`)
    /// limits on stored activity using water-filling fairness (matching Go
    /// `internal/cron/delivery.go:pruneActivity`), returning total deleted rows.
    pub fn prune_global_activity(&self, max_total: usize) -> Result<usize, WingsError> {
        let max_total_i64 = i64::try_from(max_total).unwrap_or(i64::MAX);
        let max_per_server = MAX_STORED_ACTIVITY_PER_SERVER.min(max_total_i64);
        self.prune_activity_with_limits(max_per_server, max_total_i64)
    }

    /// Water-filling activity pruning with explicit per-server and global limits.
    pub fn prune_activity_with_limits(
        &self,
        max_per_server: i64,
        max_total: i64,
    ) -> Result<usize, WingsError> {
        let counts: Vec<(String, i64)> = {
            let conn = self
                .conn
                .lock()
                .map_err(|e| WingsError::Database(format!("db lock poisoned: {e}")))?;
            let mut stmt = conn
                .prepare("SELECT server, COUNT(*) FROM activities GROUP BY server")
                .map_err(|e| WingsError::Database(format!("failed to group activities: {e}")))?;
            let rows = stmt
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))
                .map_err(|e| WingsError::Database(format!("failed to scan server counts: {e}")))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| WingsError::Database(format!("row error: {e}")))?);
            }
            out
        };

        if counts.is_empty() {
            return Ok(0);
        }

        let mut targets: Vec<i64> = Vec::with_capacity(counts.len());
        let mut total: i64 = 0;
        for &(_, count) in &counts {
            let t = if max_per_server > 0 && count > max_per_server {
                max_per_server
            } else {
                count
            };
            targets.push(t);
            total = total.saturating_add(t);
        }

        if max_total >= 0 && total > max_total {
            let mut order: Vec<usize> = (0..targets.len()).collect();
            order.sort_by_key(|&idx| targets[idx]);

            let mut remaining = max_total;
            for (pos, &idx) in order.iter().enumerate() {
                let left = (order.len() - pos) as i64;
                let share = remaining / left;
                if targets[idx] <= share {
                    remaining -= targets[idx];
                    continue;
                }
                let rem = remaining % left;
                for (j_offset, &target_idx) in order[pos..].iter().enumerate() {
                    let mut cap_val = share;
                    if (j_offset as i64) < rem {
                        cap_val += 1;
                    }
                    targets[target_idx] = cap_val;
                }
                break;
            }
        }

        let mut deleted = 0usize;
        for (i, (server, count)) in counts.iter().enumerate() {
            if *count <= targets[i] {
                continue;
            }
            deleted += self.prune_server_activity(server, targets[i])?;
        }
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_fetch_and_delete_activities() {
        let db = Database::open_in_memory().expect("in-memory db");
        let a1 = NewActivity::new("srv-1", "server:power.start")
            .with_user(Some("user-1".to_string()))
            .with_ip("192.168.1.10:54321")
            .with_metadata(serde_json::json!({"command": "start"}));
        let a2 = NewActivity::new("srv-1", "server:console.command")
            .with_user(Some(String::new()))
            .with_ip("10.0.0.1");

        let id1 = db.insert_activity(&a1).expect("insert 1");
        let id2 = db.insert_activity(&a2).expect("insert 2");

        let pending = db.fetch_pending_activities(10).expect("fetch");
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].id, id1);
        assert_eq!(pending[0].ip, "192.168.1.10");
        assert_eq!(pending[0].user.as_deref(), Some("user-1"));
        assert_eq!(pending[1].id, id2);
        assert_eq!(pending[1].user, None);

        let deleted = db.delete_activities_by_ids(&[id1]).expect("delete");
        assert_eq!(deleted, 1);
        assert_eq!(db.count_server_activity("srv-1").expect("count"), 1);
    }

    #[test]
    fn prune_server_activity_removes_oldest() {
        let db = Database::open_in_memory().expect("in-memory db");
        let batch: Vec<NewActivity> = (0..5)
            .map(|i| NewActivity::new("srv-prune", format!("evt-{i}")))
            .collect();
        db.insert_activities(&batch).expect("batch insert");

        let pruned = db.prune_server_activity("srv-prune", 2).expect("prune");
        assert_eq!(pruned, 3);

        let remaining = db.fetch_pending_activities(10).expect("fetch");
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].event, "evt-3");
        assert_eq!(remaining[1].event, "evt-4");
    }

    #[test]
    fn splits_sftp_and_non_sftp_and_normalizes_null_metadata() {
        let db = Database::open_in_memory().expect("in-memory db");
        let raw_null = NewActivity {
            user: Some("u1".into()),
            server: "srv-1".into(),
            event: "server:power.start".into(),
            metadata: Value::Null,
            ip: "127.0.0.1".into(),
            timestamp: None,
        };
        db.insert_activity(&raw_null).expect("insert null meta");
        db.insert_activity(
            &NewActivity::new("srv-1", "server:sftp.write")
                .with_ip("2001:db8::1")
                .with_metadata(serde_json::json!({"files": ["/a.txt"]})),
        )
        .expect("insert sftp");
        db.insert_activity(
            &NewActivity::new("srv-1", "server:sftp.delete")
                .with_ip("2001:db8::1")
                .with_metadata(serde_json::json!({"files": ["/b.txt"]})),
        )
        .expect("insert sftp 2");

        let non_sftp = db.fetch_pending_non_sftp_activities(10).expect("non-sftp");
        assert_eq!(non_sftp.len(), 1);
        assert_eq!(non_sftp[0].event, "server:power.start");
        assert_eq!(non_sftp[0].metadata, serde_json::json!({}));

        let sftp = db.fetch_pending_sftp_activities(10).expect("sftp");
        assert_eq!(sftp.len(), 2);
        assert!(sftp.iter().all(|a| a.event.starts_with("server:sftp.")));

        assert!(is_valid_ip("127.0.0.1"));
        assert!(is_valid_ip("2001:db8::1"));
        assert!(!is_valid_ip(""));
        assert!(!is_valid_ip("not-an-ip"));
    }

    #[test]
    fn water_filling_global_prune_preserves_quiet_servers() {
        let db = Database::open_in_memory().expect("in-memory db");
        // Quiet server has 2 rows; noisy server has 10 rows.
        for i in 0..2 {
            db.insert_activity(&NewActivity::new("quiet", format!("q-{i}")))
                .unwrap();
        }
        for i in 0..10 {
            db.insert_activity(&NewActivity::new("noisy", format!("n-{i}")))
                .unwrap();
        }
        // Global limit = 6 -> quiet keeps 2, noisy trimmed to 4 (6 deleted).
        let deleted = db.prune_global_activity(6).expect("global prune");
        assert_eq!(deleted, 6);
        assert_eq!(db.count_server_activity("quiet").unwrap(), 2);
        assert_eq!(db.count_server_activity("noisy").unwrap(), 4);
    }
}
