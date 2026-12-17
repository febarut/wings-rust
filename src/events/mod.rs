//! Asynchronous event bus for server state, console output, and resource stats.

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// All server event topics matching Pterodactyl Wings `server/events.go`.
pub mod topics {
    pub const DAEMON_MESSAGE: &str = "daemon message";
    pub const INSTALL_OUTPUT: &str = "install output";
    pub const INSTALL_STARTED: &str = "install started";
    pub const INSTALL_COMPLETED: &str = "install completed";
    pub const CONSOLE_OUTPUT: &str = "console output";
    pub const STATUS: &str = "status";
    pub const STATS: &str = "stats";
    pub const BACKUP_RESTORE_COMPLETED: &str = "backup restore completed";
    pub const BACKUP_COMPLETED: &str = "backup completed";
    pub const TRANSFER_LOGS: &str = "transfer logs";
    pub const TRANSFER_STATUS: &str = "transfer status";
    pub const DELETED: &str = "deleted";
}

/// Payload emitted for `backup completed` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCompletedPayload {
    pub uuid: String,
    pub is_successful: bool,
    pub checksum: String,
    pub checksum_type: String,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "args")]
pub enum ServerEvent {
    #[serde(rename = "status")]
    Status(String),
    #[serde(rename = "console output")]
    ConsoleOutput(String),
    #[serde(rename = "stats")]
    Stats(String),
    #[serde(rename = "daemon message")]
    DaemonMessage(String),
    #[serde(rename = "install output")]
    InstallOutput(String),
    #[serde(rename = "install started")]
    InstallStarted(String),
    #[serde(rename = "install completed")]
    InstallCompleted(String),
    #[serde(rename = "backup restore completed")]
    BackupRestoreCompleted(String),
    #[serde(rename = "backup completed")]
    BackupCompleted(BackupCompletedPayload),
    #[serde(rename = "transfer logs")]
    TransferLogs(String),
    #[serde(rename = "transfer status")]
    TransferStatus(String),
    #[serde(rename = "deleted")]
    Deleted(String),
}

impl ServerEvent {
    /// Returns the canonical Pterodactyl Wings topic name for this event.
    pub fn topic(&self) -> &'static str {
        match self {
            Self::Status(_) => topics::STATUS,
            Self::ConsoleOutput(_) => topics::CONSOLE_OUTPUT,
            Self::Stats(_) => topics::STATS,
            Self::DaemonMessage(_) => topics::DAEMON_MESSAGE,
            Self::InstallOutput(_) => topics::INSTALL_OUTPUT,
            Self::InstallStarted(_) => topics::INSTALL_STARTED,
            Self::InstallCompleted(_) => topics::INSTALL_COMPLETED,
            Self::BackupRestoreCompleted(_) => topics::BACKUP_RESTORE_COMPLETED,
            Self::BackupCompleted(_) => topics::BACKUP_COMPLETED,
            Self::TransferLogs(_) => topics::TRANSFER_LOGS,
            Self::TransferStatus(_) => topics::TRANSFER_STATUS,
            Self::Deleted(_) => topics::DELETED,
        }
    }
}

/// Strips any `:namespace` suffix from a topic string (e.g. `"backup completed:1234"` -> `"backup completed"`),
/// matching Go `events.Bus.Publish`.
pub fn normalize_topic(topic: &str) -> &str {
    match topic.split_once(':') {
        Some((prefix, _)) => prefix,
        None => topic,
    }
}

/// Default capacity for the dedicated console [`LogSink`] broadcast channel.
pub const DEFAULT_LOG_SINK_CAPACITY: usize = 2048;

/// Dedicated broadcast sink for high-volume console output so heavy log floods
/// never evict lifecycle events (`Status`, `Deleted`, `BackupCompleted`, `Stats`)
/// from [`EventBus`].
#[derive(Clone)]
pub struct LogSink {
    tx: broadcast::Sender<String>,
}

impl LogSink {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self { tx }
    }

    pub fn publish(&self, line: impl Into<String>) {
        let _ = self.tx.send(line.into());
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }

    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

impl Default for LogSink {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_SINK_CAPACITY)
    }
}

/// Combined receiver returned by [`EventBus::subscribe`].
///
/// Prioritizes lifecycle events over console output and absorbs console lag
/// transparently so high-volume console logs never evict or drop lifecycle events.
pub struct EventReceiver {
    lifecycle: broadcast::Receiver<ServerEvent>,
    console: broadcast::Receiver<String>,
    lifecycle_closed: bool,
    console_closed: bool,
}

impl EventReceiver {
    pub async fn recv(&mut self) -> Result<ServerEvent, broadcast::error::RecvError> {
        loop {
            if self.lifecycle_closed && self.console_closed {
                return Err(broadcast::error::RecvError::Closed);
            }
            tokio::select! {
                biased;
                res = self.lifecycle.recv(), if !self.lifecycle_closed => {
                    match res {
                        Ok(ev) => return Ok(ev),
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            return Err(broadcast::error::RecvError::Lagged(n));
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            self.lifecycle_closed = true;
                        }
                    }
                }
                res = self.console.recv(), if !self.console_closed => {
                    match res {
                        Ok(line) => return Ok(ServerEvent::ConsoleOutput(line)),
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => {
                            self.console_closed = true;
                        }
                    }
                }
            }
        }
    }

    pub fn try_recv(&mut self) -> Result<ServerEvent, broadcast::error::TryRecvError> {
        match self.lifecycle.try_recv() {
            Ok(ev) => return Ok(ev),
            Err(broadcast::error::TryRecvError::Lagged(n)) => {
                return Err(broadcast::error::TryRecvError::Lagged(n));
            }
            Err(broadcast::error::TryRecvError::Closed) => {
                self.lifecycle_closed = true;
            }
            Err(broadcast::error::TryRecvError::Empty) => {}
        }
        loop {
            match self.console.try_recv() {
                Ok(line) => return Ok(ServerEvent::ConsoleOutput(line)),
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.console_closed = true;
                    return if self.lifecycle_closed {
                        Err(broadcast::error::TryRecvError::Closed)
                    } else {
                        Err(broadcast::error::TryRecvError::Empty)
                    };
                }
                Err(broadcast::error::TryRecvError::Empty) => {
                    return Err(broadcast::error::TryRecvError::Empty);
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<ServerEvent>,
    log_sink: LogSink,
}

impl EventBus {
    /// Create a new broadcast event bus with the given lifecycle channel capacity
    /// and a dedicated console [`LogSink`] (capacity 2048).
    pub fn new(capacity: usize) -> Self {
        Self::with_log_sink_capacity(capacity, DEFAULT_LOG_SINK_CAPACITY)
    }

    pub fn with_log_sink_capacity(lifecycle_capacity: usize, log_sink_capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(lifecycle_capacity.max(1));
        Self {
            tx,
            log_sink: LogSink::new(log_sink_capacity),
        }
    }

    /// Publish an event. `ServerEvent::ConsoleOutput` is automatically routed to the
    /// isolated [`LogSink`] so console bursts cannot evict lifecycle events.
    pub fn publish(&self, event: ServerEvent) {
        match event {
            ServerEvent::ConsoleOutput(line) => self.log_sink.publish(line),
            other => {
                let _ = self.tx.send(other);
            }
        }
    }

    /// Publish a console output line directly to the dedicated [`LogSink`].
    pub fn publish_console(&self, line: impl Into<String>) {
        self.log_sink.publish(line);
    }

    /// Access the dedicated console [`LogSink`].
    pub fn log_sink(&self) -> &LogSink {
        &self.log_sink
    }

    /// Subscribe to both lifecycle events and console output via an isolated [`EventReceiver`].
    pub fn subscribe(&self) -> EventReceiver {
        EventReceiver {
            lifecycle: self.tx.subscribe(),
            console: self.log_sink.subscribe(),
            lifecycle_closed: false,
            console_closed: false,
        }
    }

    /// Subscribe strictly to non-console lifecycle events.
    pub fn subscribe_lifecycle(&self) -> broadcast::Receiver<ServerEvent> {
        self.tx.subscribe()
    }

    /// Subscribe strictly to console output lines from the dedicated [`LogSink`].
    pub fn subscribe_console(&self) -> broadcast::Receiver<String> {
        self.log_sink.subscribe()
    }

    pub fn receiver_count(&self) -> usize {
        self.tx.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn broadcasts_server_events() {
        let bus = EventBus::new(16);
        let mut rx = bus.subscribe();
        bus.publish(ServerEvent::Status("running".to_string()));
        let msg = rx.recv().await.expect("event received");
        match msg {
            ServerEvent::Status(s) => assert_eq!(s, "running"),
            _ => panic!("unexpected event variant"),
        }
    }

    #[tokio::test]
    async fn broadcasts_to_multiple_subscribers() {
        let bus = EventBus::new(16);
        let mut rx1 = bus.subscribe();
        let mut rx2 = bus.subscribe();
        let mut rx3 = bus.subscribe();

        bus.publish(ServerEvent::DaemonMessage("hello".to_string()));

        for rx in [&mut rx1, &mut rx2, &mut rx3] {
            match rx.recv().await.expect("event received") {
                ServerEvent::DaemonMessage(m) => assert_eq!(m, "hello"),
                other => panic!("unexpected event: {other:?}"),
            }
        }
    }

    #[test]
    fn normalizes_namespaced_topics() {
        assert_eq!(normalize_topic("backup completed:1234"), "backup completed");
        assert_eq!(normalize_topic("status"), "status");
        assert_eq!(normalize_topic("a:b:c"), "a");
    }

    #[test]
    fn serializes_backup_completed_event() {
        let ev = ServerEvent::BackupCompleted(BackupCompletedPayload {
            uuid: "abc-123".to_string(),
            is_successful: true,
            checksum: "deadbeef".to_string(),
            checksum_type: "sha1".to_string(),
            file_size: 4096,
        });
        assert_eq!(ev.topic(), topics::BACKUP_COMPLETED);
        let json = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(json["event"], "backup completed");
        assert_eq!(json["args"]["uuid"], "abc-123");
        assert_eq!(json["args"]["is_successful"], true);
        assert_eq!(json["args"]["file_size"], 4096);
    }

    #[tokio::test]
    async fn console_flood_never_evicts_lifecycle_events() {
        let bus = EventBus::with_log_sink_capacity(8, 16);
        let mut rx = bus.subscribe();
        let mut life_rx = bus.subscribe_lifecycle();
        let mut con_rx = bus.subscribe_console();

        bus.publish(ServerEvent::Status("running".into()));
        // Flood console far beyond both capacities
        for i in 0..500 {
            bus.publish(ServerEvent::ConsoleOutput(format!("spam line {i}")));
        }
        bus.publish(ServerEvent::Deleted("srv-1".into()));

        // Lifecycle-only receiver gets both Status and Deleted with zero loss
        assert!(matches!(life_rx.recv().await.unwrap(), ServerEvent::Status(s) if s == "running"));
        assert!(matches!(life_rx.recv().await.unwrap(), ServerEvent::Deleted(s) if s == "srv-1"));

        // Combined receiver prioritizes lifecycle events first, then recent console lines
        assert!(matches!(rx.recv().await.unwrap(), ServerEvent::Status(s) if s == "running"));
        assert!(matches!(rx.recv().await.unwrap(), ServerEvent::Deleted(s) if s == "srv-1"));
        assert!(matches!(rx.recv().await.unwrap(), ServerEvent::ConsoleOutput(l) if l.starts_with("spam line")));

        // Console-only receiver lagged on early spam but gets latest lines
        assert!(matches!(
            con_rx.recv().await,
            Err(broadcast::error::RecvError::Lagged(_))
        ));
    }
}
