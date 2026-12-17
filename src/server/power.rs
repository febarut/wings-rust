//! Server power actions and exclusive power lock (matching Go `server/power.go`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};

use crate::server::errors::ServerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PowerAction {
    Start,
    Stop,
    Restart,
    Kill,
}

impl PowerAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Kill => "kill",
        }
    }

    pub fn is_start(&self) -> bool {
        matches!(self, Self::Start | Self::Restart)
    }
}

impl std::str::FromStr for PowerAction {
    type Err = ServerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "restart" => Ok(Self::Restart),
            "kill" => Ok(Self::Kill),
            other => Err(ServerError::InvalidPowerAction(other.to_string())),
        }
    }
}

/// Exclusive async lock for server power operations, supporting immediate try-lock,
/// timed try-lock, and destruction on server deletion.
#[derive(Debug)]
pub struct PowerLock {
    mutex: std::sync::Arc<Mutex<()>>,
    locked: AtomicBool,
    destroyed: AtomicBool,
    destroyed_notify: std::sync::Arc<Notify>,
}

pub struct PowerLockGuard<'a> {
    _guard: OwnedMutexGuard<()>,
    flag: &'a AtomicBool,
}

impl Drop for PowerLockGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

impl PowerLock {
    pub fn new() -> Self {
        Self {
            mutex: std::sync::Arc::new(Mutex::new(())),
            locked: AtomicBool::new(false),
            destroyed: AtomicBool::new(false),
            destroyed_notify: std::sync::Arc::new(Notify::new()),
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }

    pub fn destroy(&self) {
        self.destroyed.store(true, Ordering::Release);
        self.destroyed_notify.notify_waiters();
    }

    pub fn try_acquire_immediate(&self) -> Result<PowerLockGuard<'_>, ServerError> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(ServerError::LockerDestroyed);
        }
        let guard = self
            .mutex
            .clone()
            .try_lock_owned()
            .map_err(|_| ServerError::PowerLockBusy)?;
        if self.destroyed.load(Ordering::Acquire) {
            return Err(ServerError::LockerDestroyed);
        }
        self.locked.store(true, Ordering::Release);
        Ok(PowerLockGuard {
            _guard: guard,
            flag: &self.locked,
        })
    }

    pub async fn try_acquire_timeout(&self, timeout: Duration) -> Result<PowerLockGuard<'_>, ServerError> {
        let notified = self.destroyed_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if self.destroyed.load(Ordering::Acquire) {
            return Err(ServerError::LockerDestroyed);
        }

        let guard = tokio::select! {
            biased;
            _ = &mut notified => return Err(ServerError::LockerDestroyed),
            res = tokio::time::timeout(
                timeout,
                crate::cmd::measure_wait("PowerLock::acquire", self.mutex.clone().lock_owned()),
            ) => res.map_err(|_| ServerError::PowerLockTimeout)?,
        };

        if self.destroyed.load(Ordering::Acquire) {
            return Err(ServerError::LockerDestroyed);
        }
        self.locked.store(true, Ordering::Release);
        Ok(PowerLockGuard {
            _guard: guard,
            flag: &self.locked,
        })
    }
}

impl Default for PowerLock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    #[tokio::test]
    async fn destroy_immediately_wakes_tasks_waiting_in_try_acquire_timeout() {
        let lock = Arc::new(PowerLock::new());
        let held = lock.try_acquire_immediate().expect("initial acquire");
        assert!(lock.is_locked());

        let lock_waiter = Arc::clone(&lock);
        let start = Instant::now();
        let waiter = tokio::spawn(async move {
            lock_waiter.try_acquire_timeout(Duration::from_secs(30)).await.map(|_| ())
        });

        // Give waiter a moment to park on the lock.
        tokio::time::sleep(Duration::from_millis(30)).await;
        lock.destroy();

        let res = waiter.await.expect("waiter task joined");
        let elapsed = start.elapsed();
        assert!(matches!(res, Err(ServerError::LockerDestroyed)));
        assert!(
            elapsed < Duration::from_secs(2),
            "destroy should wake waiter immediately, took {elapsed:?}"
        );

        drop(held);
        assert!(matches!(
            lock.try_acquire_immediate(),
            Err(ServerError::LockerDestroyed)
        ));
    }
}
