//! Server crash detection and automatic restart cooldown handling (matching Go `crash.go`).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::environment::ProcessState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashDetectionConfig {
    pub enabled: bool,
    pub timeout_secs: u64,
    pub detect_clean_exit_as_crash: bool,
}

impl Default for CrashDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_secs: 60,
            detect_clean_exit_as_crash: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitState {
    pub exit_code: i32,
    pub oom_killed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashDecision {
    /// Server is not offline or crash detection is disabled.
    DisabledOrNotOffline,
    /// Clean exit (exit_code == 0, !oom_killed) and detect_clean_exit_as_crash is false.
    CleanExitIgnored,
    /// Crash occurred within `timeout_secs` of the previous crash.
    TooFrequent { timeout_secs: u64 },
    /// Crash detected; server should be automatically restarted.
    Restart,
}

/// Tracks the last crash timestamp for a server instance.
#[derive(Debug, Default)]
pub struct CrashHandler {
    last_crash: Mutex<Option<Instant>>,
}

impl CrashHandler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_crash_time(&self) -> Option<Instant> {
        *self.last_crash.lock().expect("crash handler lock poisoned")
    }

    pub fn set_last_crash(&self, when: Instant) {
        *self.last_crash.lock().expect("crash handler lock poisoned") = Some(when);
    }

    pub fn clear(&self) {
        *self.last_crash.lock().expect("crash handler lock poisoned") = None;
    }

    /// Evaluates whether a server exit constitutes a crash that should trigger a restart,
    /// updating `last_crash` when `CrashDecision::Restart` is returned.
    pub fn evaluate(
        &self,
        current_state: ProcessState,
        server_crash_detection_enabled: bool,
        exit_state: ExitState,
        global_cfg: CrashDetectionConfig,
        now: Instant,
    ) -> CrashDecision {
        if current_state != ProcessState::Offline || !server_crash_detection_enabled || !global_cfg.enabled {
            return CrashDecision::DisabledOrNotOffline;
        }

        if exit_state.exit_code == 0 && !exit_state.oom_killed && !global_cfg.detect_clean_exit_as_crash {
            return CrashDecision::CleanExitIgnored;
        }

        let mut guard = self.last_crash.lock().expect("crash handler lock poisoned");
        if global_cfg.timeout_secs > 0 {
            if let Some(prev) = *guard {
                let cooldown = Duration::from_secs(global_cfg.timeout_secs);
                if now.saturating_duration_since(prev) < cooldown {
                    return CrashDecision::TooFrequent {
                        timeout_secs: global_cfg.timeout_secs,
                    };
                }
            }
        }

        *guard = Some(now);
        CrashDecision::Restart
    }

    /// Evaluates crash recovery where a per-server override (if explicitly configured by Panel)
    /// takes precedence over `global_cfg.enabled`, matching Go `server/server.go:228-233`.
    pub fn evaluate_with_override(
        &self,
        current_state: ProcessState,
        server_crash_detection_override: Option<bool>,
        exit_state: ExitState,
        global_cfg: CrashDetectionConfig,
        now: Instant,
    ) -> CrashDecision {
        let effective_enabled = server_crash_detection_override.unwrap_or(global_cfg.enabled);
        if current_state != ProcessState::Offline || !effective_enabled {
            return CrashDecision::DisabledOrNotOffline;
        }

        if exit_state.exit_code == 0 && !exit_state.oom_killed && !global_cfg.detect_clean_exit_as_crash {
            return CrashDecision::CleanExitIgnored;
        }

        let mut guard = self.last_crash.lock().expect("crash handler lock poisoned");
        if global_cfg.timeout_secs > 0 {
            if let Some(prev) = *guard {
                let cooldown = Duration::from_secs(global_cfg.timeout_secs);
                if now.saturating_duration_since(prev) < cooldown {
                    return CrashDecision::TooFrequent {
                        timeout_secs: global_cfg.timeout_secs,
                    };
                }
            }
        }

        *guard = Some(now);
        CrashDecision::Restart
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_exit_is_ignored_unless_configured() {
        let handler = CrashHandler::new();
        let now = Instant::now();
        // Default matches Go: detect_clean_exit_as_crash == true.
        let default_cfg = CrashDetectionConfig::default();
        assert!(default_cfg.detect_clean_exit_as_crash);
        assert_eq!(
            handler.evaluate(
                ProcessState::Offline,
                true,
                ExitState {
                    exit_code: 0,
                    oom_killed: false,
                },
                default_cfg,
                now,
            ),
            CrashDecision::Restart
        );

        handler.clear();
        let cfg = CrashDetectionConfig {
            detect_clean_exit_as_crash: false,
            ..CrashDetectionConfig::default()
        };

        let decision = handler.evaluate(
            ProcessState::Offline,
            true,
            ExitState {
                exit_code: 0,
                oom_killed: false,
            },
            cfg,
            now,
        );
        assert_eq!(decision, CrashDecision::CleanExitIgnored);

        let decision_oom = handler.evaluate(
            ProcessState::Offline,
            true,
            ExitState {
                exit_code: 0,
                oom_killed: true,
            },
            cfg,
            now,
        );
        assert_eq!(decision_oom, CrashDecision::Restart);
    }

    #[test]
    fn per_server_override_takes_precedence_over_global_default() {
        let handler = CrashHandler::new();
        let now = Instant::now();
        let global_off = CrashDetectionConfig {
            enabled: false,
            timeout_secs: 60,
            detect_clean_exit_as_crash: false,
        };
        let crash = ExitState {
            exit_code: 1,
            oom_killed: false,
        };

        // Unset per-server override inherits global=false.
        assert_eq!(
            handler.evaluate_with_override(ProcessState::Offline, None, crash, global_off, now),
            CrashDecision::DisabledOrNotOffline
        );
        // Explicit per-server override=true overrides global=false (matching Go).
        assert_eq!(
            handler.evaluate_with_override(ProcessState::Offline, Some(true), crash, global_off, now),
            CrashDecision::Restart
        );
    }

    #[test]
    fn enforces_crash_cooldown_timeout() {
        let handler = CrashHandler::new();
        let t0 = Instant::now();
        let cfg = CrashDetectionConfig {
            enabled: true,
            timeout_secs: 60,
            detect_clean_exit_as_crash: false,
        };
        let crash = ExitState {
            exit_code: 1,
            oom_killed: false,
        };

        assert_eq!(
            handler.evaluate(ProcessState::Offline, true, crash, cfg, t0),
            CrashDecision::Restart
        );
        assert_eq!(
            handler.evaluate(ProcessState::Offline, true, crash, cfg, t0 + Duration::from_secs(10)),
            CrashDecision::TooFrequent { timeout_secs: 60 }
        );
        assert_eq!(
            handler.evaluate(ProcessState::Offline, true, crash, cfg, t0 + Duration::from_secs(61)),
            CrashDecision::Restart
        );
    }

    #[test]
    fn disabled_crash_detection_returns_disabled() {
        let handler = CrashHandler::new();
        let decision = handler.evaluate(
            ProcessState::Offline,
            false,
            ExitState {
                exit_code: 137,
                oom_killed: true,
            },
            CrashDetectionConfig::default(),
            Instant::now(),
        );
        assert_eq!(decision, CrashDecision::DisabledOrNotOffline);
    }
}
