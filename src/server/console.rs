//! Console ring-buffer, output throttling, ANSI stripping, and daemon console formatting.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Thread-safe ring buffer of recent console output lines.
#[derive(Debug, Clone)]
pub struct ConsoleRingBuffer {
    inner: Arc<Mutex<RingState>>,
}

#[derive(Debug)]
struct RingState {
    capacity: usize,
    lines: VecDeque<String>,
}

impl ConsoleRingBuffer {
    /// Creates a new ring buffer retaining at most `capacity` lines.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(RingState {
                capacity: cap,
                lines: VecDeque::with_capacity(cap),
            })),
        }
    }

    /// Appends a single line (stripping trailing `\r`/`\n`).
    pub fn push_line(&self, line: impl Into<String>) {
        let mut s = line.into();
        while s.ends_with('\n') || s.ends_with('\r') {
            s.pop();
        }
        let mut guard = self.inner.lock().expect("console ring buffer lock poisoned");
        if guard.lines.len() >= guard.capacity {
            guard.lines.pop_front();
        }
        guard.lines.push_back(s);
    }

    /// Splits a raw chunk into lines and pushes each line into the ring buffer.
    pub fn push_chunk(&self, data: &[u8]) {
        let text = String::from_utf8_lossy(data);
        for line in text.split('\n') {
            let trimmed = line.strip_suffix('\r').unwrap_or(line);
            if !trimmed.is_empty() {
                self.push_line(trimmed.to_string());
            }
        }
    }

    /// Returns all buffered lines in chronological order.
    pub fn lines(&self) -> Vec<String> {
        let guard = self.inner.lock().expect("console ring buffer lock poisoned");
        guard.lines.iter().cloned().collect()
    }

    /// Returns up to the last `count` lines in chronological order.
    pub fn tail(&self, count: usize) -> Vec<String> {
        let guard = self.inner.lock().expect("console ring buffer lock poisoned");
        let skip = guard.lines.len().saturating_sub(count);
        guard.lines.iter().skip(skip).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("console ring buffer lock poisoned").lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.inner.lock().expect("console ring buffer lock poisoned").lines.clear();
    }
}

impl Default for ConsoleRingBuffer {
    fn default() -> Self {
        Self::new(2000)
    }
}

/// Formats a daemon message for the server console, matching Go's `PublishConsoleOutputFromDaemon`.
pub fn format_daemon_console_output(app_name: &str, data: &str) -> String {
    let name = if app_name.is_empty() {
        "Pterodactyl"
    } else {
        app_name
    };
    format!("\u{001b}[33;1m[{name} Daemon]:\u{001b}[0m {data}")
}

/// Formats a daemon console message using the globally configured `app_name` (falling back to `"Pterodactyl"`).
pub fn format_daemon_console_output_from_config(data: &str) -> String {
    let app_name = crate::config::get_global()
        .map(|cfg| cfg.app_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Pterodactyl".to_string());
    format_daemon_console_output(&app_name, data)
}

/// Strips ANSI / VT100 escape sequences from a string (matching `stripAnsiRegex` in Go `listeners.go`).
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        // ESC (0x1B) or CSI (0x9B)
        if b == 0x1B || b == 0x9B {
            if b == 0x1B && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'[' {
                    // CSI sequence: ESC [ ... final byte in 0x40..=0x7E
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                } else if next == b']' {
                    // OSC sequence: ESC ] ... BEL (0x07) or ST (ESC \)
                    i += 2;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                } else if matches!(next, b'(' | b')' | b'*' | b'+' | b'#') {
                    // Charset / DEC private 3-byte sequences (e.g. ESC ( B, ESC ) 0, ESC # 8)
                    i += 2;
                    if i < bytes.len() {
                        i += 1;
                    }
                    continue;
                } else if (0x40..=0x5F).contains(&next) {
                    i += 2;
                    continue;
                }
            } else if b == 0x9B {
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
        }
        // Safe to advance by one UTF-8 char
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[derive(Debug)]
struct RateWindow {
    limit: u64,
    period: Duration,
    used: u64,
    window_start: Instant,
}

impl RateWindow {
    fn new(limit: u64, period: Duration) -> Self {
        Self {
            limit,
            period,
            used: 0,
            window_start: Instant::now(),
        }
    }

    fn try_n(&mut self, cost: u64) -> bool {
        if self.limit == 0 {
            return true;
        }
        let now = Instant::now();
        if now.duration_since(self.window_start) > self.period {
            self.window_start = now;
            self.used = 0;
        }
        if self.used.saturating_add(cost) > self.limit {
            return false;
        }
        self.used += cost;
        true
    }

    fn reset(&mut self) {
        self.used = 0;
        self.window_start = Instant::now();
    }
}

/// Rate-limits console output lines and bytes per period, firing a strike callback once per
/// throttled burst (matching Go `ConsoleThrottle` in `server/console.go`).
pub struct ConsoleThrottle {
    rate: Mutex<RateWindow>,
    strike_fired: AtomicBool,
    strike: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl ConsoleThrottle {
    pub fn new(lines: u64, period: Duration) -> Self {
        Self {
            rate: Mutex::new(RateWindow::new(lines, period)),
            strike_fired: AtomicBool::new(false),
            strike: Mutex::new(None),
        }
    }

    pub fn set_strike<F>(&self, f: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.strike.lock().expect("strike lock poisoned") = Some(Box::new(f));
    }

    pub fn allow(&self) -> bool {
        self.allow_bytes(1)
    }

    /// Charges at least 1 line unit, plus 1 unit per KiB of line length so very long lines
    /// cannot bypass the console throttle.
    pub fn allow_bytes(&self, n: usize) -> bool {
        let cost = if n > 1024 {
            ((n + 1023) / 1024) as u64
        } else {
            1
        };

        let allowed = {
            let mut rate = self.rate.lock().expect("rate lock poisoned");
            rate.try_n(cost)
        };

        if !allowed {
            if self
                .strike_fired
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if let Some(cb) = self.strike.lock().expect("strike lock poisoned").as_ref() {
                    cb();
                }
            }
            return false;
        }

        self.strike_fired.store(false, Ordering::Release);
        true
    }

    pub fn reset(&self) {
        self.rate.lock().expect("rate lock poisoned").reset();
        self.strike_fired.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn ring_buffer_evicts_oldest_when_full() {
        let buf = ConsoleRingBuffer::new(3);
        buf.push_line("line 1");
        buf.push_line("line 2\r\n");
        buf.push_line("line 3\n");
        buf.push_line("line 4");

        assert_eq!(buf.len(), 3);
        assert_eq!(buf.lines(), vec!["line 2", "line 3", "line 4"]);
        assert_eq!(buf.tail(2), vec!["line 3", "line 4"]);

        buf.clear();
        assert!(buf.is_empty());
    }

    #[test]
    fn ring_buffer_push_chunk_splits_lines() {
        let buf = ConsoleRingBuffer::new(10);
        buf.push_chunk(b"first\r\nsecond\n\nthird\n");
        assert_eq!(buf.lines(), vec!["first", "second", "third"]);
    }

    #[test]
    fn throttle_blocks_after_limit_and_fires_strike_once_per_burst() {
        let throttle = ConsoleThrottle::new(1, Duration::from_millis(60));
        let strikes = Arc::new(AtomicUsize::new(0));
        let s2 = Arc::clone(&strikes);
        throttle.set_strike(move || {
            s2.fetch_add(1, Ordering::SeqCst);
        });

        assert!(throttle.allow());
        assert!(!throttle.allow());
        assert!(!throttle.allow());
        assert_eq!(strikes.load(Ordering::SeqCst), 1);

        std::thread::sleep(Duration::from_millis(80));
        assert!(throttle.allow());
        assert!(!throttle.allow());
        assert!(!throttle.allow());
        assert_eq!(strikes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn throttle_resets_cleanly() {
        let throttle = ConsoleThrottle::new(5, Duration::from_secs(10));
        for _ in 0..5 {
            assert!(throttle.allow());
        }
        assert!(!throttle.allow());
        throttle.reset();
        assert!(throttle.allow());
    }

    #[test]
    fn throttle_charges_per_kib_for_long_lines() {
        let throttle = ConsoleThrottle::new(3, Duration::from_secs(10));
        // 3072 bytes = 3 KiB -> cost 3
        assert!(throttle.allow_bytes(3072));
        // Next line exceeds limit
        assert!(!throttle.allow_bytes(1));
    }

    #[test]
    fn strips_ansi_escape_codes() {
        let raw = "\u{001b}[32m[Server]\u{001b}[0m Done (1.234s)!";
        assert_eq!(strip_ansi(raw), "[Server] Done (1.234s)!");

        // Charset selection and DEC sequences (matching Go stripAnsiRegex)
        let charset = "\u{001b}(B\u{001b}[m\u{001b})0Hello\u{001b}#8 World";
        assert_eq!(strip_ansi(charset), "Hello World");
    }

    #[test]
    fn format_daemon_console_output_uses_custom_app_name() {
        assert_eq!(
            format_daemon_console_output("MyHost", "Booting..."),
            "\u{001b}[33;1m[MyHost Daemon]:\u{001b}[0m Booting..."
        );
        assert_eq!(
            format_daemon_console_output("", "Booting..."),
            "\u{001b}[33;1m[Pterodactyl Daemon]:\u{001b}[0m Booting..."
        );
    }
}
