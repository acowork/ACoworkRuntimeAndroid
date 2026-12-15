//! Every limit of the interactive shell channel (ADR-130 §5.6 / ADR-AND-005).
#![allow(missing_docs)]

use std::time::Duration;

/// Concurrent shell sessions on one machine (server-side safety ceiling).
pub const MAX_SESSIONS_PER_NODE: usize = 4;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(20 * 60);
pub const MAX_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
pub const TIMEOUT_TICK: Duration = Duration::from_secs(10);
pub const PING_INTERVAL: Duration = Duration::from_secs(20);
pub const PONG_TIMEOUT: Duration = Duration::from_secs(10);
pub const CHILD_POLL: Duration = Duration::from_millis(250);
pub const SEND_TIMEOUT: Duration = Duration::from_secs(35);
/// One PTY read = one WS binary frame.
pub const READ_CHUNK: usize = 8 * 1024;
pub const OUTPUT_QUEUE_DEPTH: usize = 32;
/// Must match the Gateway bridge's frame ceiling.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

pub const DEFAULT_COLS: u16 = 80;
pub const DEFAULT_ROWS: u16 = 24;
pub const COLS_RANGE: (u16, u16) = (20, 500);
pub const ROWS_RANGE: (u16, u16) = (5, 200);

/// `PIPE_IDLE_TIMEOUT` in the relay: 60 s vacuum idle.
const PIPE_IDLE_TIMEOUT_SECS: u64 = 60;

const _: () = assert!(
    2 * PING_INTERVAL.as_secs() + PONG_TIMEOUT.as_secs() < PIPE_IDLE_TIMEOUT_SECS,
    "WS keepalive must fit inside the relay's 60 s pipe idle timeout"
);

/// Timeouts a session obeys — production uses [`Default`].
#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    pub idle: Duration,
    pub max_lifetime: Duration,
    pub watchdog_tick: Duration,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            idle: IDLE_TIMEOUT,
            max_lifetime: MAX_LIFETIME,
            watchdog_tick: TIMEOUT_TICK,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_fits_inside_relay_idle() {
        assert!(PING_INTERVAL + PING_INTERVAL + PONG_TIMEOUT < Duration::from_secs(60));
        assert!(SEND_TIMEOUT > PING_INTERVAL + PONG_TIMEOUT);
        assert!(SEND_TIMEOUT < Duration::from_secs(60));
        assert!(IDLE_TIMEOUT < MAX_LIFETIME);
        const _: () = assert!(READ_CHUNK <= MAX_FRAME_BYTES);
    }
}
