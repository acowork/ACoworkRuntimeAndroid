//! Session table: ceiling, state machine, kill / list hooks (ADR-130 §5.4 / §8).
#![allow(missing_docs)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use uuid::Uuid;

use super::limits::SessionLimits;
use super::protocol::ExitReason;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Spawning = 0,
    Ready = 1,
    Draining = 2,
    Closed = 3,
}

impl SessionState {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Ready,
            2 => Self::Draining,
            3 => Self::Closed,
            _ => Self::Spawning,
        }
    }

    fn may_follow(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Spawning, Self::Ready)
                | (Self::Spawning, Self::Draining)
                | (Self::Ready, Self::Draining)
                | (Self::Draining, Self::Closed)
        )
    }
}

#[derive(Debug, Clone)]
pub struct ShellMeta {
    pub subject: Option<String>,
    pub cols: u16,
    pub rows: u16,
}

pub struct ShellSession {
    pub id: Uuid,
    pub subject: Option<String>,
    seq: u64,
    started: Instant,
    started_wall_ms: u64,
    last_input_ms: AtomicU64,
    last_output_ms: AtomicU64,
    cols: AtomicU16,
    rows: AtomicU16,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    state: AtomicU8,
    stop: AtomicBool,
    stop_reason: Mutex<Option<ExitReason>>,
    stop_notify: tokio::sync::Notify,
}

use std::sync::atomic::AtomicU8;

fn now_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ShellSession {
    fn new(meta: ShellMeta, seq: u64) -> Self {
        let now = Instant::now();
        Self {
            id: Uuid::new_v4(),
            subject: meta.subject,
            seq,
            started: now,
            started_wall_ms: wall_clock_ms(),
            last_input_ms: AtomicU64::new(0),
            last_output_ms: AtomicU64::new(0),
            cols: AtomicU16::new(meta.cols),
            rows: AtomicU16::new(meta.rows),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            state: AtomicU8::new(SessionState::Spawning as u8),
            stop: AtomicBool::new(false),
            stop_reason: Mutex::new(None),
            stop_notify: tokio::sync::Notify::new(),
        }
    }

    pub fn state(&self) -> SessionState {
        SessionState::from_u8(self.state.load(Ordering::SeqCst))
    }

    pub fn advance(&self, next: SessionState) -> bool {
        let next_raw = next as u8;
        let mut current = self.state.load(Ordering::SeqCst);
        loop {
            let current_state = SessionState::from_u8(current);
            if current_state == next {
                return true;
            }
            if !current_state.may_follow(next) {
                return false;
            }
            match self
                .state
                .compare_exchange(current, next_raw, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub fn begin_drain(&self) -> bool {
        self.advance(SessionState::Draining)
    }

    pub fn accepts_input(&self) -> bool {
        matches!(self.state(), SessionState::Ready)
    }

    pub fn touch_input(&self, bytes: usize) {
        self.last_input_ms
            .store(now_ms(self.started), Ordering::Relaxed);
        self.bytes_in.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn touch_output(&self, bytes: usize) {
        self.last_output_ms
            .store(now_ms(self.started), Ordering::Relaxed);
        self.bytes_out.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn set_size(&self, cols: u16, rows: u16) {
        self.cols.store(cols, Ordering::Relaxed);
        self.rows.store(rows, Ordering::Relaxed);
    }

    pub fn idle_for(&self) -> Duration {
        let last = self
            .last_input_ms
            .load(Ordering::Relaxed)
            .max(self.last_output_ms.load(Ordering::Relaxed));
        Duration::from_millis(now_ms(self.started).saturating_sub(last))
    }

    pub fn age(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn request_stop(&self, reason: ExitReason) {
        {
            let mut slot = self.stop_reason.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(reason);
            }
        }
        self.begin_drain();
        self.stop.store(true, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
    }

    pub async fn stopped(&self) -> ExitReason {
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return self
                    .stop_reason
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .unwrap_or(ExitReason::Killed);
            }
            self.stop_notify.notified().await;
        }
    }

    fn view(&self) -> SessionView {
        let last = self
            .last_input_ms
            .load(Ordering::Relaxed)
            .max(self.last_output_ms.load(Ordering::Relaxed));
        SessionView {
            session_id: self.id.to_string(),
            subject: self.subject.clone(),
            started_at_ms: self.started_wall_ms as i64,
            last_activity_ms: (self.started_wall_ms + last) as i64,
            cols: self.cols.load(Ordering::Relaxed),
            rows: self.rows.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            state: self.state(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionView {
    pub session_id: String,
    pub subject: Option<String>,
    pub started_at_ms: i64,
    pub last_activity_ms: i64,
    pub cols: u16,
    pub rows: u16,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub state: SessionState,
}

pub struct ShellRegistry {
    inner: Mutex<HashMap<Uuid, Arc<ShellSession>>>,
    next_seq: AtomicU64,
    max: usize,
    enabled: bool,
    limits: SessionLimits,
}

pub type SharedShellRegistry = Arc<ShellRegistry>;

impl ShellRegistry {
    pub fn new(max: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            next_seq: AtomicU64::new(0),
            max,
            enabled: true,
            limits: SessionLimits::default(),
        }
    }

    pub fn disabled() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            next_seq: AtomicU64::new(0),
            max: 0,
            enabled: false,
            limits: SessionLimits::default(),
        }
    }

    pub fn disabled_shared() -> SharedShellRegistry {
        Arc::new(Self::disabled())
    }

    pub fn try_acquire(self: &Arc<Self>, meta: ShellMeta) -> Option<SessionGuard> {
        if !self.enabled {
            return None;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let session = Arc::new(ShellSession::new(meta, seq));
        {
            let mut table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if table.len() >= self.max {
                return None;
            }
            table.insert(session.id, session.clone());
        }
        Some(SessionGuard {
            registry: self.clone(),
            session,
        })
    }

    pub fn sessions(&self) -> Vec<SessionView> {
        let table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows: Vec<(u64, SessionView)> = table.values().map(|s| (s.seq, s.view())).collect();
        rows.sort_by_key(|(seq, _)| *seq);
        rows.into_iter().map(|(_, v)| v).collect()
    }

    pub fn limits(&self) -> SessionLimits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn kill(&self, id: Uuid) -> bool {
        let session = {
            let table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            table.get(&id).cloned()
        };
        match session {
            Some(session) => {
                session.request_stop(ExitReason::Killed);
                true
            }
            None => false,
        }
    }

    pub fn shutdown_all(&self) {
        let all: Vec<Arc<ShellSession>> = {
            let table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            table.values().cloned().collect()
        };
        for session in all {
            session.request_stop(ExitReason::NodeShutdown);
        }
    }

    fn remove(&self, id: Uuid) {
        let mut table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        table.remove(&id);
    }
}

pub struct SessionGuard {
    registry: SharedShellRegistry,
    session: Arc<ShellSession>,
}

impl std::ops::Deref for SessionGuard {
    type Target = ShellSession;
    fn deref(&self) -> &ShellSession {
        &self.session
    }
}

impl SessionGuard {
    pub fn arc(&self) -> Arc<ShellSession> {
        self.session.clone()
    }

    pub fn registry_limits(&self) -> SessionLimits {
        self.registry.limits()
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.remove(self.session.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> ShellMeta {
        ShellMeta {
            subject: Some("alice".into()),
            cols: 80,
            rows: 24,
        }
    }

    #[test]
    fn ceiling_and_drop_free_the_slot() {
        let registry = Arc::new(ShellRegistry::new(1));
        let guard = registry.try_acquire(meta()).expect("first");
        assert!(registry.try_acquire(meta()).is_none());
        drop(guard);
        assert!(registry.try_acquire(meta()).is_some());
    }

    #[test]
    fn disabled_registry_refuses() {
        let registry = ShellRegistry::disabled_shared();
        assert!(registry.try_acquire(meta()).is_none());
    }

    #[test]
    fn state_machine_is_forward_only() {
        let registry = Arc::new(ShellRegistry::new(1));
        let guard = registry.try_acquire(meta()).unwrap();
        assert!(guard.advance(SessionState::Ready));
        assert!(!guard.advance(SessionState::Spawning));
        assert!(guard.advance(SessionState::Draining));
        assert!(guard.advance(SessionState::Closed));
    }
}
