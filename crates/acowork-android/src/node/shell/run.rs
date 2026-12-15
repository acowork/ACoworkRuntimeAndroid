//! One WS connection = one PTY session loop (ADR-130 / ADR-AND-005).
#![allow(missing_docs)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use super::limits::{self, MAX_FRAME_BYTES};
use super::offer::{ShellProgram, resolve_cwd};
use super::protocol::{
    ClientFrame, ErrorCode, ExitReason, PROTO_VERSION, ServerFrame, decode_client_text,
    encode_server,
};
use super::pty::{PtySession, PtySpec};
use super::session::{SessionGuard, SessionState, SharedShellRegistry};

type WsStream = WebSocketStream<tokio::net::TcpStream>;

pub struct SessionRequest {
    pub cols: u16,
    pub rows: u16,
    pub cwd: Option<String>,
    pub program: ShellProgram,
    pub home: PathBuf,
}

/// Drive one session to completion. `guard` frees the slot on drop.
pub async fn run_session(socket: WsStream, guard: SessionGuard, req: SessionRequest) {
    let session = guard.arc();
    let (mut sink, mut stream) = socket.split();

    let cwd = match resolve_cwd(req.cwd.as_deref(), &req.home) {
        Ok(cwd) => cwd,
        Err(reason) => {
            fail_session(
                &mut sink,
                ErrorCode::ShellSpawnFailed,
                &reason,
                Some(&session),
            )
            .await;
            return;
        }
    };

    let spec = PtySpec {
        shell: req.program,
        cols: req.cols,
        rows: req.rows,
        cwd: Some(cwd.clone()),
    };

    let mut pty = match PtySession::spawn(&spec) {
        Ok(pty) => pty,
        Err(e) => {
            fail_session(&mut sink, ErrorCode::ShellSpawnFailed, &e.0, Some(&session)).await;
            return;
        }
    };
    let mut reader = match pty.take_reader() {
        Some(r) => r,
        None => {
            fail_session(
                &mut sink,
                ErrorCode::PtyIoError,
                "pty reader missing",
                Some(&session),
            )
            .await;
            return;
        }
    };

    let ready = ServerFrame::Ready {
        session_id: session.id.to_string(),
        shell: pty.shell_name().to_string(),
        cwd: cwd.to_string_lossy().into_owned(),
        proto: PROTO_VERSION,
    };
    if send_frame(&mut sink, &ready).await.is_err() {
        session.begin_drain();
        pty.kill();
        session.advance(SessionState::Closed);
        return;
    }
    session.advance(SessionState::Ready);

    let stdin = pty.writer();
    let session_limits = guard.registry_limits();
    let mut heartbeat = tokio::time::interval(limits::PING_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog = tokio::time::interval(session_limits.watchdog_tick);
    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut child_poll = tokio::time::interval(limits::CHILD_POLL);
    child_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_pong = Instant::now();

    let (exit_reason, exit_code) = loop {
        tokio::select! {
            biased;

            reason = session.stopped() => {
                pty.kill();
                break (reason, None);
            }

            chunk = reader.recv() => {
                match chunk {
                    Some(bytes) if bytes.len() > MAX_FRAME_BYTES => {
                        let _ = close_frame(&mut sink, CloseCode::Size, "frame too large").await;
                        pty.kill();
                        break (ExitReason::ClientClosed, None);
                    }
                    Some(bytes) => {
                        session.touch_output(bytes.len());
                        if send_binary(&mut sink, bytes).await.is_err() {
                            pty.kill();
                            break (ExitReason::ClientClosed, None);
                        }
                    }
                    None => {
                        // Reader EOF — still confirm via child status below.
                        if let Some(code) = pty.try_exit_code() {
                            break (ExitReason::ShellExited, code);
                        }
                        // Pipe closed but child still listed — wait next poll.
                    }
                }
            }

            msg = stream.next() => {
                match msg {
                    None => {
                        pty.kill();
                        break (ExitReason::ClientClosed, None);
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > MAX_FRAME_BYTES {
                            let _ = close_frame(&mut sink, CloseCode::Size, "frame too large").await;
                            pty.kill();
                            break (ExitReason::ClientClosed, None);
                        }
                        if !session.accepts_input() {
                            continue;
                        }
                        session.touch_input(bytes.len());
                        if stdin.send(bytes.to_vec()).await.is_err() {
                            break (ExitReason::ShellExited, pty.try_exit_code().flatten());
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        match decode_client_text(&text) {
                            Some(ClientFrame::Resize { cols, rows }) => {
                                session.set_size(cols, rows);
                                pty.resize(cols, rows);
                            }
                            Some(ClientFrame::Ping { ts }) => {
                                last_pong = Instant::now();
                                let _ = send_frame(&mut sink, &ServerFrame::Pong { ts }).await;
                            }
                            None => {}
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = Instant::now();
                        let _ = send_raw(&mut sink, Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) => {
                        pty.kill();
                        break (ExitReason::ClientClosed, None);
                    }
                    Some(Ok(Message::Frame(_))) => {}
                }
            }

            _ = heartbeat.tick() => {
                if last_pong.elapsed() > limits::PING_INTERVAL + limits::PONG_TIMEOUT {
                    pty.kill();
                    break (ExitReason::IdleTimeout, None);
                }
                if send_raw(&mut sink, Message::Ping(Vec::new().into())).await.is_err() {
                    pty.kill();
                    break (ExitReason::ClientClosed, None);
                }
            }

            _ = watchdog.tick() => {
                if session.idle_for() >= session_limits.idle {
                    pty.kill();
                    break (ExitReason::IdleTimeout, None);
                }
                if session.age() >= session_limits.max_lifetime {
                    pty.kill();
                    break (ExitReason::IdleTimeout, None);
                }
            }

            _ = child_poll.tick() => {
                if let Some(code) = pty.try_exit_code() {
                    break (ExitReason::ShellExited, code);
                }
            }
        }
    };

    session.begin_drain();
    let code = exit_code;
    let _ = send_frame(
        &mut sink,
        &ServerFrame::Exit {
            code,
            reason: exit_reason,
        },
    )
    .await;
    let _ = close_frame(&mut sink, CloseCode::Normal, "session ended").await;
    session.advance(SessionState::Closed);
    // Drop pty (kills child) and guard (frees slot).
    drop(pty);
}

/// Shared state the proxy needs for shell routes.
pub struct ShellRuntime {
    pub registry: SharedShellRegistry,
    pub program: Option<ShellProgram>,
    pub home: PathBuf,
}

impl ShellRuntime {
    pub fn from_offer(offer: super::offer::ShellOffer, home: PathBuf) -> Self {
        let registry = if offer.advertise {
            Arc::new(super::session::ShellRegistry::new(
                limits::MAX_SESSIONS_PER_NODE,
            ))
        } else {
            super::session::ShellRegistry::disabled_shared()
        };
        Self {
            registry,
            program: offer.program,
            home,
        }
    }

    pub fn advertise(&self) -> bool {
        self.program.is_some() && self.registry.enabled()
    }
}

async fn fail_session<S>(
    sink: &mut S,
    code: ErrorCode,
    message: &str,
    session: Option<&Arc<super::session::ShellSession>>,
) where
    S: SinkExt<Message> + Unpin,
{
    if let Some(session) = session {
        session.begin_drain();
    }
    let _ = send_frame(
        sink,
        &ServerFrame::Error {
            code,
            message: message.to_string(),
        },
    )
    .await;
    let _ = close_frame(sink, CloseCode::Error, message).await;
    if let Some(session) = session {
        session.advance(SessionState::Closed);
    }
}

async fn send_frame<S>(sink: &mut S, frame: &ServerFrame) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let Some(text) = encode_server(frame) else {
        return Err(());
    };
    send_raw(sink, Message::Text(text.into())).await
}

async fn send_binary<S>(sink: &mut S, bytes: Vec<u8>) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    send_raw(sink, Message::Binary(bytes.into())).await
}

async fn send_raw<S>(sink: &mut S, msg: Message) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    match tokio::time::timeout(limits::SEND_TIMEOUT, sink.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

async fn close_frame<S>(sink: &mut S, code: CloseCode, reason: &str) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
{
    let msg = Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
        code,
        reason: reason.into(),
    }));
    send_raw(sink, msg).await
}
