//! Frame vocabulary for the interactive shell channel (ADR-130 / ADR-AND-005).
//!
//! Wire rules the Gateway relies on:
//! - **binary frame** = raw TTY bytes (stdin up; stdout+stderr merged down)
//! - **text frame** = exactly one UTF-8 JSON control object
//!
//! Unknown client `t` values are ignored (forward compatible). Byte-frame
//! meaning changes require bumping [`PROTO_VERSION`].
#![allow(missing_docs)]

use serde::{Deserialize, Serialize};

use super::limits::{COLS_RANGE, DEFAULT_COLS, DEFAULT_ROWS, ROWS_RANGE};

/// Negotiated protocol bit carried on every `ready` frame.
pub const PROTO_VERSION: u8 = 1;

/// Control message from the client (Desktop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    /// Terminal geometry changed. Clamped by the node, not trusted.
    Resize { cols: u16, rows: u16 },
    /// Application-level heartbeat (browsers cannot send WS ping frames).
    Ping { ts: u64 },
}

/// Control message to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerFrame {
    Ready {
        session_id: String,
        shell: String,
        cwd: String,
        proto: u8,
    },
    Exit {
        code: Option<i32>,
        reason: ExitReason,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
    Pong {
        ts: u64,
    },
}

/// Closed vocabulary — rendered verbatim to the user (ADR-130 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitReason {
    ShellExited,
    IdleTimeout,
    ClientClosed,
    NodeShutdown,
    Killed,
}

/// Machine-readable failure after a successful WS upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    ShellSpawnFailed,
    PtyIoError,
    FrameTooLarge,
    SessionLost,
}

/// Decode one client text frame. `None` = ignore and keep the session.
pub fn decode_client_text(raw: &str) -> Option<ClientFrame> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    match value.get("t").and_then(|t| t.as_str())? {
        "resize" => {
            let cols = value.get("cols").and_then(|v| v.as_u64())? as u16;
            let rows = value.get("rows").and_then(|v| v.as_u64())? as u16;
            let (cols, rows) = clamp_size(cols, rows);
            Some(ClientFrame::Resize { cols, rows })
        }
        "ping" => value
            .get("ts")
            .and_then(|v| v.as_u64())
            .map(|ts| ClientFrame::Ping { ts }),
        _ => None,
    }
}

/// Encode one server control frame.
pub fn encode_server(frame: &ServerFrame) -> Option<String> {
    serde_json::to_string(frame).ok()
}

pub fn clamp_size(cols: u16, rows: u16) -> (u16, u16) {
    (
        cols.clamp(COLS_RANGE.0, COLS_RANGE.1),
        rows.clamp(ROWS_RANGE.0, ROWS_RANGE.1),
    )
}

/// Parse `?cols=&rows=` from the upgrade query string.
pub fn parse_size_query(query: Option<&str>) -> (u16, u16) {
    let Some(query) = query else {
        return (DEFAULT_COLS, DEFAULT_ROWS);
    };
    let mut cols = None;
    let mut rows = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        match key {
            "cols" => cols = value.parse::<u16>().ok(),
            "rows" => rows = value.parse::<u16>().ok(),
            _ => {}
        }
    }
    clamp_size(cols.unwrap_or(DEFAULT_COLS), rows.unwrap_or(DEFAULT_ROWS))
}

/// Percent-decoded `cwd` query, or `None` when absent/empty.
pub fn parse_cwd_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key != "cwd" {
            continue;
        }
        let decoded = percent_decode(value);
        return if decoded.is_empty() {
            None
        } else {
            Some(decoded)
        };
    }
    None
}

fn percent_decode(raw: &str) -> String {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(high), Some(low)) => {
                    out.push(high * 16 + low);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_round_trips_and_clamps() {
        assert_eq!(
            decode_client_text(r#"{"t":"resize","cols":163,"rows":42}"#),
            Some(ClientFrame::Resize {
                cols: 163,
                rows: 42
            })
        );
        assert_eq!(
            decode_client_text(r#"{"t":"resize","cols":1,"rows":9999}"#),
            Some(ClientFrame::Resize {
                cols: COLS_RANGE.0,
                rows: ROWS_RANGE.1
            })
        );
    }

    #[test]
    fn unknown_or_malformed_text_is_ignored() {
        assert_eq!(decode_client_text(r#"{"t":"future_thing","x":1}"#), None);
        assert_eq!(decode_client_text("not json"), None);
        assert_eq!(decode_client_text(r#"{"t":"resize"}"#), None);
        assert_eq!(decode_client_text(r#"{"t":"ping"}"#), None);
        assert_eq!(decode_client_text(r#"{"t":"ping","ts":"soon"}"#), None);
    }

    #[test]
    fn server_frames_match_adr_130_wire_names() {
        let ready = encode_server(&ServerFrame::Ready {
            session_id: "s-1".into(),
            shell: "bash".into(),
            cwd: "/home/me".into(),
            proto: PROTO_VERSION,
        })
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&ready).unwrap();
        assert_eq!(value["t"], "ready");
        assert_eq!(value["proto"], 1);

        for (reason, text) in [
            (ExitReason::ShellExited, "shell_exited"),
            (ExitReason::IdleTimeout, "idle_timeout"),
            (ExitReason::ClientClosed, "client_closed"),
            (ExitReason::NodeShutdown, "node_shutdown"),
            (ExitReason::Killed, "killed"),
        ] {
            let json = encode_server(&ServerFrame::Exit {
                code: Some(0),
                reason,
            })
            .unwrap();
            assert!(json.contains(text), "{json} must carry `{text}`");
        }
    }

    #[test]
    fn cwd_query_is_percent_decoded() {
        assert_eq!(
            parse_cwd_query(Some("cwd=%2Fdata%2Flocal%2Ftmp&cols=120")),
            Some("/data/local/tmp".to_string())
        );
        assert_eq!(parse_cwd_query(Some("cwd=")), None);
        assert_eq!(parse_cwd_query(None), None);
    }
}
