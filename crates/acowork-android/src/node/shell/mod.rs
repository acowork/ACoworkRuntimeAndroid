//! ADR-AND-005: Android Node interactive remote shell (ADR-130 wire protocol).
//!
//! Routes (behind node token; off when not advertised):
//! - `GET /shell` (WebSocket) — one PTY per connection
//! - `GET /shell/sessions` — audit / live list
//! - `DELETE /shell/sessions/{sid}` — owner kill
//!
//! Field-level docs mirror upstream ADR-130; the module doc is the contract.

#![allow(missing_docs)]

mod limits;
mod offer;
mod protocol;
mod pty;
mod run;
mod session;

pub use limits::MAX_SESSIONS_PER_NODE;
pub use offer::{ShellOffer, ShellProgram, shell_offer};
pub use protocol::{PROTO_VERSION, parse_cwd_query, parse_size_query};
pub use run::{SessionRequest, ShellRuntime, run_session};
pub use session::{
    SessionGuard, SessionState, SessionView, SharedShellRegistry, ShellMeta, ShellRegistry,
};

use std::sync::Arc;

use uuid::Uuid;

/// HTTP helpers shared with `proxy.rs` for the two session control routes.
pub fn list_sessions_json(runtime: &ShellRuntime) -> (u16, String) {
    if !runtime.advertise() {
        return (
            409,
            r#"{"error":"this node does not offer a shell","code":"shell_not_supported"}"#.into(),
        );
    }
    let body = serde_json::to_string(&runtime.registry.sessions()).unwrap_or_else(|_| "[]".into());
    (200, body)
}

pub fn kill_session_json(runtime: &ShellRuntime, sid: &str) -> (u16, String) {
    if !runtime.advertise() {
        return (
            409,
            r#"{"error":"this node does not offer a shell","code":"shell_not_supported"}"#.into(),
        );
    }
    let Ok(id) = Uuid::parse_str(sid) else {
        return (
            404,
            r#"{"error":"no such session","code":"session_not_found"}"#.into(),
        );
    };
    if runtime.registry.kill(id) {
        (
            200,
            serde_json::json!({ "killed": true, "session_id": id.to_string() }).to_string(),
        )
    } else {
        (
            404,
            r#"{"error":"no such session","code":"session_not_found"}"#.into(),
        )
    }
}

/// Build a shared runtime from profile + operator switch.
pub fn runtime_for(
    profile: &crate::host::HostProfile,
    shell_enabled: bool,
    home: std::path::PathBuf,
) -> Arc<ShellRuntime> {
    let offer = shell_offer(profile, shell_enabled);
    Arc::new(ShellRuntime::from_offer(offer, home))
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use crate::host::HostProfile;
    use crate::host::probe::{CommandOutput, ProbeOutput};
    use crate::node::tags::capability_tags;
    use std::path::PathBuf;

    fn out(s: &str) -> CommandOutput {
        CommandOutput::ok(s)
    }

    fn system_shell_profile() -> HostProfile {
        HostProfile::assemble(
            &ProbeOutput {
                id: Some(out("2000")),
                getenforce: Some(out("Enforcing")),
                attr_current: Some(out("u:r:shell:s0")),
                system_sh_version: Some(out("Mksh")),
                ..ProbeOutput::nothing_ran()
            },
            "com.acowork.host",
        )
    }

    #[test]
    fn shell_tag_and_offer_share_one_switch() {
        let profile = system_shell_profile();
        for enabled in [true, false] {
            let offer = shell_offer(&profile, enabled);
            let tagged = capability_tags(&profile, enabled)
                .iter()
                .any(|t| t == "shell");
            assert_eq!(
                offer.advertise, tagged,
                "capability_tags and shell_offer must agree when shell_enabled={enabled}"
            );
            let rt = ShellRuntime::from_offer(offer.clone(), PathBuf::from("."));
            assert_eq!(
                rt.advertise(),
                offer.advertise,
                "ShellRuntime::advertise must mirror the offer"
            );
        }
    }

    #[test]
    fn disabled_sessions_http_is_409() {
        let offer = ShellOffer {
            advertise: false,
            program: None,
        };
        let rt = ShellRuntime::from_offer(offer, PathBuf::from("."));
        let (status, body) = list_sessions_json(&rt);
        assert_eq!(status, 409);
        assert!(body.contains("shell_not_supported"));
    }

    #[test]
    fn max_sessions_refuses_fifth() {
        let registry = Arc::new(ShellRegistry::new(MAX_SESSIONS_PER_NODE));
        let meta = ShellMeta {
            subject: None,
            cols: 80,
            rows: 24,
        };
        let mut guards = Vec::new();
        for i in 0..MAX_SESSIONS_PER_NODE {
            guards.push(
                registry
                    .try_acquire(meta.clone())
                    .unwrap_or_else(|| panic!("slot {i} should acquire")),
            );
        }
        assert!(
            registry.try_acquire(meta).is_none(),
            "5th concurrent session must be refused (proxy maps this to HTTP 429)"
        );
        assert_eq!(registry.len(), MAX_SESSIONS_PER_NODE);
    }
}
