//! When this node may advertise `"shell"` and which program to spawn (ADR-AND-005 §3.2).
//!
//! Capability broadcast and `/shell` routing must read the same answer.
#![allow(missing_docs)]

use std::path::{Path, PathBuf};

use crate::host::{HostProfile, HostProfileName};

/// What to spawn for an interactive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellProgram {
    pub program: PathBuf,
    /// Args after the program (typically empty or `["-l"]`).
    pub args: Vec<String>,
    /// Display name for `ready.shell` (`bash`, `mksh`, …).
    pub display_name: String,
}

/// Resolved offer for this host + `--no-shell` switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOffer {
    /// Broadcast `"shell"` and accept `/shell` upgrades.
    pub advertise: bool,
    pub program: Option<ShellProgram>,
}

/// Compute the offer. `shell_enabled` is the operator switch (`--no-shell` ⇒ false).
///
/// Path existence is **not** required to advertise: a missing binary surfaces
/// as `shell_spawn_failed` after upgrade, matching PC node behaviour. Apk
/// sandbox never advertises.
pub fn shell_offer(profile: &HostProfile, shell_enabled: bool) -> ShellOffer {
    if !shell_enabled {
        return ShellOffer {
            advertise: false,
            program: None,
        };
    }
    let program = resolve_program(profile);
    ShellOffer {
        advertise: program.is_some(),
        program,
    }
}

/// Pick a **non-root** login shell for the interactive channel.
///
/// - apk-sandbox → none
/// - termux → bash when probed, else system_sh
/// - system-shell → system_sh (bash if also probed)
/// - root-shell → same non-root candidates; **never** `su`
fn resolve_program(profile: &HostProfile) -> Option<ShellProgram> {
    match profile.name {
        HostProfileName::ApkSandbox => None,
        HostProfileName::Termux | HostProfileName::SystemShell | HostProfileName::RootShell => {
            if let Some(bash) = profile.paths.bash.as_ref() {
                return Some(ShellProgram {
                    program: bash.clone(),
                    args: vec!["-l".into()],
                    display_name: "bash".into(),
                });
            }
            Some(system_sh_program(&profile.paths.system_sh))
        }
    }
}

fn system_sh_program(sh: &Path) -> ShellProgram {
    let name = sh.file_name().and_then(|s| s.to_str()).unwrap_or("sh");
    ShellProgram {
        program: sh.to_path_buf(),
        args: Vec::new(),
        display_name: if name == "sh" {
            "mksh".into()
        } else {
            name.to_string()
        },
    }
}

/// Default cwd when the client did not ask: `$HOME` / `$USERPROFILE`, else `fallback`.
pub fn default_cwd(fallback: &Path) -> PathBuf {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(value) = std::env::var(key)
            && !value.trim().is_empty()
        {
            let path = PathBuf::from(value);
            if path.is_dir() {
                return path;
            }
        }
    }
    fallback.to_path_buf()
}

/// Honour a client `cwd` or refuse — never silently replace (ADR-130 §7.1).
pub fn resolve_cwd(requested: Option<&str>, fallback: &Path) -> Result<PathBuf, String> {
    match requested {
        None => Ok(default_cwd(fallback)),
        Some(raw) => {
            let path = PathBuf::from(raw);
            if !path.is_absolute() {
                return Err(format!("cwd must be an absolute path: {raw}"));
            }
            if !path.is_dir() {
                return Err(format!("cwd is not a directory on this machine: {raw}"));
            }
            Ok(path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostProfile;
    use crate::host::probe::{CommandOutput, ProbeOutput};

    fn out(s: &str) -> CommandOutput {
        CommandOutput::ok(s)
    }

    #[test]
    fn apk_sandbox_never_advertises() {
        let profile = HostProfile::assemble(&ProbeOutput::nothing_ran(), "com.acowork.host");
        assert_eq!(profile.name, HostProfileName::ApkSandbox);
        let offer = shell_offer(&profile, true);
        assert!(!offer.advertise);
        assert!(offer.program.is_none());
    }

    #[test]
    fn system_shell_advertises_when_enabled() {
        let profile = HostProfile::assemble(
            &ProbeOutput {
                id: Some(out("2000")),
                getenforce: Some(out("Enforcing")),
                attr_current: Some(out("u:r:shell:s0")),
                system_sh_version: Some(out("Mksh")),
                ..ProbeOutput::nothing_ran()
            },
            "com.acowork.host",
        );
        assert_eq!(profile.name, HostProfileName::SystemShell);
        let offer = shell_offer(&profile, true);
        assert!(offer.advertise);
        assert_eq!(offer.program.as_ref().unwrap().display_name, "mksh");
        assert!(!shell_offer(&profile, false).advertise);
    }

    #[test]
    fn relative_cwd_is_refused() {
        let err = resolve_cwd(Some("relative/path"), Path::new(".")).unwrap_err();
        assert!(err.contains("absolute"));
    }

    #[test]
    fn absolute_non_dir_cwd_is_refused() {
        // A path that is absolute but not a directory on this host.
        let bogus = if cfg!(windows) {
            r"C:\acowork-shell-cwd-missing-dir-9f3a"
        } else {
            "/tmp/acowork-shell-cwd-missing-dir-9f3a"
        };
        let err = resolve_cwd(Some(bogus), Path::new(".")).unwrap_err();
        assert!(
            err.contains("not a directory"),
            "expected directory refusal, got: {err}"
        );
    }
}
