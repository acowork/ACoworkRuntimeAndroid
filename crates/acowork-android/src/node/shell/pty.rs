//! PTY engine — the **only** module that touches `portable-pty` (ADR-AND-005 / ADR-130).
#![allow(missing_docs)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

use super::limits::{OUTPUT_QUEUE_DEPTH, READ_CHUNK};
use super::offer::ShellProgram;

/// Environment variables a shell may inherit (allowlist — never `ACOWORK_*`).
const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "USERNAME",
    "USER",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "TERM",
    "LANG",
    "LC_ALL",
    "SHELL",
    "PREFIX",
    "ANDROID_DATA",
    "ANDROID_ROOT",
    "EXTERNAL_STORAGE",
];

#[derive(Debug, Clone)]
pub struct PtySpec {
    pub shell: ShellProgram,
    pub cols: u16,
    pub rows: u16,
    pub cwd: Option<PathBuf>,
}

#[derive(Debug)]
pub struct PtySpawnError(pub String);

impl std::fmt::Display for PtySpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub struct PtySession {
    master: Box<dyn portable_pty::MasterPty + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    write_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    read_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    shell_name: String,
}

impl Drop for PtySession {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

impl PtySession {
    pub fn spawn(spec: &PtySpec) -> Result<Self, PtySpawnError> {
        let pty_system = portable_pty::native_pty_system();
        let size = portable_pty::PtySize {
            rows: spec.rows,
            cols: spec.cols,
            pixel_width: 0,
            pixel_height: 0,
        };
        let pair = pty_system
            .openpty(size)
            .map_err(|e| PtySpawnError(format!("openpty: {e}")))?;

        let program = spec.shell.program.to_string_lossy().into_owned();
        let mut cmd = portable_pty::CommandBuilder::new(&program);
        cmd.args(spec.shell.args.iter().map(|s| s.as_str()));
        if let Some(cwd) = spec.cwd.as_ref() {
            cmd.cwd(cwd);
        }
        cmd.env_clear();
        for (key, value) in sanitized_env() {
            cmd.env(key, value);
        }
        // Interactive shells expect a terminal type.
        cmd.env("TERM", "xterm-256color");

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtySpawnError(format!("spawn {program}: {e}")))?;
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtySpawnError(format!("pty reader: {e}")))?;
        let mut writer = pair
            .master
            .take_writer()
            .map_err(|e| PtySpawnError(format!("pty writer: {e}")))?;

        let (read_tx, read_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(OUTPUT_QUEUE_DEPTH);
        let (write_tx, mut write_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(OUTPUT_QUEUE_DEPTH);

        std::thread::Builder::new()
            .name("acowork-shell-read".into())
            .spawn(move || {
                let mut buf = vec![0u8; READ_CHUNK];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if read_tx.blocking_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| PtySpawnError(format!("reader thread: {e}")))?;

        std::thread::Builder::new()
            .name("acowork-shell-write".into())
            .spawn(move || {
                while let Some(bytes) = write_rx.blocking_recv() {
                    if writer.write_all(&bytes).is_err() {
                        break;
                    }
                    if writer.flush().is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| PtySpawnError(format!("writer thread: {e}")))?;

        Ok(Self {
            master: pair.master,
            child,
            write_tx,
            read_rx: Some(read_rx),
            shell_name: spec.shell.display_name.clone(),
        })
    }

    pub fn take_reader(&mut self) -> Option<tokio::sync::mpsc::Receiver<Vec<u8>>> {
        self.read_rx.take()
    }

    pub fn writer(&self) -> tokio::sync::mpsc::Sender<Vec<u8>> {
        self.write_tx.clone()
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let _ = self.master.resize(portable_pty::PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        });
    }

    pub fn shell_name(&self) -> &str {
        &self.shell_name
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
    }

    pub fn try_exit_code(&mut self) -> Option<Option<i32>> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(exit_code_of(status)),
            Ok(None) | Err(_) => None,
        }
    }
}

fn exit_code_of(status: portable_pty::ExitStatus) -> Option<i32> {
    let code = status.exit_code();
    if code == u32::MAX || code > i32::MAX as u32 {
        None
    } else {
        Some(code as i32)
    }
}

fn sanitized_env() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (key, value) in std::env::vars() {
        if key.len() >= 8 && key[..8].eq_ignore_ascii_case("ACOWORK_") {
            continue;
        }
        if value.is_empty() {
            continue;
        }
        // Windows env keys are case-insensitive; match the allowlist the same way.
        if ENV_ALLOWLIST
            .iter()
            .any(|allowed| key.eq_ignore_ascii_case(allowed))
        {
            out.insert(key, value);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_strips_acowork_secrets() {
        // SAFETY: test-only env mutation; single-threaded test process.
        unsafe {
            std::env::set_var("ACOWORK_NODE_TOKEN", "secret");
        }
        let env = sanitized_env();
        assert!(
            env.keys()
                .all(|k| !k.eq_ignore_ascii_case("ACOWORK_NODE_TOKEN")),
            "ACOWORK_* must never reach the interactive shell"
        );
        // PATH (any casing) stays when the parent has one — Windows uses `Path`.
        assert!(
            env.keys().any(|k| k.eq_ignore_ascii_case("PATH")),
            "PATH should survive the allowlist"
        );
        unsafe {
            std::env::remove_var("ACOWORK_NODE_TOKEN");
        }
    }
}
