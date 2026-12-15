//! On-device smoke for ADR-AND-005 PTY (no Gateway).
//!
//!   . .\scripts\android-ndk-env.ps1
//!   cargo build -p acowork-android --example shell_pty_smoke --release --target aarch64-linux-android
//!   adb push <…>/shell_pty_smoke /data/local/tmp/
//!   adb shell /data/local/tmp/shell_pty_smoke

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use acowork_android::node::shell::ShellProgram;

fn main() {
    let sh = PathBuf::from("/system/bin/sh");
    if !sh.is_file() {
        eprintln!("FAIL: /system/bin/sh missing");
        std::process::exit(2);
    }
    let program = ShellProgram {
        program: sh,
        args: Vec::new(),
        display_name: "mksh".into(),
    };
    println!("program  {}", program.program.display());

    // Mode A: `-c` through a PTY — proves openpty + spawn + read.
    let a = run_via_pty(
        &program,
        Some(vec!["-c".into(), "id -u; echo __SMOKE_OK__".into()]),
        None,
    );
    println!("--- mode A (-c through PTY) ---");
    print_diag(&a);
    if accept(&a) {
        return;
    }

    // Mode B: interactive write after settle.
    let b = run_via_pty(
        &program,
        Some(vec!["-i".into()]),
        Some(b"id -u\necho __SMOKE_OK__\nexit\n"),
    );
    println!("--- mode B (interactive -i) ---");
    print_diag(&b);
    if accept(&b) {
        return;
    }

    eprintln!("FAIL: neither mode produced a non-root smoke marker");
    std::process::exit(1);
}

struct Capture {
    text: String,
    hex: String,
    bytes: usize,
}

fn print_diag(c: &Capture) {
    println!("bytes={} text_len={}", c.bytes, c.text.len());
    println!("hex: {}", c.hex);
    println!("text:\n{}", c.text);
}

fn accept(c: &Capture) -> bool {
    if !c.text.contains("__SMOKE_OK__") {
        return false;
    }
    if c.text.lines().any(|l| l.trim() == "0") {
        eprintln!("FAIL: PTY ran as root — ADR-AND-005 forbids this");
        std::process::exit(1);
    }
    if c.text.lines().any(|l| l.trim() == "2000") {
        eprintln!("PASS: PTY as uid 2000 (non-root)");
    } else {
        eprintln!("PASS: PTY I/O ok (smoke marker; uid line not parsed)");
    }
    std::process::exit(0);
}

fn run_via_pty(
    program: &ShellProgram,
    args: Option<Vec<String>>,
    stdin_bytes: Option<&'static [u8]>,
) -> Capture {
    let pty_system = portable_pty::native_pty_system();
    let pair = pty_system
        .openpty(portable_pty::PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("openpty");

    let mut cmd = portable_pty::CommandBuilder::new(program.program.to_string_lossy().as_ref());
    if let Some(args) = args.as_ref() {
        cmd.args(args.iter().map(|s| s.as_str()));
    }
    cmd.env_clear();
    cmd.env("PATH", "/system/bin:/system/xbin:/vendor/bin");
    cmd.env("HOME", "/data/local/tmp");
    cmd.env("TERM", "xterm-256color");
    cmd.env("USER", "shell");

    let mut child = pair.slave.spawn_command(cmd).expect("spawn shell");
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader().expect("reader");
    let mut writer = pair.master.take_writer().expect("writer");

    if let Some(bytes) = stdin_bytes {
        std::thread::sleep(Duration::from_millis(250));
        let _ = writer.write_all(bytes);
        let _ = writer.flush();
    }

    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut raw = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(12).any(|w| w == b"__SMOKE_OK__") {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(raw);
    });

    let raw = rx.recv_timeout(Duration::from_secs(6)).unwrap_or_default();
    let _ = child.try_wait();

    let hex: String = raw
        .iter()
        .take(240)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    Capture {
        bytes: raw.len(),
        hex,
        text: String::from_utf8_lossy(&raw).into_owned(),
    }
}
