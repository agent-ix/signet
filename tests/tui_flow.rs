// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use crossterm::event::KeyCode;
use ix_signet::{
    openssh::{OpenSsh, PromptMode, SignerMode},
    tui::{self, Dashboard, TerminalOwner},
};
use ix_trace_rs::trace;
use ratatui::{backend::TestBackend, style::Color, Terminal};
use std::{
    io::{Read, Write},
    path::Path,
    sync::mpsc,
    time::{Duration, Instant},
};
#[test]
#[trace("FR-007-AC-1", "FR-007-AC-2")]
fn navigation_semantic_color_and_progress_render_consistently() {
    let mut app = Dashboard {
        detail: "Start with Setup.\nOne clear next action.".into(),
        ..Dashboard::default()
    };
    assert_eq!(app.key(KeyCode::Down), None);
    assert_eq!(app.selected, 1);
    app.key(KeyCode::Char('k'));
    assert_eq!(app.selected, 0);
    assert_eq!(app.key(KeyCode::Enter), Some(0));
    assert_eq!(app.key(KeyCode::Esc), Some(7));
    let mut terminal = Terminal::new(TestBackend::new(100, 32)).unwrap();
    terminal.draw(|frame| tui::draw(frame, &app)).unwrap();
    let buffer = terminal.backend().buffer();
    let text = buffer
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect::<String>();
    assert!(text.contains("S I G N E T"));
    assert!(text.contains("NEXT ACTION"));
    assert!(buffer.content().iter().all(|cell| cell.fg == Color::Reset));
    app.color = true;
    app.busy = true;
    terminal.draw(|frame| tui::draw(frame, &app)).unwrap();
    assert!(terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .any(|cell| cell.fg == Color::Cyan));
    let first = terminal.backend().buffer().clone();
    app.tick = 1;
    terminal.draw(|frame| tui::draw(frame, &app)).unwrap();
    assert_ne!(&first, terminal.backend().buffer());
    assert_eq!(
        tui::safe_text("untrusted\x1b[31m\rforged"),
        "untrusted\\u{1b}[31m\\rforged"
    );
}
#[test]
#[trace("FR-007-AC-3", "FR-007-AC-4", "NFR-001-AC-2", "NFR-001-M-1")]
fn terminal_owner_restores_after_real_masked_prompt_success_failure_and_cancel() {
    if let Ok(mode) = std::env::var("SIGNET_PTY_TEST_MODE") {
        let directory = std::env::var("SIGNET_PTY_TEST_DIRECTORY").unwrap();
        let mut owner = TerminalOwner::enter().unwrap();
        assert!(crossterm::terminal::is_raw_mode_enabled().unwrap());
        let missing = Path::new(&directory).join("removed-tool");
        if mode == "spawn_failure" {
            std::fs::copy("/usr/bin/false", &missing).unwrap();
        }
        let tool = if mode == "spawn_failure" {
            OpenSsh::new(&missing).unwrap()
        } else {
            OpenSsh::new(Path::new(if mode == "failure" {
                "/usr/bin/false"
            } else {
                "/usr/bin/ssh-keygen"
            }))
            .unwrap()
        };
        if mode == "spawn_failure" {
            std::fs::remove_file(&missing).unwrap();
        }
        let key = Path::new(&directory).join("key");
        let result = owner.with_child(|| {
            assert!(!crossterm::terminal::is_raw_mode_enabled().unwrap());
            tool.generate(SignerMode::Software, &key, PromptMode::LocalTerminal)
        });
        assert!(crossterm::terminal::is_raw_mode_enabled().unwrap());
        if mode == "spawn_failure" {
            assert_eq!(result.unwrap_err().code, ix_signet::ErrorCode::Unavailable);
        } else if mode == "success" {
            assert_eq!(result.unwrap(), Some(0));
        } else {
            assert_ne!(result.unwrap(), Some(0));
        }
        drop(owner);
        assert!(!crossterm::terminal::is_raw_mode_enabled().unwrap());
        println!("SIGNET_TERMINAL_RESTORED");
        return;
    }
    for mode in ["success", "failure", "cancel", "spawn_failure"] {
        let directory = tempfile::tempdir().unwrap();
        let pair = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows: 32,
                cols: 100,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut cmd = portable_pty::CommandBuilder::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "terminal_owner_restores_after_real_masked_prompt_success_failure_and_cancel",
            "--nocapture",
            "--test-threads=1",
        ]);
        cmd.env("SIGNET_PTY_TEST_MODE", mode);
        cmd.env("SIGNET_PTY_TEST_DIRECTORY", directory.path());
        cmd.env("TERM", "xterm-256color");
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let (tx, rx) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buffer[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut output = Vec::new();
        let mut answered = 0;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(chunk) => output.extend(chunk),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            let text = String::from_utf8_lossy(&output);
            if answered == 0 && text.contains("Enter passphrase") {
                writer
                    .write_all(if mode == "cancel" {
                        b"\x03"
                    } else {
                        b"SYNTHETIC_TEST_PASSPHRASE_ONLY\r"
                    })
                    .unwrap();
                writer.flush().unwrap();
                answered = 1;
            }
            if mode == "success" && answered == 1 && text.contains("Enter same passphrase again") {
                writer
                    .write_all(b"SYNTHETIC_TEST_PASSPHRASE_ONLY\r")
                    .unwrap();
                writer.flush().unwrap();
                answered = 2;
            }
            if text.contains("SIGNET_TERMINAL_RESTORED") {
                break;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                panic!("terminal child exceeded deadline in {mode}");
            }
        }
        let status = child.wait().unwrap();
        drop(writer);
        drop(pair.master);
        reader.join().unwrap();
        assert!(
            status.success(),
            "terminal probe failed in {mode}: {}",
            String::from_utf8_lossy(&output)
                .replace("SYNTHETIC_TEST_PASSPHRASE_ONLY", "<synthetic-redacted>")
        );
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("SIGNET_TERMINAL_RESTORED"),
            "terminal restoration marker missing in {mode}"
        );
        assert!(
            !text.contains("SYNTHETIC_TEST_PASSPHRASE_ONLY"),
            "OpenSSH echoed the synthetic passphrase"
        );
    }
}
