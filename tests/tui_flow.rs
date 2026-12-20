// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
#[path = "common/view.rs"]
mod view;
use ix_signet::{
    keys::{KeyType, SignerMode},
    openssh::{KeyUse, OpenSsh},
    tui::TerminalOwner,
};
use ix_trace_rs::trace;
use std::{
    io::{Read, Write},
    path::Path,
    sync::mpsc,
    time::{Duration, Instant},
};
use view::{snapshot, ViewDriver, ENTER, ESCAPE, INTERRUPT};

#[test]
#[trace(
    "FR-007-AC-1",
    "FR-007-AC-7",
    "FR-007-AC-8",
    "FR-007-AC-9",
    "FR-005-AC-17"
)]
fn escape_in_real_forms_choices_confirmation_and_session_picker_is_neutral_back() {
    let home = tempfile::tempdir().unwrap();
    let pair = portable_pty::native_pty_system()
        .openpty(portable_pty::PtySize {
            rows: 32,
            cols: 100,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    // A saved session for the picker, made outside the wizard.
    let fixture = common::Fixture::new();
    let saved = ix_signet::workflow::import_request(
        &home.path().join("sessions"),
        &fixture.tool,
        &fixture.policy,
        ix_signet::statement::Request::new(fixture.live(), ix_signet::statement::Profile::FullV2)
            .unwrap(),
    )
    .unwrap()
    .record()
    .session_id;
    let mut command = portable_pty::CommandBuilder::new(env!("CARGO_BIN_EXE_signet"));
    command.arg("--home");
    command.arg(home.path());
    command.env("HOME", home.path());
    command.env("TERM", "xterm-256color");
    command.env_remove("NO_COLOR");
    let mut child = pair.slave.spawn_command(command).unwrap();
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut buffer = [0; 8192];
        while let Ok(n) = reader.read(&mut buffer) {
            if n == 0 || tx.send(buffer[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut output = Vec::new();
    // These are actual wizard routes. Confirmation states the tier before any
    // session or key exists, and Esc there leaves nothing behind.
    for (step, (marker, keys)) in [
        ("Not configured", "\r"),
        ("Signing method", "\x1b"),
        ("Not configured", "\r"),
        ("Signing method", "\r"),
        ("single hybrid key", "\x1b"),
        ("Not configured", "\r"),
        ("Signing method", "\r\r"),
        ("Your public name", "\x1b"),
        ("Not configured", "\r"),
        ("Signing method", "\r\roperator\r\r"),
        ("key type ed25519, tier", "\x1b"),
        ("Not configured", "\r"),
        ("Signing method", "\x1b[D"),
        (
            if cfg!(target_os = "linux") {
                "Fingerprint · Linux TPM"
            } else if cfg!(any(target_os = "macos", windows)) {
                "Required · companion"
            } else {
                "YubiKey · no required touch"
            },
            "\x1b",
        ),
        ("Not configured", "jj\r"),
        ("Choose a session", "\x1b"),
        ("Not configured", "\x1b"),
    ]
    .into_iter()
    .enumerate()
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !complete_screen(&output).text.contains(marker) {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                panic!(
                    "wizard did not reach {marker}: {}",
                    complete_screen(&output).text
                );
            }
            if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(100)) {
                output.extend(chunk);
            }
        }
        if matches!(step, 0 | 3 | 7) {
            // Wait for a second complete frame. Idle forms keep a still header
            // while the main view can shimmer inside the ring.
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut initial: Option<ScreenCapture> = None;
            let first_frame_len = output.len();
            loop {
                let screen = complete_screen(&output);
                if screen.text.contains(marker) && (step != 0 || screen.art.len() > 150) {
                    if let Some(first) = &initial {
                        let mask = |capture: &ScreenCapture| {
                            capture
                                .art
                                .iter()
                                .map(|p| (p.row, p.column, p.glyph))
                                .collect::<Vec<_>>()
                        };
                        assert_eq!(
                            mask(first),
                            mask(&screen),
                            "idle shimmer moved signet face/band dots"
                        );
                        if step == 0 {
                            assert!(
                                screen.art.iter().all(|p| p.foreground.is_some()),
                                "color frame omitted RGB art evidence"
                            );
                            if first.art != screen.art {
                                break;
                            }
                        } else if output[first_frame_len..]
                            .windows(6)
                            .any(|w| w == b"\x1b[?25l")
                        {
                            assert_eq!(first.text, screen.text, "idle form changed");
                            break;
                        }
                    } else {
                        initial = Some(screen);
                    }
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("idle complete color frame did not advance at {marker}");
                }
                if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(100)) {
                    output.extend(chunk);
                }
            }
        }
        writer.write_all(keys.as_bytes()).unwrap();
        writer.flush().unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("wizard did not exit after dashboard Esc");
        }
        if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(100)) {
            output.extend(chunk);
        }
    };
    drop(writer);
    drop(pair.master);
    reader.join().unwrap();
    assert!(status.success());
    let output = String::from_utf8_lossy(&output);
    assert!(
        !output.contains("ATTENTION"),
        "Back produced an error view: {output}"
    );
    assert!(!output.contains("Operation needs attention"));
    let ids = ix_signet::workflow::list(&home.path().join("sessions")).unwrap();
    assert_eq!(ids.len(), 1, "an abandoned confirmation created a session");
    let session = ix_signet::session::Session::open(&home.path().join("sessions"), saved).unwrap();
    assert_eq!(
        session.stage(),
        ix_signet::session::Stage::Sign(ix_signet::session::SignStage::NotStarted)
    );
    assert!(!home.path().join("policy").exists());
}

fn complete_screen(output: &[u8]) -> ScreenCapture {
    // Ratatui finishes each draw by hiding the cursor. Ignore partial writes:
    // receiving the rest of one frame is not evidence of idle animation.
    let end = output
        .windows(6)
        .rposition(|bytes| bytes == b"\x1b[?25l")
        .map(|start| start + 6)
        .unwrap_or(0);
    terminal_screen(&output[..end])
}

// Crossterm renders cell differences with absolute cursor moves and SGR. Read
// those cells rather than searching raw chunks, which can omit unchanged letters.
fn terminal_screen(output: &[u8]) -> ScreenCapture {
    let mut cells = vec![vec![' '; 100]; 32];
    let mut colors = vec![vec![None; 100]; 32];
    let mut foreground = None;
    let (mut row, mut column) = (0usize, 0usize);
    let text = String::from_utf8_lossy(output);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next() == Some('[') {
                let mut parameters = String::new();
                for code in chars.by_ref() {
                    if ('@'..='~').contains(&code) {
                        if code == 'H' {
                            let mut positions = parameters.split(';');
                            row = positions
                                .next()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1)
                                .saturating_sub(1);
                            column = positions
                                .next()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1)
                                .saturating_sub(1);
                        }
                        if code == 'm' {
                            set_foreground(&parameters, &mut foreground);
                        }
                        break;
                    }
                    parameters.push(code);
                }
            }
        } else if c >= ' ' && !c.is_control() {
            if let Some(cell) = cells.get_mut(row).and_then(|line| line.get_mut(column)) {
                *cell = c;
                if let Some(color) = colors.get_mut(row).and_then(|line| line.get_mut(column)) {
                    *color = foreground;
                }
            }
            column = column.saturating_add(1);
        }
    }
    let text = cells
        .iter()
        .flat_map(|row| row.iter().copied().chain(['\n']))
        .collect();
    let mut art = Vec::new();
    for (row, line) in cells.iter().enumerate() {
        for (column, glyph) in line.iter().enumerate() {
            if ('\u{2801}'..='\u{28ff}').contains(glyph) {
                art.push(ColoredDot {
                    row,
                    column,
                    glyph: *glyph,
                    foreground: colors[row][column],
                });
            }
        }
    }
    ScreenCapture { text, art }
}
#[derive(Debug, Eq, PartialEq)]
struct ColoredDot {
    row: usize,
    column: usize,
    glyph: char,
    foreground: Option<[u8; 3]>,
}
struct ScreenCapture {
    text: String,
    art: Vec<ColoredDot>,
}
fn set_foreground(parameters: &str, foreground: &mut Option<[u8; 3]>) {
    let mut values = parameters.split(';').filter_map(|s| s.parse::<u16>().ok());
    while let Some(code) = values.next() {
        match code {
            0 | 39 => *foreground = None,
            38 | 48 => match values.next() {
                Some(2) => {
                    let channels = [values.next(), values.next(), values.next()];
                    if code == 38 {
                        *foreground = match channels {
                            [Some(r), Some(g), Some(b)] => {
                                match (u8::try_from(r), u8::try_from(g), u8::try_from(b)) {
                                    (Ok(r), Ok(g), Ok(b)) => Some([r, g, b]),
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                    }
                }
                Some(5) => {
                    values.next();
                    if code == 38 {
                        *foreground = None;
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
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
            OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap()
        };
        if mode == "spawn_failure" {
            std::fs::remove_file(&missing).unwrap();
        }
        let key = Path::new(&directory).join("key");
        let result = owner.with_child(|| {
            assert!(!crossterm::terminal::is_raw_mode_enabled().unwrap());
            let software = || {
                let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
                tool.signer_capability(KeyType::Ed25519, SignerMode::Software)
                    .unwrap()
            };
            let use_key = KeyUse {
                mode: SignerMode::Software,
                key_type: KeyType::Ed25519,
                handle: &key,
            };
            let run = |command: ix_signet::Result<std::process::Command>| {
                command.map(|mut command| command.status().expect("child starts").code())
            };
            match mode.as_str() {
                // The removed tool cannot be started at all.
                "spawn_failure" => tool.fingerprint(&key).map(|_| None),
                // No key exists, so the real signing child fails.
                "failure" => run(tool.signing_command(
                    &software(),
                    use_key,
                    &Path::new(&directory).join("payload"),
                    "git",
                )),
                _ => run(tool.generation_command(&software(), use_key)),
            }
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
        assert_eq!(
            text.matches("\x1b[?1049h").count(),
            1,
            "re-entered the alternate screen"
        );
        assert_eq!(
            text.matches("\x1b[?1049l").count(),
            1,
            "left the alternate screen during handoff"
        );
        assert!(
            !text.contains("SYNTHETIC_TEST_PASSPHRASE_ONLY"),
            "OpenSSH echoed the synthetic passphrase"
        );
    }
}

const SIGNET: &str = env!("CARGO_BIN_EXE_signet");
const PASSPHRASE: &str = "SYNTHETIC_TEST_PASSPHRASE_ONLY";

fn typed(text: &str) -> String {
    format!("{text}{ENTER}")
}
fn home_of(directory: &tempfile::TempDir) -> std::path::PathBuf {
    std::fs::canonicalize(directory.path())
        .unwrap()
        .join("home")
}
fn imported(fixture: &common::Fixture, home: &Path) -> uuid::Uuid {
    ix_signet::workflow::import_request(
        &home.join("sessions"),
        &fixture.tool,
        &fixture.policy,
        ix_signet::statement::Request::new(fixture.live(), ix_signet::statement::Profile::FullV2)
            .unwrap(),
    )
    .unwrap()
    .record()
    .session_id
}

/// PM-150 and PM-152: a menu action runs through choices, a field, a
/// confirmation and the handoff to OpenSSH, and back to a result.
#[test]
#[trace(
    "FR-007-AC-1",
    "FR-007-AC-3",
    "FR-007-AC-4",
    "FR-007-AC-10",
    "FR-007-AC-15"
)]
fn a_menu_action_runs_through_input_confirmation_and_handoff() {
    let directory = tempfile::tempdir().unwrap();
    let home = home_of(&directory);
    let mut view = ViewDriver::launch(SIGNET, &home, &[]);
    view.step("Not configured", ENTER);
    view.step("Signing method", "\r\r");
    view.step("Your public name", "operator\r\r");
    view.step("Continue to OpenSSH", ENTER);
    view.prompt("Enter passphrase", &typed(PASSPHRASE));
    view.prompt("Enter same passphrase again", &typed(PASSPHRASE));
    let screen = view.see("Signer enrolled");
    let enrolled = ix_signet::workflow::signer_enrollment(&ix_signet::identity::LocalPolicy::new(
        &home.join("policy"),
    ))
    .unwrap();
    let fingerprint = &enrolled.keys().primary().fingerprint;
    assert!(
        screen
            .lines()
            .any(|line| line.contains("Primary fingerprint") && line.contains(fingerprint)),
        "{screen}"
    );
    view.send(ESCAPE);
    assert!(view.ended());
    assert!(matches!(
        ix_signet::workflow::policy_overview(&ix_signet::identity::LocalPolicy::new(
            &home.join("policy")
        )),
        ix_signet::workflow::PolicyOverview::Signer(principal) if principal == "operator"
    ));
}

/// PM-151: an action the core does not offer shows its code and layer and
/// changes nothing. A verifier policy is shown as trust, not as damage.
#[test]
#[trace("FR-007-AC-9", "FR-007-AC-10", "FR-006-AC-10", "FR-014-AC-3")]
fn a_refused_action_shows_the_core_code_and_layer() {
    let fixture = common::Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let home = home_of(&directory);
    ix_signet::session::private_dir(&home, ix_signet::ErrorLayer::Policy).unwrap();
    let public = directory.path().join("public.json");
    ix_signet::workflow::export_trust(&fixture.policy, &public).unwrap();
    ix_signet::workflow::import_trust(
        &ix_signet::identity::LocalPolicy::new(&home.join("policy")),
        &fixture.tool,
        &public,
        &ix_signet::workflow::Expectation {
            fingerprint: fixture.fingerprint(),
            mode: SignerMode::Software,
            declared_class: ix_signet::openssh::AuthenticatorClass::Software,
            companion_fingerprint: None,
        },
        &ix_signet::statement::digest(&std::fs::read(&public).unwrap()),
    )
    .unwrap();
    let before = snapshot(&home);
    let mut view = ViewDriver::launch(SIGNET, &home, &[]);
    let screen = view.see("Trusts");
    assert!(screen.contains("› Verify response"), "{screen}");
    assert!(!screen.contains("ATTENTION"));
    assert!(!screen.contains("Set up signing"));
    assert!(!screen.contains("Sign request"));
    view.send("jjjj\r");
    let summary = view.see("SIGNING OPTIONS");
    assert!(
        summary.contains("Trusts") && summary.contains("› Verify response"),
        "{summary}"
    );
    assert!(
        !summary.contains("policy/policy") && summary.contains("ssh-keygen"),
        "{summary}"
    );
    view.send("\x1bOQ");
    let screen = view.see("UNAVAILABLE ACTIONS");
    assert!(
        screen.contains("policy/policy: enroll is not offered"),
        "{screen}"
    );
    assert!(screen.contains("import_request is not offered"), "{screen}");
    view.send(ESCAPE);
    assert!(view.ended());
    assert_eq!(snapshot(&home), before);
}

/// PM-153: a session that changed after it was listed is refused with the
/// core's code, and a declined confirmation changes nothing.
#[test]
#[trace("FR-012-AC-2", "FR-007-AC-10", "FR-007-AC-12")]
fn a_session_changed_since_it_was_listed_is_refused() {
    let fixture = common::Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let home = home_of(&directory);
    let id = imported(&fixture, &home);
    let root = home.join("sessions");
    let policy = fixture.policy.directory().to_str().unwrap().to_owned();
    let mut view = ViewDriver::launch(SIGNET, &home, &["--policy", &policy]);
    // Sign a request: the listed session, then Back at the confirmation.
    view.step("Configured as", "j\r");
    view.step("Choose what to sign", "j\r");
    let before = snapshot(&root);
    view.step("Review the exact request", "j\r");
    view.see("Configured as");
    assert_eq!(snapshot(&root), before);
    // The same row after somebody else signed it.
    view.send("j\r");
    view.see("Choose what to sign");
    let mut session = ix_signet::session::Session::open(&root, id).unwrap();
    fixture.sign_session(&mut session).unwrap();
    drop(session);
    let signed = snapshot(&root);
    view.send("j\r");
    view.see("interrupted/session: ");
    view.send(ESCAPE);
    assert!(view.ended());
    assert_eq!(snapshot(&root), signed);
}

/// PM-156: Ctrl-C leaves from every state in which the view reads, without
/// typing a character or changing anything.
#[test]
#[trace("FR-007-AC-13")]
fn ctrl_c_leaves_from_every_reading_state_and_changes_nothing() {
    let fixture = common::Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let home = home_of(&directory);
    imported(&fixture, &home);
    let policy = fixture.policy.directory().to_str().unwrap().to_owned();
    let before = (snapshot(&home), snapshot(fixture.policy.directory()));
    let states: [(&str, &[(&str, &str)]); 4] = [
        ("Configured as", &[]),
        // choosing
        ("Choose what to sign", &[("Configured as", "j\r")]),
        // entering
        (
            "Request file path",
            &[("Configured as", "j\r"), ("Choose what to sign", ENTER)],
        ),
        // confirming
        (
            "Review the exact request",
            &[("Configured as", "j\r"), ("Choose what to sign", "j\r")],
        ),
    ];
    for (state, route) in states {
        let mut view = ViewDriver::launch(SIGNET, &home, &["--policy", &policy]);
        for &(marker, keys) in route {
            view.step(marker, keys);
        }
        view.step(state, INTERRUPT);
        assert!(view.ended(), "{state}");
        assert_eq!(
            (snapshot(&home), snapshot(fixture.policy.directory())),
            before,
            "{state}"
        );
    }
}

/// PM-249 from the view: a file replaced while the preview is on screen is not
/// written.
#[test]
#[trace("FR-014-AC-5")]
fn a_file_swapped_under_the_confirmation_is_refused() {
    let fixture = common::Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let home = home_of(&directory);
    let base = home.parent().unwrap();
    let public = base.join("public.json");
    ix_signet::workflow::export_trust(&fixture.policy, &public).unwrap();
    let policy = base.join("receiver");
    let arguments = ["--policy", policy.to_str().unwrap()];
    let mut view = ViewDriver::launch(SIGNET, &home, &arguments);
    view.see("Not configured");
    view.send("jjjj\r");
    view.step("Enrollment file", &typed(public.to_str().unwrap()));
    view.step("Primary fingerprint", &typed(fixture.fingerprint()));
    view.send("\r\r\r\r");
    view.see("Trust these keys");
    // The same keys for another principal, as an exchanged download would be.
    let swapped = std::fs::read_to_string(&public)
        .unwrap()
        .replace("operator", "intruder");
    std::fs::write(&public, swapped).unwrap();
    view.send(ENTER);
    let screen = view.see("identity/identity: ");
    assert!(screen.contains("not the one previewed"), "{screen}");
    view.send(ESCAPE);
    assert!(view.ended());
    assert!(!policy.exists());
}

#[test]
#[trace("FR-007-AC-17", "FR-007-AC-18", "NFR-001-AC-2")]
fn add_cancel_and_switch_preserve_both_signers() {
    let directory = tempfile::tempdir().unwrap();
    let home = home_of(&directory);
    let mut view = ViewDriver::in_color(SIGNET, &home, &[]);
    view.step("Not configured", ENTER);
    let enroll = |view: &mut ViewDriver, name: &str| {
        view.step("Signing method", "\r\r");
        view.step("Your public name", &format!("{name}\r\r"));
        view.step("Continue to OpenSSH", ENTER);
        view.see_prompt("Protect your key");
        view.see_prompt("Ctrl+C  Cancel");
        // The foreground/background and focus bar must be *at* the
        // OpenSSH input cursor, after the footer and before its live prompt.
        view.see_prompt("\x1b[4A\r\x1b[48;2;29;44;52m\x1b[38;2;232;239;246m\x1b[K\x1b[38;2;121;229;192m▎  \x1b[38;2;232;239;246m");
        view.prompt("Enter passphrase", &typed(PASSPHRASE));
        view.prompt("Enter same passphrase again", &typed(PASSPHRASE));
        view.see("Signer enrolled");
    };
    enroll(&mut view, "first");
    let original = snapshot(&home);
    view.send("m");
    let listing = view.see("Register a new key set");
    assert_eq!(listing.matches("Manage keys").count(), 1, "{listing}");
    assert!(!listing.contains("SELECT") && !listing.contains("Switching lasts"));
    assert!(listing
        .lines()
        .take(6)
        .any(|line| line.contains("Register a new key set")));
    view.send("j\r");
    view.step("Signing method", ESCAPE);
    view.see("Configured as");
    assert_eq!(original, snapshot(&home));
    view.send("m");
    view.step("Register a new key set", "j\r");
    enroll(&mut view, "second");
    view.send("m");
    view.step("Default · first", ENTER);
    let details = view.see("Use this key set");
    assert!(details.contains("SHA256:"), "{details}");
    assert!(
        details.contains("Switching lasts until you quit"),
        "{details}"
    );
    view.step("Use this key set", ENTER);
    assert!(view.see("Configured as").contains("first"));
    view.send("m");
    view.step("Active · Default", "j\r");
    view.step("Use this key set", ENTER);
    assert!(view.see("Configured as").contains("second"));
    view.send(ESCAPE);
    assert!(view.ended());
    let set = std::fs::read_dir(home.join("key-sets"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let policy = set.join("policy");
    let preserved = snapshot(&home);
    assert!(original.iter().all(|entry| preserved.contains(entry)));
    let first = ix_signet::workflow::list(&home.join("sessions")).unwrap()[0].session_id;
    let second = ix_signet::workflow::list(&set.join("sessions")).unwrap()[0].session_id;
    let check_sessions = |view: &mut ViewDriver, expected: uuid::Uuid, other: uuid::Uuid| {
        view.send("jjj\r");
        let rows = view.see("Choose a session");
        assert!(rows.contains(&expected.to_string()[..8]), "{rows}");
        assert!(!rows.contains(&other.to_string()[..8]), "{rows}");
        view.send(ESCAPE);
        view.see("Configured as");
    };
    let mut explicit = ViewDriver::launch(SIGNET, &home, &["--policy", policy.to_str().unwrap()]);
    assert!(explicit.see("Configured as").contains("second"));
    check_sessions(&mut explicit, second, first);
    explicit.send("m");
    let listing = explicit.see("Register a new key set");
    assert_eq!(listing.matches("second").count(), 1, "{listing}");
    assert!(listing.contains("Default · first"), "{listing}");
    explicit.send(ENTER);
    explicit.step("Use this key set", ENTER);
    assert!(explicit.see("Configured as").contains("first"));
    check_sessions(&mut explicit, first, second);
    explicit.send(ESCAPE);
    assert!(explicit.ended());
    let mut reopened = ViewDriver::launch(SIGNET, &home, &[]);
    assert!(reopened.see("Configured as").contains("first"));
    reopened.send(ESCAPE);
    assert!(reopened.ended());
}
