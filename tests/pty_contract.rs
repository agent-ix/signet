// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Prompt ownership and durable workflow behavior in a pseudo-terminal.
#![cfg(unix)]
mod common;

use common::Fixture;
use ix_signet::attempt::FailureClass;
use ix_signet::enrollment::{EnrollmentPlan, KeyRequest};
use ix_signet::identity::{IdentityPolicy, LocalPolicy};
use ix_signet::keys::SignerMode;
use ix_signet::session::{EnrollStage, SessionView, SignStage, Stage};
use ix_signet::statement::{Statement, StatementFields};
use ix_signet::workflow;
use ix_trace_rs::trace;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Not a secret: it protects throwaway keys inside a temporary directory.
const PASSPHRASE: &str = "SYNTHETIC_TEST_PASSPHRASE_ONLY";

/// Answer the `n`th occurrence of a prompt with the given bytes.
type Answer<'a> = (&'a str, &'a [u8]);

/// Run `command` on its own terminal, answering prompts in order, and return
/// its exit success and everything the terminal showed.
fn on_terminal(command: CommandBuilder, answers: &[Answer<'_>]) -> (bool, String) {
    on_terminal_with(command, answers, |_| {})
}
/// [`on_terminal`] calling `before` with the answer's index just before the
/// answer is written.
fn on_terminal_with(
    command: CommandBuilder,
    answers: &[Answer<'_>],
    mut before: impl FnMut(usize),
) -> (bool, String) {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 40,
            cols: 200,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();
    let mut child = pair.slave.spawn_command(command).unwrap();
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().unwrap();
    let mut writer = pair.master.take_writer().unwrap();
    let (sender, receiver) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buffer) {
            if n == 0 || sender.send(buffer[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut output = Vec::new();
    let mut pending = answers.iter().enumerate();
    let mut next = pending.next();
    // Output before this offset has already answered a prompt.
    let mut seen = 0;
    loop {
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(chunk) => output.extend(chunk),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if let Some((index, (prompt, bytes))) = next {
            if let Some(at) = find(&output[seen..], prompt.as_bytes()) {
                seen += at + prompt.len();
                // OpenSSH turns echo off after it writes the prompt.
                std::thread::sleep(Duration::from_millis(200));
                before(index);
                writer.write_all(bytes).unwrap();
                writer.flush().unwrap();
                next = pending.next();
            }
        }
        if child.try_wait().unwrap().is_some() {
            while let Ok(chunk) = receiver.recv_timeout(Duration::from_millis(100)) {
                output.extend(chunk);
            }
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("timed out: {}", redacted(&output));
        }
    }
    let status = child.wait().unwrap();
    drop(writer);
    drop(pair.master);
    thread.join().unwrap();
    assert!(next.is_none(), "unanswered prompt: {}", redacted(&output));
    let text = String::from_utf8_lossy(&output).into_owned();
    assert!(!text.contains(PASSPHRASE), "a passphrase was echoed");
    (status.success(), text)
}
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
fn redacted(output: &[u8]) -> String {
    String::from_utf8_lossy(output).replace(PASSPHRASE, "<redacted>")
}
fn signet(home: &Path, arguments: &[&str]) -> CommandBuilder {
    let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_signet"));
    command.arg("--home");
    command.arg(home);
    command.args(arguments);
    command.env("TERM", "xterm-256color");
    command.env("NO_COLOR", "1");
    command.env_remove("SIGNET_HOME");
    command.env_remove("SIGNET_KEYGEN");
    command
}
const ENROLL: [&str; 5] = ["enroll", "--principal", "operator", "--mode", "software"];
fn typed(text: &str) -> Vec<u8> {
    format!("{text}\r").into_bytes()
}
/// The one session under `home`.
fn only_session(home: &Path) -> SessionView {
    let root = home.join("sessions");
    let listed = workflow::list(&root).unwrap();
    assert_eq!(listed.len(), 1);
    SessionView::read(&root, listed[0].session_id).unwrap()
}
struct Home {
    directory: tempfile::TempDir,
    path: PathBuf,
}
impl Home {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(directory.path()).unwrap();
        Self { directory, path }
    }
    /// Enroll one passphrase-protected software key through the prompts.
    fn enrolled() -> Self {
        let home = Self::new();
        let passphrase = typed(PASSPHRASE);
        let (success, text) = on_terminal(
            signet(&home.path, &ENROLL),
            &[
                ("Enter passphrase", &passphrase),
                ("Enter same passphrase", &passphrase),
            ],
        );
        assert!(success, "enrollment failed: {text}");
        home
    }
    fn policy(&self) -> LocalPolicy {
        LocalPolicy::new(&self.path.join("policy"))
    }
    /// A request file naming this home's enrolled key, made by the command.
    fn request(&self) -> PathBuf {
        let snapshot = self.policy().snapshot().unwrap();
        let now = common::now();
        let statement = Statement::try_from(StatementFields {
            signers: snapshot.enrollment.signers(),
            issued_at: now,
            expires_at: Some(now + 600),
            ..Fixture::new().fields()
        })
        .unwrap();
        let input = self.directory.path().join("statement.json");
        std::fs::write(&input, serde_json::to_vec(statement.fields()).unwrap()).unwrap();
        let request = self.directory.path().join("request.json");
        let created = Command::new(env!("CARGO_BIN_EXE_signet"))
            .arg("--home")
            .arg(&self.path)
            .args(["--json", "request", "--statement"])
            .arg(&input)
            .arg("--output")
            .arg(&request)
            .env_remove("SIGNET_HOME")
            .env_remove("SIGNET_KEYGEN")
            .output()
            .unwrap();
        assert!(created.status.success());
        request
    }
    fn signing_session(&self) -> SessionView {
        let root = self.path.join("sessions");
        let found = workflow::list(&root)
            .unwrap()
            .into_iter()
            .find(|entry| {
                entry
                    .summary
                    .as_ref()
                    .is_some_and(|s| matches!(s.stage, Stage::Sign(_)))
            })
            .expect("a signing session");
        SessionView::read(&root, found.session_id).unwrap()
    }
}
fn json(arguments: &mut Command) -> serde_json::Value {
    let output = arguments.output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

/// PM-020, PM-060 and PM-075: enrollment publishes, a protected key signs
/// through its own prompt, and the receiver accepts the response once.
#[test]
#[trace(
    "FR-005-AC-2",
    "FR-004-AC-3",
    "FR-006-AC-1",
    "FR-006-AC-5",
    "NFR-001-AC-2",
    "FR-002-AC-1",
    "FR-002-AC-2"
)]
fn enrollment_and_signing_through_the_prompts_end_in_one_acceptance() {
    let home = Home::enrolled();
    assert_eq!(
        only_session(&home.path).record().stage(),
        Stage::Enroll(EnrollStage::Published)
    );
    assert!(home.path.join("policy/allowed-signers").exists());
    let request = home.request();
    let response = home.directory.path().join("response.json");
    let (success, text) = on_terminal(
        signet(
            &home.path,
            &[
                "sign",
                "--request",
                request.to_str().unwrap(),
                "--output",
                response.to_str().unwrap(),
            ],
        ),
        &[("Enter passphrase", &typed(PASSPHRASE))],
    );
    assert!(success, "signing failed: {text}");
    assert_eq!(
        home.signing_session().record().stage(),
        Stage::Sign(SignStage::Verified)
    );
    let verify = || {
        Command::new(env!("CARGO_BIN_EXE_signet"))
            .arg("--home")
            .arg(&home.path)
            .args(["--json", "verify", "--audience", "local", "--response"])
            .arg(&response)
            .env_remove("SIGNET_HOME")
            .env_remove("SIGNET_KEYGEN")
            .env_remove("SIGNET_VERIFIER_POLICY")
            .output()
            .unwrap()
    };
    let first = json(
        Command::new(env!("CARGO_BIN_EXE_signet"))
            .arg("--home")
            .arg(&home.path)
            .args(["--json", "status"]),
    );
    assert_eq!(first.as_array().map(Vec::len), Some(2));
    let accepted = verify();
    assert!(accepted.status.success());
    let value: serde_json::Value = serde_json::from_slice(&accepted.stdout).unwrap();
    assert_eq!(value["accepted"], true);
    assert_eq!(value["trusted_display"], false);
    let replay = verify();
    assert_eq!(replay.status.code(), Some(2));
    assert!(replay.stdout.is_empty());
}

/// PM-028: OpenSSH exits unsuccessfully; the attempt is recorded and the
/// session is still reconcilable and archivable.
#[test]
#[trace("FR-005-AC-16", "FR-012-AC-6")]
fn a_failed_enrollment_child_is_an_observed_failure() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    let sessions = home.path.join("sessions");
    let passphrase = typed(PASSPHRASE);
    // OpenSSH asks again rather than refusing a passphrase, so the child is
    // made to fail where it saves the key.
    let (success, text) = on_terminal_with(
        signet(&home.path, &ENROLL),
        &[
            ("Enter passphrase", &passphrase),
            ("Enter same passphrase", &passphrase),
        ],
        |index| {
            if index == 1 {
                let id = workflow::list(&sessions).unwrap()[0].session_id;
                let keys = sessions.join(id.to_string()).join("keys/primary");
                std::fs::set_permissions(keys, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
        },
    );
    assert!(!success, "{text}");
    let session = only_session(&home.path);
    assert_eq!(
        session.record().stage(),
        Stage::Enroll(EnrollStage::ObservedFailure),
        "{text}"
    );
    assert!(!home.path.join("policy").exists());
    let id = session.record().session_id;
    drop(session);
    workflow::archive(&sessions, id).unwrap();
}

/// A wrong key-file passphrase is a signer failure with its own class, never a
/// storage fault.
#[test]
#[trace("FR-012-AC-6", "FR-004-AC-1")]
fn a_wrong_passphrase_is_an_observed_signer_failure() {
    let home = Home::enrolled();
    let request = home.request();
    let (success, text) = on_terminal(
        signet(
            &home.path,
            &["sign", "--request", request.to_str().unwrap()],
        ),
        &[("Enter passphrase", &typed("not the passphrase"))],
    );
    assert!(!success, "{text}");
    let session = home.signing_session();
    assert_eq!(
        session.record().stage(),
        Stage::Sign(SignStage::ObservedFailure)
    );
    assert_eq!(
        session.record().attempt().unwrap().failure_class,
        Some(FailureClass::KeyFileRefused),
        "{text}"
    );
}

/// PM-029 and PM-076: Ctrl-C at a prompt ends the child; this process survives
/// and records that the outcome is unknown.
#[test]
#[trace("FR-006-AC-7", "FR-007-AC-3", "FR-004-AC-21")]
fn ctrl_c_at_a_prompt_is_recorded_as_an_unknown_interaction() {
    let home = Home::new();
    let (success, text) = on_terminal(
        signet(&home.path, &ENROLL),
        &[("Enter passphrase", b"\x03")],
    );
    assert!(!success, "{text}");
    assert_eq!(
        only_session(&home.path).record().stage(),
        Stage::Enroll(EnrollStage::UnknownInteraction),
        "{text}"
    );

    let home = Home::enrolled();
    let request = home.request();
    let (success, text) = on_terminal(
        signet(
            &home.path,
            &["sign", "--request", request.to_str().unwrap()],
        ),
        &[("Enter passphrase", b"\x03")],
    );
    assert!(!success, "{text}");
    let session = home.signing_session();
    assert_eq!(
        session.record().stage(),
        Stage::Sign(SignStage::UnknownInteraction),
        "{text}"
    );
    let id = session.record().session_id;
    drop(session);
    // Retry is the way out, and the second attempt signs.
    let retried = Command::new(env!("CARGO_BIN_EXE_signet"))
        .arg("--home")
        .arg(&home.path)
        .args(["--json", "retry", "--session", &id.to_string()])
        .env_remove("SIGNET_HOME")
        .env_remove("SIGNET_KEYGEN")
        .output()
        .unwrap();
    assert!(retried.status.success());
    let (success, text) = on_terminal(
        signet(&home.path, &["sign", "--session", &id.to_string()]),
        &[("Enter passphrase", &typed(PASSPHRASE))],
    );
    assert!(success, "{text}");
    assert_eq!(
        home.signing_session().record().stage(),
        Stage::Sign(SignStage::Verified)
    );
}

/// The wait limit kills a child still at its prompt, and the terminal that the
/// child had set to hide input is restored.
///
/// PM-077. The test runs itself on a terminal of its own.
#[test]
#[trace("NFR-001-AC-3", "FR-004-AC-1")]
fn an_expired_wait_limit_reaps_the_child_and_restores_the_terminal() {
    use rustix::termios::{tcgetattr, LocalModes};
    const HOME: &str = "SIGNET_WAIT_LIMIT_HOME";
    if let Ok(directory) = std::env::var(HOME) {
        let root = Path::new(&directory).join("sessions");
        let listed = workflow::list(&root).unwrap();
        let entry = listed
            .iter()
            .find(|e| {
                e.summary
                    .as_ref()
                    .is_some_and(|s| matches!(s.stage, Stage::Sign(_)))
            })
            .unwrap();
        let mut session = ix_signet::session::Session::open(&root, entry.session_id).unwrap();
        let tool = ix_signet::openssh::OpenSsh::new(Path::new("/usr/bin/ssh-keygen"))
            .unwrap()
            .with_wait_limit(Duration::from_secs(2));
        let policy = LocalPolicy::new(&Path::new(&directory).join("policy"));
        // PM-065: a zero wait limit admits nothing.
        let never = tool.clone().with_wait_limit(Duration::ZERO);
        let refused = workflow::sign_step(
            &mut session,
            &never,
            &policy,
            ix_signet::session::OperatorAction::Unknown,
        )
        .map(drop)
        .unwrap_err();
        assert_eq!(refused.code, ix_signet::ErrorCode::Terminal);
        assert_eq!(session.stage(), Stage::Sign(SignStage::NotStarted));
        let attempt = workflow::sign_step(
            &mut session,
            &tool,
            &policy,
            ix_signet::session::OperatorAction::Unknown,
        )
        .unwrap();
        let refusal = attempt.refusal.expect("the attempt timed out");
        assert_eq!(refusal.code, ix_signet::ErrorCode::Timeout);
        assert_eq!(refusal.layer, ix_signet::ErrorLayer::Tool);
        assert_eq!(session.stage(), Stage::Sign(SignStage::UnknownInteraction));
        let modes = tcgetattr(std::io::stdin()).unwrap().local_modes;
        assert!(modes.contains(LocalModes::ECHO | LocalModes::ICANON));
        println!("SIGNET_WAIT_LIMIT_CHECKED");
        return;
    }
    let home = Home::enrolled();
    let request = home.request();
    workflow::import_request(
        &home.path.join("sessions"),
        &ix_signet::openssh::OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap(),
        &home.policy(),
        ix_signet::statement::Request::decode(&std::fs::read(request).unwrap()).unwrap(),
    )
    .map(drop)
    .unwrap();
    let mut command = CommandBuilder::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "an_expired_wait_limit_reaps_the_child_and_restores_the_terminal",
        "--nocapture",
        "--test-threads=1",
    ]);
    command.env(HOME, &home.path);
    let (success, text) = on_terminal(command, &[]);
    assert!(success, "{text}");
    assert!(text.contains("SIGNET_WAIT_LIMIT_CHECKED"), "{text}");
    assert!(text.contains("Enter passphrase"), "{text}");
}

/// A publication that fails after generation is finished from the saved
/// session, with the same key and no second prompt.
#[test]
#[trace("FR-004-AC-2", "FR-005-AC-3", "FR-005-AC-16", "FR-006-AC-1")]
fn a_failed_publication_is_finished_without_another_key() {
    let home = Home::new();
    let passphrase = typed(PASSPHRASE);
    let policy = home.path.join("policy");
    let (success, text) = on_terminal_with(
        signet(&home.path, &ENROLL),
        &[
            ("Enter passphrase", &passphrase),
            ("Enter same passphrase", &passphrase),
        ],
        |index| {
            if index == 1 {
                std::fs::write(&policy, b"in the way").unwrap();
            }
        },
    );
    assert!(!success, "{text}");
    let session = only_session(&home.path);
    assert_eq!(
        session.record().stage(),
        Stage::Enroll(EnrollStage::ReadyToPublish),
        "{text}"
    );
    let id = session.record().session_id.to_string();
    drop(session);
    std::fs::remove_file(&policy).unwrap();
    let (success, text) = on_terminal(signet(&home.path, &["enroll", "--session", &id]), &[]);
    assert!(success, "{text}");
    assert!(!text.contains("Enter passphrase"));
    assert!(policy.join("allowed-signers").exists());
    assert_eq!(
        only_session(&home.path).record().stage(),
        Stage::Enroll(EnrollStage::Published)
    );
}

/// PM-244: terminal standard streams are not enough; a prompt needs a
/// controlling terminal. The test runs itself in a session without one.
#[test]
#[trace("NFR-001-AC-2", "FR-005-AC-13", "FR-004-AC-16")]
fn terminal_streams_without_a_controlling_terminal_admit_no_prompt() {
    use std::io::IsTerminal;
    const DIRECTORY: &str = "SIGNET_NO_CONTROLLING_TERMINAL";
    if let Ok(directory) = std::env::var(DIRECTORY) {
        let directory = Path::new(&directory);
        rustix::process::setsid().expect("leave the controlling terminal");
        assert!(std::io::stdin().is_terminal() && std::io::stderr().is_terminal());
        let tool = ix_signet::openssh::OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
        let plan =
            EnrollmentPlan::admit("operator", [KeyRequest::primary(SignerMode::Software)]).unwrap();
        let root = directory.join("sessions");
        let refused = workflow::begin_enrollment(
            &root,
            &tool,
            &plan,
            &LocalPolicy::new(&directory.join("policy")),
            None,
        )
        .map(drop)
        .unwrap_err();
        assert_eq!(refused.code, ix_signet::ErrorCode::Terminal);
        assert_eq!(refused.layer, ix_signet::ErrorLayer::Terminal);
        assert!(!root.exists());
        return;
    }
    let home = Home::new();
    let pair = native_pty_system().openpty(PtySize::default()).unwrap();
    let name = pair.master.tty_name().expect("the terminal has a path");
    let stream = || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap()
    };
    let (input, output, error) = (stream(), stream(), stream());
    let mut reader = pair.master.try_clone_reader().unwrap();
    let drain = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = reader.read_to_end(&mut text);
        String::from_utf8_lossy(&text).into_owned()
    });
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "terminal_streams_without_a_controlling_terminal_admit_no_prompt",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(DIRECTORY, &home.path)
        .stdin(input)
        .stdout(output)
        .stderr(error)
        .status()
        .unwrap();
    drop(pair);
    let shown = drain.join().unwrap();
    assert!(status.success(), "{shown}");
}

/// PM-248: an output path that cannot be created fresh refuses before the
/// request is claimed or anything is signed, naming the code and layer.
#[test]
#[trace("FR-006-AC-9", "FR-006-AC-10", "FR-012-AC-4")]
fn an_unusable_sign_output_refuses_before_any_claim() {
    let fixture = Fixture::new();
    let home = fixture.directory.path().join("home");
    let request =
        ix_signet::statement::Request::new(fixture.live(), ix_signet::statement::Profile::FullV2)
            .unwrap();
    let path = fixture.directory.path().join("request.json");
    std::fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
    let mut command = signet(
        &home,
        &[
            "sign",
            "--request",
            path.to_str().unwrap(),
            "--output",
            path.to_str().unwrap(),
        ],
    );
    command.arg("--policy");
    command.arg(fixture.policy.directory());
    let (success, text) = on_terminal(command, &[]);
    assert!(!success);
    assert!(text.contains("invalid/output: "), "{text}");
    assert!(!home.join("sessions").exists());
}

#[path = "common/view.rs"]
mod view;

#[test]
#[trace("FR-007-AC-18", "FR-007-AC-3", "NFR-001-AC-2")]
fn signing_prompt_survives_interrupt_and_explicit_retry_in_the_tui() {
    use view::{ViewDriver, ENTER, ESCAPE, INTERRUPT};
    let home = Home::enrolled();
    let request = home.request();
    let binary = env!("CARGO_BIN_EXE_signet");
    let mut ui = ViewDriver::in_color(binary, &home.path, &[]);
    ui.step("Configured as", "j\r");
    ui.step("Choose what to sign", ENTER);
    ui.step("Request file path", &format!("{}\r", request.display()));
    ui.step("Review the exact request", ENTER);
    ui.see_prompt("Unlock signing key");
    ui.see_prompt("Ctrl+C  Cancel");
    ui.see_prompt("▎  ");
    ui.prompt("Enter passphrase", INTERRUPT);
    ui.step("Optional interaction note", ESCAPE);
    ui.step("Operation needs attention", ESCAPE);
    assert!(ui.ended());
    let saved = home.signing_session();
    assert_eq!(
        saved.record().stage(),
        Stage::Sign(SignStage::UnknownInteraction)
    );
    let id = saved.record().session_id;
    drop(saved);
    let retry = Command::new(binary)
        .arg("--home")
        .arg(&home.path)
        .args(["--json", "retry", "--session", &id.to_string()])
        .output()
        .unwrap();
    assert!(retry.status.success());
    let mut ui = ViewDriver::in_color(binary, &home.path, &[]);
    ui.step("Configured as", "j\r");
    ui.step("Choose what to sign", "j\r");
    ui.step("Review the exact request", ENTER);
    ui.see_prompt("Unlock signing key");
    ui.see_prompt("Ctrl+C  Cancel");
    ui.see_prompt("▎  ");
    ui.prompt("Enter passphrase", &format!("{PASSPHRASE}\r"));
    ui.step("Optional interaction note", ENTER);
    ui.step("Signed and verified", "j\r");
    ui.see("ACTIVITY");
    assert!(!ui.emitted(PASSPHRASE));
    ui.send(ESCAPE);
    assert!(ui.ended());
    assert_eq!(
        home.signing_session().record().stage(),
        Stage::Sign(SignStage::Verified)
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the read-only registration-package Docker target"]
#[trace("FR-007-AC-26", "FR-007-AC-27", "FR-007-AC-28")]
fn qualified_registration_package_tui() {
    use view::{ViewDriver, ENTER, ESCAPE};
    const SIGNET: &str = "/opt/signet-registration/signet";
    const KEYGEN: &str = "/opt/signet-registration/openssh/bin/ssh-keygen";
    const RIGHT: &str = "\x1b[C";

    qualified_software_registration(SIGNET, KEYGEN);
    let temporary = tempfile::tempdir().unwrap();
    let hardware = temporary.path().join("hardware-home");
    let mut view = ViewDriver::launch_at(SIGNET, &hardware, &["--keygen", KEYGEN], 32, 100);
    view.step("Not configured", ENTER);
    view.step("Signing method", &format!("{RIGHT}\r\r{RIGHT}"));
    let single = view.see("‹ None ›");
    assert!(single.contains("Secondary key") && !single.contains("Companion key"));
    view.send("\rdevice\r\r");
    view.step("Review registration", ENTER);
    let secret = format!("{PASSPHRASE}{ENTER}");
    view.step("File passphrase", &secret);
    view.step("Confirm file passphrase", &secret);
    let failure = view.see_when("stopped or retained hardware registration", |screen| {
        screen.contains("Registration needs attention") || screen.contains("Stopping registration…")
    });
    assert!(view.saw_frame("Touch your YubiKey if it flashes."));
    assert!(!failure.contains('✓'));
    assert!(!hardware.join("policy/enrollment.json").exists());
    assert!(!view.emitted(PASSPHRASE));
    view.send(ESCAPE);
    view.step("Not configured", ESCAPE);
    assert!(view.ended());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires the installed qualification package on /Volumes/Signet-Registration"]
#[trace("FR-007-AC-26", "FR-007-AC-27", "FR-007-AC-28")]
fn macos_qualified_software_registration_tui() {
    qualified_software_registration(
        "/Volumes/Signet-Registration/signet",
        "/Volumes/Signet-Registration/openssh/bin/ssh-keygen",
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qualified_software_registration(binary: &str, keygen: &str) {
    use view::{ViewDriver, ENTER, ESCAPE};
    let temporary = tempfile::tempdir().unwrap();
    let home = temporary.path().join("home");
    let mut view = ViewDriver::launch_at(binary, &home, &["--keygen", keygen], 32, 100);
    view.step("Not configured", ENTER);
    view.step("Signing method", "\r\rfirst\r\r");
    let plan = view.see("Review registration");
    assert!(plan.contains("mldsa44-ed25519"), "{plan}");
    assert!(!home.exists());
    view.send(ENTER);
    let secret = format!("{PASSPHRASE}{ENTER}");
    view.step("File passphrase", &secret);
    view.step("Confirm file passphrase", &secret);
    let prepublication = view.see("Publish signer");
    assert!(prepublication.contains("✓") && prepublication.contains("SHA256:"));
    assert!(!home.join("policy/allowed-signers").exists());
    assert!(!home.join("policy/enrollment.json").exists());
    view.send(ESCAPE);
    view.see("Not configured");
    view.send("jj\r");
    view.step("Registration · first", ENTER);
    view.step("Publish signer", ENTER);
    let published = view.see("Registered");
    let exact = workflow::signer_enrollment(&LocalPolicy::new(&home.join("policy"))).unwrap();
    assert!(published.contains(&exact.keys().primary().fingerprint));
    assert!(!view.emitted(PASSPHRASE));
    assert!(!view.emitted("Enter passphrase for"));
    assert!(!view.emitted("\x1b[?1049l"));
    view.send(ENTER);
    view.step("Manage keys", "m");
    view.step("Register a new key set", "j\r");
    view.step("Signing method", "\r\x1b[C\rsecond\r\r");
    let plan = view.see("Review registration");
    assert!(
        plan.contains("ed25519") && !plan.contains("mldsa44"),
        "{plan}"
    );
    view.send(ENTER);
    view.step("File passphrase", &secret);
    view.step("Confirm file passphrase", &secret);
    view.step("Publish signer", ENTER);
    view.step("Registered", ENTER);
    view.step("Manage keys", "m");
    let sets = view.see("Active · Default · first");
    assert!(sets.contains("second"));
    view.send(ESCAPE);
    view.see("Configured as");
    view.send(ESCAPE);
    assert!(view.ended());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the isolated simulated registration package"]
#[trace("FR-007-AC-26", "FR-007-AC-27", "FR-007-AC-28")]
fn simulated_registration_package_tui() {
    use view::{ViewDriver, ENTER, ESCAPE};
    const SIGNET: &str = "/opt/signet-registration/signet";
    const KEYGEN: &str = "/opt/signet-registration/openssh/bin/ssh-keygen";
    const SIMULATED_GESTURE: &str = "/tmp/signet-registration-device";
    const F2: &str = "\x1bOQ";
    const TOUCH: &str = "Touch your YubiKey if it flashes.";
    assert!(!Path::new(SIMULATED_GESTURE).exists());

    let temporary = tempfile::tempdir().unwrap();
    let secret = format!("{PASSPHRASE}{ENTER}");
    for (name, gesture, pin, finish) in [
        ("attest", b't', "321", "Publish signer"),
        (
            "denied",
            b'd',
            "",
            "The security key didn’t complete registration.",
        ),
        ("wrong", b't', "123", "The security key rejected the PIN."),
    ] {
        let home = temporary.path().join(name);
        let mut view = ViewDriver::launch_at(SIGNET, &home, &["--keygen", KEYGEN], 32, 100);
        view.step("Not configured", ENTER);
        view.step("Signing method", "\x1b[C\r\r");
        view.step("› Secondary key", &format!("\r{name}\r\r"));
        let plan = view.see("Review registration");
        assert!(plan.contains("Companion") && plan.contains("Primary"));
        view.send(ENTER);
        view.step("File passphrase", &secret);
        view.step("Confirm file passphrase", &secret);
        view.see_when("the recorded companion and primary passphrase", |screen| {
            screen.contains("File passphrase") && screen.contains("✓  Companion")
        });
        view.send(&secret);
        view.step("Confirm file passphrase", &secret);
        let wait = view.see(TOUCH);
        assert!(wait.contains("✓  Companion") && wait.contains("›  Primary"));
        if name == "attest" {
            let frame = wait
                .lines()
                .map(str::trim_end)
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>();
            println!("Integrated device wait\n{}", frame.join("\n"));
        }
        view.send("queued-at-touch\r\x1b[200~pasted-at-touch\x1b[201~");
        std::fs::write(SIMULATED_GESTURE, [gesture]).unwrap();

        if !pin.is_empty() {
            view.step("Enter PIN", "\rignored-before-pin\r");
            std::fs::remove_file(SIMULATED_GESTURE).unwrap();
            view.send(&format!("{F2}queued-after-activation\r"));
            let started = view.see("Enter the PIN for this key.");
            assert!(!started.contains('•'));
            view.send(&format!("\x1b[200~pasted-into-pin\x1b[201~{pin}{ENTER}"));
            view.step(TOUCH, "queued-on-second-call\r");
            std::fs::write(SIMULATED_GESTURE, [gesture]).unwrap();
        }
        let shown = view.see(finish);
        assert!(shown.contains("✓  Companion"));
        assert_eq!(shown.contains("✓  Primary"), name == "attest");
        assert!(!home.join("policy/enrollment.json").exists());
        std::fs::remove_file(SIMULATED_GESTURE).unwrap();

        if name == "attest" {
            view.send(ENTER);
            let report = view.see("Registered");
            let enrollment =
                workflow::signer_enrollment(&LocalPolicy::new(&home.join("policy"))).unwrap();
            let keys: Vec<_> = enrollment.keys().iter().collect();
            assert_eq!(keys.len(), 2);
            assert!(report.contains(&keys[0].fingerprint));
            view.send(ENTER);
            view.step("Share signer", ESCAPE);
        } else {
            view.send(ESCAPE);
            view.step("Not configured", ESCAPE);
        }
        assert!(!view.emitted(PASSPHRASE));
        assert!(!view.emitted("queued-"));
        assert!(!view.emitted("pasted-"));
        assert!(view.ended());
    }
}

#[path = "common/routing.rs"]
mod routing;

/// Configure the asking machine as the source of `pair`'s device. The link
/// marks the terminal and then waits, so a test can type before the question.
fn configure_source(pair: &routing::Pair) {
    let link = pair
        .link()
        .iter()
        .map(|argument| format!("'{argument}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!("printf LINK >/dev/tty; sleep 1; exec {link}");
    pair.inbox()
        .add_source(
            "builder".parse().unwrap(),
            "builder".into(),
            ["/bin/sh", "-c", &script].map(String::from).to_vec(),
        )
        .unwrap();
}
const REVIEW: [&str; 3] = ["inbox", "review", "--once"];
const QUESTION: &str = "Type approve, deny or dismiss: ";

#[test]
#[trace(
    "FR-027-AC-2",
    "FR-027-AC-6",
    "FR-028-AC-1",
    "FR-028-AC-2",
    "FR-029-AC-5"
)]
fn a_person_answers_one_request_at_a_time_from_another_home() {
    let pair = routing::Pair::new();
    configure_source(&pair);
    let home = pair.device_home();
    for (word, code, outcome) in [("approve", 0, "approved"), ("deny", 10, "denied")] {
        let (child, _) = pair.ask("300");
        // Typed while the link runs: no answer to a question not yet asked.
        let (success, text) = on_terminal(
            signet(&home, &REVIEW),
            &[
                ("LINK", b"approve\r"),
                (QUESTION, b"yes\r"),
                (QUESTION, &typed(word)),
            ],
        );
        assert!(success, "{text}");
        assert_eq!(text.matches(QUESTION).count(), 2, "{text}");
        let source = text
            .find("Source: builder (your configured connection; ")
            .unwrap();
        let signed = text.find("SIGNET / v2").unwrap();
        assert!(source < signed);
        assert!(text.contains("has not authenticated the machine"));
        assert!(text.contains("Also waiting: 0"));
        assert!(text.contains(&format!("Command: {}", routing::COMMAND)));
        assert_eq!(text.contains("Action: Deny"), word == "deny");
        let end = routing::ended(child);
        assert_eq!(end.code, code, "{}", end.stderr);
        assert_eq!(end.payload.unwrap()["outcome"], outcome);
        assert!(!end.stderr.contains("marker"));
    }

    // Dismissed: nothing is signed or sent, and the requester gets no answer.
    let sessions = workflow::list(&home.join("sessions")).unwrap().len();
    let (child, request) = pair.ask("8");
    let (success, text) = on_terminal(signet(&home, &REVIEW), &[(QUESTION, b"dismiss\r")]);
    assert!(success, "{text}");
    assert_eq!(pair.listed(), [request]);
    assert_eq!(
        workflow::list(&home.join("sessions")).unwrap().len(),
        sessions
    );
    let end = routing::ended(child);
    assert_eq!(end.code, 11);
    assert_eq!(end.payload.unwrap()["reason"], "expired");
}
