// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Signet against a real OpenSSH build and the fake FIDO provider. Run only in
//! the harness image (`make fido-harness`), where these are not ignored.
mod support;

use std::{
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ix_signet::{
    enrollment::Enrollment,
    keys::KeyRole,
    openssh::Flags,
    session::Session,
    statement::{
        digest, Purpose, Response, SignatureEntry, Statement, StatementFields, PROTOCOL_VERSION,
    },
};
use ix_trace_rs::trace;
use signet_fido_harness::{
    image,
    scenario::{Device, Failure, Operation, Pin, Protocol, Scenario, Touch},
};
use support::{assert_contained, eventually, Finished, Installation, Terminal, PIN};

const MODES: [(&str, u8); 3] = [
    ("yubikey-touch", 0x01),
    ("yubikey-uv", 0x05),
    ("yubikey-no-touch", 0x00),
];
const NO_DEVICE: &str = "failed: device not found";
const PIN_REFUSED: &str = "failed: incorrect passphrase supplied to decrypt private key";
const GENERAL: &str = "failed: invalid format";
const UNSUPPORTED: &str = "failed: requested feature not supported";

fn enroll(installation: &Installation, mode: &str, pin: &str) -> Finished {
    Terminal::spawn(&installation.signet(&[
        "--plain",
        "enroll",
        "--mode",
        mode,
        "--principal",
        "operator",
    ]))
    .answer(pin)
}

fn enrolled(installation: &Installation, mode: &str) -> Enrollment {
    let finished = enroll(installation, mode, PIN);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    let record = std::fs::read(installation.path("home/policy/enrollment.json")).unwrap();
    serde_json::from_slice(&record).unwrap()
}

/// A fresh signing session for the enrolled key.
fn request(installation: &Installation, enrollment: &Enrollment) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let statement = Statement::try_from(StatementFields {
        version: PROTOCOL_VERSION,
        purpose: Purpose::CliApproval {
            command: "cargo check".into(),
            working_directory: "/src".into(),
        },
        audience: "local".into(),
        subject_digest: digest(b"subject"),
        principal: "operator".into(),
        signers: enrollment.signers(),
        request_id: uuid::Uuid::new_v4().to_string(),
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        issued_at: now,
        expires_at: Some(now + 300),
    })
    .unwrap();
    let input = installation.path("statement.json");
    std::fs::write(&input, serde_json::to_vec(&statement).unwrap()).unwrap();
    let (exit, result) =
        installation.signet_json(&["request", "--statement", input.to_str().unwrap()]);
    assert_eq!(exit, Some(0), "{result}");
    result["session_id"].as_str().unwrap().to_owned()
}

fn sign_command(installation: &Installation, session: &str) -> Vec<String> {
    let response = installation.path(&format!("{session}.response.json"));
    installation.signet(&[
        "--plain",
        "sign",
        "--session",
        session,
        "--output",
        response.to_str().unwrap(),
    ])
}

fn sign(installation: &Installation, session: &str, pin: &str) -> Finished {
    Terminal::spawn(&sign_command(installation, session)).answer(pin)
}

fn verify(installation: &Installation, session: &str) -> serde_json::Value {
    let response = installation.path(&format!("{session}.response.json"));
    let (_, result) = installation.signet_json(&[
        "verify",
        "--response",
        response.to_str().unwrap(),
        "--audience",
        "local",
    ]);
    assert!(result["signatures"][0].is_object(), "{result}");
    result.clone()
}

/// A Response assembled by the test from a session's request and signature file.
fn response_of_kept_signature(installation: &Installation, session: &str) -> Vec<u8> {
    let kept = Session::open(
        &installation.path("home/sessions"),
        session.parse().unwrap(),
    )
    .unwrap();
    let response = Response::new(
        kept.record().request.clone().unwrap(),
        vec![SignatureEntry {
            role: KeyRole::Primary,
            signature: std::fs::read_to_string(kept.signature_path()).unwrap(),
        }],
    )
    .unwrap();
    serde_json::to_vec(&response).unwrap()
}

fn observed_flags(signature: &serde_json::Value) -> Option<u8> {
    let flags: Flags = serde_json::from_value(signature["flags"].clone()).unwrap();
    flags.raw
}

fn signature_exists(installation: &Installation, session: &str) -> bool {
    installation
        .path("home/sessions")
        .join(session)
        .read_dir()
        .unwrap()
        .any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".sig")
        })
}

fn stage(installation: &Installation, session: &str) -> String {
    let (exit, summary) = installation.signet_json(&["status", "--session", session]);
    assert_eq!(exit, Some(0), "{summary}");
    summary["stage"].as_str().unwrap().to_owned()
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-2")]
fn the_container_has_no_device_route_or_privilege() {
    assert_contained();
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-8")]
fn openssh_is_the_release_build_with_its_builtin_provider() {
    assert_contained();
    let version = Command::new(image::SSH).arg("-V").output().unwrap();
    let version = String::from_utf8(version.stderr).unwrap();
    assert!(version.starts_with("OpenSSH_10.6p2,"), "{version}");
    let settings = Command::new(image::SSH)
        .args(["-G", "-F", "none", "localhost"])
        .output()
        .unwrap();
    let settings = String::from_utf8(settings.stdout).unwrap();
    assert!(
        settings
            .lines()
            .any(|line| line == "securitykeyprovider internal"),
        "{settings}"
    );
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-3")]
fn only_the_selected_tool_path_brings_in_the_fake() {
    let installation = Installation::new();
    // The same binary with the real tool selected finds no authenticator.
    let real = Terminal::spawn(&installation.signet_with(
        Path::new(image::KEYGEN),
        &[
            "--plain",
            "enroll",
            "--mode",
            "yubikey-touch",
            "--principal",
            "operator",
        ],
    ))
    .answer(PIN);
    assert_ne!(real.exit, 0);
    assert!(
        real.transcript
            .contains("Key enrollment failed: device not found"),
        "{}",
        real.transcript
    );
    assert_eq!(installation.journal(), Vec::new());

    let installation = Installation::new();
    enrolled(&installation, "yubikey-touch");
    assert!(installation
        .journal()
        .iter()
        .any(|call| call.operation == Operation::Enroll && call.failure.is_none()));
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-1", "NFR-002-AC-7", "FR-005-AC-2", "FR-003-AC-14")]
fn every_signet_security_key_mode_enrolls_signs_and_verifies() {
    for (mode, flags) in MODES {
        let installation = Installation::new();
        let enrollment = enrolled(&installation, mode);
        let session = request(&installation, &enrollment);
        let before = installation.journal().len();
        let finished = sign(&installation, &session, PIN);
        assert_eq!(finished.exit, 0, "{mode}: {}", finished.transcript);
        assert_eq!(
            finished.transcript.contains("Enter PIN for ED25519-SK key"),
            mode == "yubikey-uv",
            "{mode}: {}",
            finished.transcript
        );
        assert_eq!(
            finished.transcript.contains("Confirm user presence"),
            mode != "yubikey-no-touch",
            "{mode}: {}",
            finished.transcript
        );
        let calls = installation.calls_since(before);
        assert_eq!(calls.len(), 1, "{mode}: {calls:?}");
        assert_eq!(calls[0].reported_flags, Some(flags), "{mode}");
        assert_eq!(calls[0].pin_given, mode == "yubikey-uv", "{mode}");
        assert_eq!(stage(&installation, &session), "verified", "{mode}");
        let report = verify(&installation, &session);
        assert_eq!(report["accepted"], true, "{mode}: {report}");
        let signature = &report["signatures"][0];
        assert_eq!(signature["signature_valid"], true, "{mode}");
        assert_eq!(signature["principal_trusted"], true, "{mode}");
        assert_eq!(observed_flags(signature), Some(flags), "{mode}");
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-7", "FR-003-AC-14")]
fn a_scripted_flag_byte_reaches_signets_verification() {
    let installation = Installation::new();
    let enrollment = enrolled(&installation, "yubikey-touch");
    for byte in [0x00, 0x01, 0x04, 0x05, 0x21] {
        installation.script(&Scenario {
            reported_flags: Some(byte),
            ..Scenario::default()
        });
        let session = request(&installation, &enrollment);
        let finished = sign(&installation, &session, PIN);
        // A touch enrollment needs user presence, whatever else is reported.
        let present = byte & 0x01 != 0;
        assert_eq!(
            stage(&installation, &session),
            if present {
                "verified"
            } else {
                "observed_failure"
            },
            "{byte:#04x}"
        );
        // Without presence the signing step is refused, naming the enrolled
        // mode, what it requires and what was observed.
        let uv = if byte & 0x04 != 0 { "set" } else { "clear" };
        let named = format!("mode yubikey_touch requires UP, observed UP clear, UV {uv}");
        assert_eq!(finished.exit == 0, present, "{}", finished.transcript);
        assert_eq!(
            finished.transcript.contains(&named),
            !present,
            "{}",
            finished.transcript
        );
        let (_, summary) = installation.signet_json(&["status", "--session", &session]);
        let next = summary["next_action"].as_str().unwrap();
        assert_eq!(next.starts_with("presence: "), !present, "{next}");
        assert_eq!(next.contains(&named), !present, "{next}");
        // A refused step writes no output file.
        let response = installation.path(&format!("{session}.response.json"));
        assert_eq!(
            response.exists(),
            present,
            "{byte:#04x}: {}",
            finished.transcript
        );
        if !present {
            // No product route yields a Response here, so the test assembles one
            // from the kept signature to show how a receiver would grade it.
            let response_bytes = response_of_kept_signature(&installation, &session);
            std::fs::write(&response, response_bytes).unwrap();
        }
        let report = verify(&installation, &session);
        let signature = &report["signatures"][0];
        assert_eq!(signature["signature_valid"], true, "{byte:#04x}");
        assert_eq!(observed_flags(signature), Some(byte));
        assert_eq!(signature["user_present"], byte & 0x01 != 0);
        assert_eq!(signature["user_verified"], byte & 0x04 != 0);
        assert_eq!(
            report["grade"],
            if present {
                "approved"
            } else {
                "presence_missing"
            }
        );
        assert_eq!(report["accepted"], present);
    }
}

/// A signature the authenticator got wrong refuses the signing step, prints and
/// writes no Response, and stays in the session.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-003-AC-2", "FR-008-AC-2")]
fn a_rejected_signature_yields_no_response() {
    let installation = Installation::new();
    let enrollment = enrolled(&installation, "yubikey-touch");
    installation.script(&Scenario {
        corrupt_signature: true,
        ..Scenario::default()
    });
    let session = request(&installation, &enrollment);
    let finished = sign(&installation, &session, PIN);
    assert_eq!(finished.exit, 2, "{}", finished.transcript);
    assert!(
        finished.transcript.contains("a signature does not verify"),
        "{}",
        finished.transcript
    );
    assert!(
        !finished.transcript.contains("BEGIN SSH SIGNATURE"),
        "{}",
        finished.transcript
    );
    assert!(!installation
        .path(&format!("{session}.response.json"))
        .exists());
    assert_eq!(stage(&installation, &session), "observed_failure");
    assert!(signature_exists(&installation, &session));
}

/// Ambient helper and provider variables never reach a security-key child: the
/// checked helper of the selected installation runs it.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-11")]
fn hostile_ambient_variables_do_not_replace_the_checked_helper() {
    let installation = Installation::new();
    let enrollment = enrolled(&installation, "yubikey-touch");
    let session = request(&installation, &enrollment);
    let mut command: Vec<String> = [
        "/usr/bin/env",
        "SSH_SK_HELPER=/bin/false",
        "SSH_SK_PROVIDER=/nonexistent/provider",
    ]
    .map(String::from)
    .to_vec();
    command.extend(sign_command(&installation, &session));
    let before = installation.journal().len();
    let finished = Terminal::spawn(&command).answer(PIN);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(installation.calls_since(before).len(), 1);
}

/// Signet offers three of the four option combinations and one algorithm, so
/// the rest go to the installation's `ssh-keygen` directly.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-7")]
fn every_touch_and_verification_option_generates_and_signs_for_both_algorithms() {
    let installation = Installation::new();
    let keygen = installation.keygen().display().to_string();
    for key_type in ["ed25519-sk", "ecdsa-sk"] {
        for (verify, touch, flags) in [
            (false, true, "0x01"),
            (false, false, "0x00"),
            (true, true, "0x05"),
            (true, false, "0x04"),
        ] {
            let name = format!("{key_type}-{verify}-{touch}");
            let key = installation.path(&name).display().to_string();
            let mut generate = vec![keygen.as_str(), "-t", key_type, "-f", &key];
            if verify {
                generate.extend(["-O", "verify-required"]);
            }
            if !touch {
                generate.extend(["-O", "no-touch-required"]);
            }
            let owned = |arguments: &[&str]| -> Vec<String> {
                arguments.iter().map(|value| (*value).to_owned()).collect()
            };
            let generated = Terminal::spawn(&owned(&generate)).answer(PIN);
            assert_eq!(generated.exit, 0, "{name}: {}", generated.transcript);
            let message = installation.path(&format!("{name}.message"));
            std::fs::write(&message, b"message").unwrap();
            let message = message.display().to_string();
            let signed = Terminal::spawn(&owned(&[
                &keygen, "-Y", "sign", "-f", &key, "-n", "test", &message,
            ]))
            .answer(PIN);
            assert_eq!(signed.exit, 0, "{name}: {}", signed.transcript);
            let checked = Command::new(&keygen)
                .args(["-Y", "check-novalidate", "-vv", "-n", "test", "-s"])
                .arg(format!("{message}.sig"))
                .stdin(std::fs::File::open(&message).unwrap())
                .output()
                .unwrap();
            let diagnostics = String::from_utf8_lossy(&checked.stderr);
            assert!(checked.status.success(), "{name}: {diagnostics}");
            assert!(
                diagnostics.contains(&format!("flags = {flags}")),
                "{name}: {diagnostics}"
            );
        }
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-1", "NFR-002-AC-7")]
fn each_scripted_signing_failure_reaches_signet_and_leaves_no_signature() {
    let base = Scenario::default;
    let absent = Scenario {
        device: Device::Absent,
        ..base()
    };
    let other = Scenario {
        authenticator: "other".into(),
        ..base()
    };
    let removed = Scenario {
        device: Device::RemovedDuringOperation,
        ..base()
    };
    let declined = Scenario {
        touch: Touch::Declined,
        ..base()
    };
    let timed_out = Scenario {
        touch: Touch::TimedOut,
        ..base()
    };
    let blocked = Scenario {
        pin: Pin::Blocked,
        ..base()
    };
    let unset = Scenario {
        pin: Pin::NotSet,
        ..base()
    };
    let u2f_only = Scenario {
        protocol: Protocol::U2fOnly,
        ..base()
    };
    for (mode, scenario, pin, failure, message) in [
        (
            "yubikey-uv",
            u2f_only,
            PIN,
            Failure::Unsupported,
            UNSUPPORTED,
        ),
        (
            "yubikey-touch",
            declined,
            PIN,
            Failure::TouchDeclined,
            PIN_REFUSED,
        ),
        (
            "yubikey-touch",
            timed_out,
            PIN,
            Failure::TouchTimedOut,
            GENERAL,
        ),
        ("yubikey-touch", absent, PIN, Failure::NoDevice, NO_DEVICE),
        (
            "yubikey-touch",
            other.clone(),
            PIN,
            Failure::ForeignCredential,
            NO_DEVICE,
        ),
        ("yubikey-touch", removed, PIN, Failure::Removed, GENERAL),
        (
            "yubikey-uv",
            base(),
            "000000",
            Failure::PinWrong,
            PIN_REFUSED,
        ),
        ("yubikey-uv", blocked, PIN, Failure::PinBlocked, GENERAL),
        ("yubikey-uv", unset, PIN, Failure::PinNotSet, GENERAL),
        (
            "yubikey-uv",
            other,
            PIN,
            Failure::ForeignCredential,
            GENERAL,
        ),
    ] {
        let installation = Installation::new();
        let enrollment = enrolled(&installation, mode);
        let session = request(&installation, &enrollment);
        let before = installation.journal().len();
        installation.script(&scenario);
        let finished = sign(&installation, &session, pin);
        let context = format!("{mode} {failure:?}: {}", finished.transcript);
        assert_ne!(finished.exit, 0, "{context}");
        assert!(finished.transcript.contains(message), "{context}");
        let calls = installation.calls_since(before);
        assert_eq!(calls.len(), 1, "{context}");
        assert_eq!(calls[0].failure, Some(failure), "{context}");
        assert!(!signature_exists(&installation, &session), "{context}");
        assert_ne!(stage(&installation, &session), "verified", "{context}");
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-1", "NFR-002-AC-7")]
fn each_scripted_enrollment_failure_publishes_no_identity() {
    let base = Scenario::default;
    for (scenario, pin, failure, message, attempts) in [
        (
            Scenario {
                device: Device::Absent,
                ..base()
            },
            PIN,
            Failure::NoDevice,
            "Key enrollment failed: device not found",
            1,
        ),
        (
            Scenario {
                device: Device::RemovedDuringOperation,
                ..base()
            },
            PIN,
            Failure::Removed,
            "Key enrollment failed: invalid format",
            2,
        ),
        (
            base(),
            "000000",
            Failure::PinWrong,
            "Too many incorrect PINs",
            3,
        ),
        (
            Scenario {
                pin: Pin::Blocked,
                ..base()
            },
            PIN,
            Failure::PinBlocked,
            "Key enrollment failed: invalid format",
            2,
        ),
        // OpenSSH hears a refused action as a PIN problem and asks again.
        (
            Scenario {
                touch: Touch::Declined,
                ..base()
            },
            PIN,
            Failure::TouchDeclined,
            "Too many incorrect PINs",
            3,
        ),
        (
            Scenario {
                touch: Touch::TimedOut,
                ..base()
            },
            PIN,
            Failure::TouchTimedOut,
            "Key enrollment failed: invalid format",
            2,
        ),
    ] {
        let installation = Installation::new();
        installation.script(&scenario);
        let finished = enroll(&installation, "yubikey-touch", pin);
        let context = format!("{failure:?}: {}", finished.transcript);
        assert_ne!(finished.exit, 0, "{context}");
        assert!(finished.transcript.contains(message), "{context}");
        let calls = installation.journal();
        assert_eq!(calls.len(), attempts, "{context}: {calls:?}");
        assert_eq!(calls[attempts - 1].failure, Some(failure), "{context}");
        assert!(
            !installation.path("home/policy/enrollment.json").exists(),
            "{context}"
        );
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-1", "NFR-002-AC-7")]
fn an_authenticator_that_never_answers_holds_signet_until_interrupted() {
    let installation = Installation::new();
    let enrollment = enrolled(&installation, "yubikey-touch");
    let session = request(&installation, &enrollment);
    let before = installation.journal().len();
    installation.script(&Scenario {
        device: Device::Unresponsive,
        ..Scenario::default()
    });
    let mut terminal = Terminal::spawn(&sign_command(&installation, &session));
    eventually("the provider call", || {
        installation.journal().len() > before
    });
    let call = installation.calls_since(before).remove(0);
    assert_eq!(call.failure, Some(Failure::Unresponsive));
    std::thread::sleep(Duration::from_secs(2));
    assert!(terminal.running(), "{}", terminal.transcript());

    terminal.send(b"\x03");
    let finished = terminal.finish();
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    // The helper holding the provider is gone, or a zombie awaiting its reaper.
    let status = format!("/proc/{}/status", call.pid);
    eventually("the helper to end", || {
        std::fs::read_to_string(&status).map_or(true, |text| text.contains("State:\tZ"))
    });
    assert!(!signature_exists(&installation, &session));
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("NFR-002-AC-7")]
fn an_authenticator_without_a_pin_enrolls_a_verification_key_it_cannot_sign_with() {
    let installation = Installation::new();
    installation.script(&Scenario {
        pin: Pin::NotSet,
        ..Scenario::default()
    });
    let enrollment = enrolled(&installation, "yubikey-uv");
    let session = request(&installation, &enrollment);
    let finished = sign(&installation, &session, PIN);
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    assert!(
        finished
            .transcript
            .contains("Couldn't sign message: invalid format"),
        "{}",
        finished.transcript
    );
    assert!(!signature_exists(&installation, &session));
}
