// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Simulated platform keys. All cryptographic work uses the image's OpenSSH.
//! Library test children simulate each local platform. The receiver uses
//! the unmodified Linux release and can trust either platform's signer.
use super::*;
use ix_signet::{authenticator::AuthenticatorClass, keys::SignerMode};
use signet_fido_harness::scenario::{Failure, Operation, Pin, Touch};
use std::{path::PathBuf, process::Command, sync::OnceLock};

fn native_terminal(signer: &Installation) -> ViewDriver {
    platform_terminal(signer, true)
}

fn platform_terminal(signer: &Installation, native: bool) -> ViewDriver {
    fixture_terminal(
        signer,
        if native {
            "capability::simulated_native::terminal"
        } else {
            "capability::simulated_native::windows_terminal"
        },
    )
}

fn fixture_terminal(signer: &Installation, fixture: &str) -> ViewDriver {
    assert_contained();
    // Ask Cargo for the exact unit-test executable, never search by filename.
    static DRIVER: OnceLock<PathBuf> = OnceLock::new();
    let executable = DRIVER.get_or_init(|| {
        let result = Command::new("cargo")
            .args([
                "test",
                "-j",
                "4",
                "--lib",
                "--release",
                "--frozen",
                "--no-run",
                "--manifest-path",
                "/src/Cargo.toml",
                "--message-format=json",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let artifacts: Vec<PathBuf> = String::from_utf8(result.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| {
                event["reason"] == "compiler-artifact"
                    && event["target"]["name"] == "ix_signet"
                    && event["profile"]["test"] == true
            })
            .filter_map(|event| event["executable"].as_str().map(PathBuf::from))
            .collect();
        assert_eq!(artifacts.len(), 1);
        artifacts.into_iter().next().unwrap()
    });
    ViewDriver::launch_fixture(
        executable,
        &signer.path(""),
        &[
            "--ignored",
            "--exact",
            fixture,
            "--nocapture",
            "--test-threads=1",
        ],
    )
}

#[derive(Clone)]
struct Identity {
    handle: PathBuf,
    public: PathBuf,
    fingerprint: String,
}

fn identity(signer: &Installation, name: &str, algorithm: &str) -> Identity {
    // Pre-provision a real OpenSSH handle on the simulated device. Native
    // setup must import this key, never enroll another one in its place.
    signer.script(&Scenario {
        pin: Pin::NotSet,
        ..Scenario::default()
    });
    let handle = signer.path(name);
    let public = signer.path(&format!("{name}.pub"));
    let result = Command::new(signer.keygen())
        .args(["-q", "-t", algorithm, "-N", "", "-f"])
        .arg(&handle)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let fingerprint = signer.tool().fingerprint(&public).unwrap();
    Identity {
        handle,
        public,
        fingerprint,
    }
}

fn configure(view: &mut ViewDriver, existing: Option<&Identity>) {
    menu(view, ENROLL);
    let (steps, method) = if existing.is_some() {
        (4, "macOS · import")
    } else {
        (4, "Windows Hello")
    };
    view.step("Signing method", &RIGHT.repeat(steps));
    let screen = view.see(method);
    assert!(row(&screen, &["Signing method"]) < row(&screen, &["Post-quantum"]));
    let secondary = row(&screen, &["Secondary key type", "mldsa44-ed25519"]);
    assert!(row(&screen, &["Post-quantum"]) < secondary);
    assert!(secondary < row(&screen, &["Signer name"]));
    row(&screen, &["Post-quantum", "Required"]);
    row(&screen, &["Companion", "mldsa44-ed25519"]);
    row(&screen, &["Primary", "ecdsa-sk"]);
    // Check each direction on its own. Returning to the name field ensures
    // we read the frame after the key, even when nothing should change.
    view.send(ENTER);
    for arrow in [RIGHT, "\x1b[D"] {
        view.step("› Post-quantum", &format!("{arrow}{ENTER}"));
        view.step("› Secondary key type", &format!("{arrow}{ENTER}"));
        let name = view.see("› Signer name");
        row(&name, &["Post-quantum", "Required"]);
        row(&name, &["Companion", "mldsa44-ed25519"]);
        if arrow == RIGHT {
            view.send("\x1b[A\x1b[A");
        }
    }
    view.send("operator\r");
    if let Some(id) = existing {
        view.step("› Handle path", &typed(text(&id.handle)));
        view.step("› Public key file", &typed(text(&id.public)));
        view.step("› CTK reference", "fixture.identity\r");
        view.step("› Fingerprint", &typed(&id.fingerprint));
    }
    view.send(ENTER);
}

fn review(view: &mut ViewDriver, existing: Option<&Identity>) {
    configure(view, existing);
    let plan = view.see("Review signer setup");
    assert!(plan.contains("declared class proves neither"), "{plan}");
    assert!(
        plan.contains("mldsa44-ed25519") && plan.contains("ecdsa-sk"),
        "{plan}"
    );
}

fn companion(view: &mut ViewDriver) {
    view.send(ENTER);
    view.see_prompt("Set up signing  /  Companion key  /  OpenSSH");
    view.prompt("(empty for no passphrase): ", &typed(PASSPHRASE));
    view.prompt("Enter same passphrase again: ", &typed(PASSPHRASE));
}

fn enroll(signer: &Installation, view: &mut ViewDriver, existing: Option<&Identity>) {
    let before = signer.journal().len();
    review(view, existing);
    assert!(signer.calls_since(before).is_empty());
    companion(view);
    if existing.is_none() {
        view.prompt("Enter PIN for", &typed(PIN));
        view.prompt("(empty for no passphrase): ", ENTER);
        view.prompt("Enter same passphrase again: ", ENTER);
    }
    let result = view.see("Signer enrolled");
    let enrollment = signer.enrollment();
    let primary = enrollment.primary();
    let other = enrollment.keys().companion().unwrap();
    assert_eq!(other.public.key_type, KeyType::Mldsa44Ed25519);
    assert_eq!(primary.public.key_type, KeyType::EcdsaSk);
    row(&result, &["Signer name", "operator"]);
    let primary_row = row(
        &result,
        &["Primary fingerprint", &primary.public.fingerprint],
    );
    assert!(
        row(
            &result,
            &["Companion fingerprint", &other.public.fingerprint],
        ) < primary_row
    );
    let calls = signer.calls_since(before);
    if let Some(id) = existing {
        assert!(calls.is_empty());
        assert_eq!(primary.public.fingerprint, id.fingerprint);
        assert_eq!(primary.native_identity.as_deref(), Some("fixture.identity"));
        assert_eq!(primary.public.mode, SignerMode::MacosNative);
        assert_eq!(
            primary.public.declared_class,
            AuthenticatorClass::MacosSeBiometric
        );
    } else {
        assert_eq!(primary.public.mode, SignerMode::YubikeyUv);
        assert_eq!(
            primary.public.declared_class,
            AuthenticatorClass::WindowsHelloTpm
        );
        assert!(calls
            .iter()
            .any(|c| c.operation == Operation::Enroll && c.failure.is_none()));
    }
}

fn sign_companion(signer: &Installation, view: &mut ViewDriver, name: &str) {
    let request = requested(signer, name);
    menu(view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    view.see("Companion key");
    sign_step(view, Some(("Enter passphrase", PASSPHRASE)));
    view.see("Primary key");
}

fn finish(view: &mut ViewDriver, path: &Path) {
    view.step("Signed and verified", ENTER);
    view.step("Save response to", &typed(text(path)));
    view.see("Response written");
}

fn platform_signer(signer: &Installation, native: bool) -> ViewDriver {
    let existing = native.then(|| identity(signer, "existing", "ecdsa-sk"));
    let mut view = platform_terminal(signer, native);
    enroll(signer, &mut view, existing.as_ref());
    view
}

fn round_trip(native: bool) {
    let signer = Installation::new();
    let mut view = platform_signer(&signer, native);
    let public = signer.path("share.json");
    export_enrollment(&mut view, &public);
    let bytes = std::fs::read_to_string(&public).unwrap();
    assert!(!bytes.contains("fixture.identity") && !bytes.contains(text(&signer.path(""))));
    let before = signer.journal().len();
    sign_companion(&signer, &mut view, "platform");
    assert_eq!(signer.journal().len(), before);
    // The Windows declaration uses verified OpenSSH, which owns its PIN prompt.
    signer.script(&Scenario {
        reported_flags: Some(0x05),
        ..Scenario::default()
    });
    sign_step(&mut view, (!native).then_some(("Enter PIN for", PIN)));
    let response = signer.path("response.json");
    finish(&mut view, &response);
    let calls = signer.calls_since(before);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].operation, Operation::Sign);
    assert_eq!(calls[0].pin_given, !native);
    assert_eq!(calls[0].reported_flags, Some(5));
    quit(view);
    // The verifier always runs the shipping binary in a separate home.
    let receiver = Installation::new();
    let mut view = launch(&receiver, &[]);
    let enrollment = signer.enrollment();
    let key = &enrollment.primary().public;
    let companion = &enrollment.keys().companion().unwrap().public;
    menu(&mut view, TRUST);
    view.step("Enrollment file", &typed(text(&public)));
    view.step(FINGERPRINT_FIELD, &typed(&key.fingerprint));
    let (mode, class) = if native { (4, 2) } else { (2, 3) };
    view.send(&format!(
        "{}\r{}\r{RIGHT}\r",
        RIGHT.repeat(mode),
        RIGHT.repeat(class)
    ));
    view.step("Companion fingerprint", &typed(&companion.fingerprint));
    view.send(ENTER);
    let preview = view.see("Trust these keys");
    row(&preview, &["Signer name", "operator"]);
    let (other, primary) = preview.split_once("PRIMARY KEY").unwrap();
    assert!(
        other.contains(&companion.fingerprint)
            && other.contains("mldsa44-ed25519 (post_quantum_dual)")
    );
    assert!(primary.contains(&key.fingerprint) && primary.contains("ecdsa-sk (classical_256)"));
    row(primary, &["Mode", key.mode.as_str()]);
    row(primary, &["Declared class", key.declared_class.as_str()]);
    if !native {
        let text = primary.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(text.contains("does not identify the method"), "{text}");
        assert!(text.contains("nothing attests"), "{text}");
    }
    assert!(!receiver.path("home/policy/enrollment.json").exists());
    view.send(ENTER);
    view.see("Signer trusted");
    assert!(!verify_file(&mut view, &response, REEVALUATE));
    assert!(verify_file(&mut view, &response, ACCEPT));
    let facts = view.see("PRIMARY SIGNATURE");
    row(&facts, &["Grade", "Approved"]);
    let (other, primary) = facts.split_once("PRIMARY SIGNATURE").unwrap();
    row(
        other.split_once("COMPANION SIGNATURE").unwrap().1,
        &["Signature valid", "yes"],
    );
    row(primary, &["Signature valid", "yes"]);
    row(primary, &["User presence (UP)", "yes"]);
    row(primary, &["User verification (UV)", "yes"]);
    row(&facts, &["Trusted display available", "no"]);
    assert!(receiver.journal().is_empty());
    quit(view);
}

#[test]
#[trace(
    "FR-005-AC-15",
    "FR-007-AC-15",
    "FR-014-AC-5",
    "FR-014-AC-2",
    "FR-015-AC-10",
    "FR-017-AC-9",
    "NFR-002-AC-1"
)]
fn native_import_dual_signing_and_verifier_handover() {
    round_trip(true);
}

#[test]
#[trace(
    "FR-007-AC-15",
    "FR-014-AC-5",
    "FR-014-AC-2",
    "FR-015-AC-10",
    "FR-017-AC-9",
    "NFR-002-AC-1",
    "FR-018-AC-2",
    "FR-018-AC-12",
    "FR-018-AC-14"
)]
fn windows_hello_declaration_dual_signing_and_verifier_handover() {
    round_trip(false);
}

#[test]
#[trace("FR-005-AC-13", "FR-005-AC-15", "FR-015-AC-4", "NFR-002-AC-2")]
fn native_import_requires_the_selected_handle_type_and_fingerprint_before_generation() {
    let signer = Installation::new();
    let real = identity(&signer, "existing", "ecdsa-sk");
    let software = identity(&signer, "software", "ecdsa");
    let wrong = identity(&signer, "different", "ecdsa-sk");
    let link = signer.path("link");
    let public_link = signer.path("link.pub");
    std::os::unix::fs::symlink(&real.public, &public_link).unwrap();
    let ed = identity(&signer, "other-sk", "ed25519-sk");
    std::os::unix::fs::symlink(&real.handle, &link).unwrap();
    let before = signer.journal().len();
    let mut view = native_terminal(&signer);
    for (id, reason) in [
        (ed, "native import requires a P-256 security key"),
        (software, "native import requires a P-256 security key"),
        (
            Identity {
                fingerprint: wrong.fingerprint,
                ..real.clone()
            },
            "does not match the selected fingerprint",
        ),
        (
            Identity {
                public: public_link,
                ..real.clone()
            },
            "regular nonsymlink file",
        ),
        (
            Identity {
                public: signer.path("bin"),
                ..real.clone()
            },
            "regular nonsymlink file",
        ),
        (
            Identity {
                handle: signer.path("bin"),
                ..real.clone()
            },
            "regular nonsymlink file",
        ),
        (
            Identity {
                handle: link,
                ..real
            },
            "regular nonsymlink file",
        ),
    ] {
        review(&mut view, Some(&id));
        view.send(ENTER);
        let refusal = view.see("Operation needs attention");
        assert!(refusal.contains(reason), "{refusal}");
        assert!(!signer.path("home/policy/enrollment.json").exists());
        assert!(workflow::list(&signer.sessions()).unwrap().is_empty());
        assert!(signer.calls_since(before).is_empty());
    }
    quit(view);
}

#[test]
#[trace(
    "FR-005-AC-14",
    "FR-005-AC-15",
    "FR-007-AC-10",
    "FR-015-AC-3",
    "FR-018-AC-6"
)]
fn native_public_file_is_rechecked_after_companion_and_recovers_without_another_generation() {
    let signer = Installation::new();
    let real = identity(&signer, "existing", "ecdsa-sk");
    let other = identity(&signer, "different", "ecdsa-sk");
    let original = std::fs::read(&real.public).unwrap();
    let before = signer.journal().len();
    let mut view = native_terminal(&signer);
    review(&mut view, Some(&real));
    view.send(ENTER);
    // Seeing the passphrase prompt proves the first identity check completed.
    view.see_prompt("Set up signing  /  Companion key  /  OpenSSH");
    std::fs::copy(&other.public, &real.public).unwrap();
    view.prompt("(empty for no passphrase): ", &typed(PASSPHRASE));
    view.prompt("Enter same passphrase again: ", &typed(PASSPHRASE));
    view.see("does not match the selected fingerprint");
    assert!(!signer.path("home/policy/enrollment.json").exists());
    let saved = session(&signer, "enroll");
    assert_eq!(saved.stage(), Stage::Enroll(EnrollStage::PartiallyEnrolled));
    let bytes = std::fs::read(saved.key_path(KeyRole::Companion)).unwrap();
    drop(saved);
    std::fs::write(&real.public, original).unwrap();
    menu(&mut view, STATUS);
    view.step("Choose a session", ENTER);
    view.step("Continue the enrollment", ENTER);
    view.step("Continue to OpenSSH", ENTER);
    view.see("Signer enrolled");
    let saved = session(&signer, "enroll");
    assert_eq!(saved.stage(), Stage::Enroll(EnrollStage::Published));
    assert!(std::fs::read(saved.key_path(KeyRole::Companion)).unwrap() == bytes);
    assert_eq!(
        signer.enrollment().primary().public.fingerprint,
        real.fingerprint
    );
    assert_eq!(signer.journal().len(), before);
    quit(view);
}

#[test]
#[trace(
    "FR-004-AC-21",
    "FR-004-AC-24",
    "FR-015-AC-10",
    "FR-015-AC-3",
    "FR-018-AC-7",
    "FR-018-AC-11",
    "NFR-002-AC-7"
)]
fn platform_failures_retry_only_the_primary() {
    for native in [true, false] {
        for (scenario, reason) in [
            (
                Scenario {
                    touch: Touch::Declined,
                    ..Scenario::default()
                },
                Failure::TouchDeclined,
            ),
            (
                Scenario {
                    touch: Touch::TimedOut,
                    ..Scenario::default()
                },
                Failure::TouchTimedOut,
            ),
            (
                Scenario {
                    device: Device::Absent,
                    ..Scenario::default()
                },
                Failure::NoDevice,
            ),
            (
                Scenario {
                    device: Device::RemovedDuringOperation,
                    ..Scenario::default()
                },
                Failure::Removed,
            ),
            (
                Scenario {
                    authenticator: "other".into(),
                    ..Scenario::default()
                },
                Failure::ForeignCredential,
            ),
        ] {
            retry_primary(native, scenario, reason);
        }
    }
}

fn retry_primary(native: bool, scenario: Scenario, reason: Failure) {
    let signer = Installation::new();
    let mut view = platform_signer(&signer, native);
    sign_companion(&signer, &mut view, "failed");
    signer.script(&scenario);
    let before = signer.journal().len();
    sign_step(&mut view, (!native).then_some(("Enter PIN for", PIN)));
    view.see("Operation needs attention");
    let calls = signer.calls_since(before);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].failure, Some(reason));
    let saved = session(&signer, "sign");
    assert_eq!(saved.stage(), Stage::Sign(SignStage::ObservedFailure));
    let failed_operation = saved.record().operation_id;
    assert!(workflow::response(&saved).is_err());
    let steps = &saved.record().signing().unwrap().steps;
    let first = steps[0].verified.clone().unwrap();
    assert!(steps[1].verified.is_none());
    drop(saved);
    signer.script(&Scenario::default());
    menu(&mut view, STATUS);
    view.step(
        "Choose a session",
        &down(row_in(&signer, "observed_failure")),
    );
    view.step("Retry: return the attempt", ENTER);
    view.step("Retry this signing session", ENTER);
    view.see("partially_signed");
    menu(&mut view, SIGN);
    view.step("Choose what to sign", &down(1));
    view.see("Primary key");
    sign_step(&mut view, (!native).then_some(("Enter PIN for", PIN)));
    finish(&mut view, &signer.path("response.json"));
    let saved = session(&signer, "sign");
    assert_eq!(saved.stage(), Stage::Sign(SignStage::Verified));
    assert_ne!(saved.record().operation_id, failed_operation);
    assert_eq!(
        saved.record().signing().unwrap().steps[0].verified.as_ref(),
        Some(&first)
    );
    let calls = signer.calls_since(before);
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|c| c.operation == Operation::Sign));
    assert_eq!(calls[1].failure, None);
    quit(view);
}

#[test]
#[trace("FR-005-AC-11", "FR-005-AC-7", "NFR-002-AC-2")]
fn linux_release_refuses_the_same_identity_the_test_child_can_import() {
    let signer = Installation::new();
    let id = identity(&signer, "existing", "ecdsa-sk");
    let before = signer.journal().len();
    // The Linux UI now hides native enrollment. Ask the release CLI for
    // the identical plan to keep testing the core's independent refusal.
    let refused = run(
        &signer,
        &[
            "--plain",
            "enroll",
            "--principal",
            "operator",
            "--mode",
            "macos-native",
            "--companion",
            "--handle",
            text(&id.handle),
            "--public-key",
            text(&id.public),
            "--identity",
            "fixture.identity",
            "--fingerprint",
            &id.fingerprint,
        ],
    );
    assert_ne!(refused.exit, 0);
    assert!(
        refused
            .transcript
            .contains("macOS FIDO security key provider"),
        "{}",
        refused.transcript
    );
    assert!(workflow::list(&signer.sessions()).unwrap().is_empty());
    assert!(!signer.path("home/policy/enrollment.json").exists());
    assert!(signer.calls_since(before).is_empty());
    let mut view = native_terminal(&signer);
    enroll(&signer, &mut view, Some(&id));
    quit(view);
}

// A failed session may not export a response. Present the retained signatures
// independently to the verifier so a signer-side refusal cannot mask a verifier bug.
fn evidence_from_failed_attempt(signer: &Installation, path: &Path) {
    use ix_signet::statement::{Response, SignatureEntry};
    let saved = session(signer, "sign");
    assert_eq!(saved.stage(), Stage::Sign(SignStage::ObservedFailure));
    assert!(workflow::response(&saved).is_err());
    let work = saved.record().signing().unwrap();
    let signatures = work
        .steps
        .iter()
        .map(|step| {
            let file = match step.role {
                KeyRole::Companion => {
                    let id = step.verified.as_ref().unwrap().operation_id;
                    saved
                        .directory()
                        .join(format!("attempts/{id}/request.json.sig"))
                }
                KeyRole::Primary => {
                    assert!(step.verified.is_none());
                    saved.signature_path()
                }
            };
            SignatureEntry {
                role: step.role,
                signature: std::fs::read_to_string(file).unwrap(),
            }
        })
        .collect();
    let response = Response::new(work.request.clone(), signatures).unwrap();
    std::fs::write(path, serde_json::to_vec(&response).unwrap()).unwrap();
}

#[derive(Clone, Copy, Debug)]
enum DeviceChoice {
    Touch,
    Verified,
    NoTouch,
    Native,
    Hello,
}

fn single_signer(signer: &Installation, method: usize, mode: SignerMode) -> ViewDriver {
    enroll_security_key(signer, method);
    let mut view = launch(signer, &[]);
    assert_eq!(signer.enrollment().primary().public.mode, mode);
    let request = requested(signer, "flags");
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    view
}

fn flag_matrix(choice: DeviceChoice) {
    use DeviceChoice::*;
    for (byte, up, uv) in [
        (0, false, false),
        (1, true, false),
        (4, false, true),
        (5, true, true),
    ] {
        let signer = Installation::new();
        let mut view = match choice {
            Native | Hello => {
                let mut view = platform_signer(&signer, matches!(choice, Native));
                sign_companion(&signer, &mut view, "flags");
                view
            }
            Touch => single_signer(&signer, 1, SignerMode::YubikeyTouch),
            Verified => single_signer(&signer, 2, SignerMode::YubikeyUv),
            NoTouch => single_signer(&signer, 3, SignerMode::YubikeyNoTouch),
        };
        let before = signer.journal().len();
        signer.script(&Scenario {
            reported_flags: Some(byte),
            ..Scenario::default()
        });
        let prompt = match choice {
            Verified => Some(("Enter PIN for ED25519-SK key", PIN)),
            Hello => Some(("Enter PIN for ECDSA-SK key", PIN)),
            Touch | Native | NoTouch => None,
        };
        sign_step(&mut view, prompt);
        let accepted = match choice {
            Touch | Native => up,
            Verified | Hello => up && uv,
            NoTouch => true,
        };
        let response = signer.path("response.json");
        if accepted {
            finish(&mut view, &response);
        } else {
            let refusal = view.see("Operation needs attention");
            assert!(
                refusal.contains("presence/"),
                "{choice:?} {byte}: {refusal}"
            );
            evidence_from_failed_attempt(&signer, &response);
        }
        assert_eq!(
            verify_file(&mut view, &response, ACCEPT),
            accepted,
            "{choice:?} {byte}"
        );
        let facts = view.see("PRIMARY SIGNATURE");
        if !accepted {
            row(&facts, &["Grade", "PresenceMissing"]);
        }
        let primary = facts.split_once("PRIMARY SIGNATURE").unwrap().1;
        row(primary, &["Signature valid", "yes"]);
        row(
            primary,
            &["User presence (UP)", if up { "yes" } else { "no" }],
        );
        row(
            primary,
            &["User verification (UV)", if uv { "yes" } else { "no" }],
        );
        let calls = signer.calls_since(before);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].operation, Operation::Sign);
        assert_eq!(calls[0].pin_given, prompt.is_some());
        assert_eq!(calls[0].reported_flags, Some(byte));
        quit(view);
    }
}

#[test]
#[trace("FR-003-AC-14", "FR-015-AC-9", "FR-017-AC-4", "NFR-002-AC-7")]
fn touch_checks_all_presence_and_verification_combinations() {
    flag_matrix(DeviceChoice::Touch);
}

#[test]
#[trace("FR-003-AC-14", "FR-015-AC-9", "FR-017-AC-4", "NFR-002-AC-7")]
fn verified_checks_all_presence_and_verification_combinations() {
    flag_matrix(DeviceChoice::Verified);
}

#[test]
#[trace("FR-003-AC-14", "FR-015-AC-9", "FR-017-AC-4", "NFR-002-AC-7")]
fn no_touch_checks_all_presence_and_verification_combinations() {
    flag_matrix(DeviceChoice::NoTouch);
}

#[test]
#[trace("FR-003-AC-14", "FR-015-AC-9", "FR-017-AC-4", "NFR-002-AC-7")]
fn native_checks_all_presence_and_verification_combinations() {
    flag_matrix(DeviceChoice::Native);
}

#[test]
#[trace(
    "FR-003-AC-14",
    "FR-015-AC-9",
    "FR-017-AC-4",
    "NFR-002-AC-7",
    "FR-018-AC-15"
)]
fn hello_checks_all_presence_and_verification_combinations() {
    flag_matrix(DeviceChoice::Hello);
}

#[test]
#[trace("FR-005-AC-16", "FR-015-AC-3", "FR-007-AC-10", "NFR-002-AC-7")]
fn hello_primary_failure_keeps_the_companion_private_and_never_retries_generation() {
    for (scenario, reason) in [
        (
            Scenario {
                device: Device::Absent,
                ..Scenario::default()
            },
            Failure::NoDevice,
        ),
        (
            Scenario {
                pin: Pin::Blocked,
                ..Scenario::default()
            },
            Failure::PinBlocked,
        ),
        (
            Scenario {
                touch: Touch::TimedOut,
                ..Scenario::default()
            },
            Failure::TouchTimedOut,
        ),
    ] {
        let signer = Installation::new();
        let mut view = platform_terminal(&signer, false);
        review(&mut view, None);
        signer.script(&scenario);
        companion(&mut view);
        if reason != Failure::NoDevice {
            view.prompt("Enter PIN for", &typed(PIN));
        }
        view.see("Operation needs attention");
        assert_eq!(signer.journal().last().unwrap().failure, Some(reason));
        let saved = session(&signer, "enroll");
        assert_eq!(saved.stage(), Stage::Enroll(EnrollStage::ObservedFailure));
        assert!(saved.key_path(KeyRole::Companion).is_file());
        assert!(!saved.key_path(KeyRole::Primary).exists());
        drop(saved);
        let before = signer.journal().len();
        signer.script(&Scenario::default());
        menu(&mut view, STATUS);
        view.step("Choose a session", ENTER);
        let actions = view.see("Archive");
        assert!(!actions.contains("Continue the enrollment") && !actions.contains("Retry: return"));
        view.send(ESCAPE);
        view.see("ACTIVITY");
        assert_eq!(signer.journal().len(), before);
        assert!(!signer.path("home/policy/enrollment.json").exists());
        quit(view);
    }
}

#[test]
#[trace(
    "FR-007-AC-16",
    "FR-007-AC-5",
    "FR-015-AC-2",
    "NFR-002-AC-2",
    "FR-018-AC-1",
    "FR-018-AC-15",
    "FR-018-AC-19"
)]
fn platform_status_and_method_picker_agree_without_contacting_the_provider() {
    for (native, label, method, hidden) in [
        (true, "macOS identity", "macOS · import", "Windows Hello"),
        (false, "Windows Hello", "Windows Hello", "macOS"),
    ] {
        let signer = Installation::new();
        let mut view = platform_terminal(&signer, native);
        menu(&mut view, SUPPORT);
        let screen = view.see("SIGNING OPTIONS");
        if native {
            row(&screen, &["✓ YubiKey", "USB connected", "FIDO advertised"]);
        } else {
            row(&screen, &["Yubico USB", "Connected", "model unknown"]);
            assert!(!screen.contains("FIDO advertised"), "{screen}");
        }
        row(&screen, &["✓ FIDO provider", "helper working"]);
        if native {
            row(&screen, &[label, "Supported with a companion"]);
        } else {
            row(&screen, &[label, "Could not check"]);
            row(&screen, &["Hello signing", "Native signing unavailable"]);
        }
        assert!(!screen.contains(hidden), "{screen}");
        view.send(DETAILS);
        let details = view.see("UNAVAILABLE ACTIONS");
        assert!(!details.contains(hidden), "{details}");
        menu(&mut view, ENROLL);
        view.step("Signing method", "\x1b[D");
        let last = view.see(method);
        if !native {
            assert!(last.contains("Windows Hello declaration"), "{last}");
            assert!(last.contains("never in OpenSSH"), "{last}");
        }
        row(&last, &["Post-quantum", "Required"]);
        assert_eq!(last.contains("CTK reference"), native);
        assert!(!last.contains(hidden));
        view.send(RIGHT);
        view.step("Software key", ESCAPE);
        view.see("Not configured");
        quit(view);
        assert!(signer.journal().is_empty());
        assert!(!signer.path("home").exists());
    }
}

fn platform_round_trip(hello: bool) {
    let signer = Installation::new();
    let (fixture, steps, label, mode, class) = if hello {
        (
            "capability::simulated_native::hello_terminal",
            5,
            "Windows Hello · PIN",
            6,
            5,
        )
    } else {
        (
            "capability::simulated_native::fingerprint_terminal",
            4,
            "Fingerprint · Linux TPM",
            5,
            4,
        )
    };
    let mut view = fixture_terminal(&signer, fixture);
    menu(&mut view, ENROLL);
    view.step("Signing method", &RIGHT.repeat(steps));
    let screen = view.see(label);
    row(&screen, &["Post-quantum", "Required"]);
    row(&screen, &["Companion", "mldsa44-ed25519"]);
    view.send("\r\r\roperator\r\r");
    view.see("Review signer setup");
    assert!(signer.journal().is_empty());
    companion(&mut view);
    view.see("Signer enrolled");
    let enrollment = signer.enrollment();
    let key = &enrollment.primary().public;
    assert_eq!(
        key.mode,
        if hello {
            SignerMode::WindowsHello
        } else {
            SignerMode::LinuxFingerprint
        }
    );
    let public = signer.path("platform-enrollment.json");
    export_enrollment(&mut view, &public);
    let bytes = std::fs::read_to_string(&public).unwrap();
    assert!(!bytes.contains("credential") && !bytes.contains(text(&signer.path(""))));
    sign_companion(&signer, &mut view, "native");
    sign_step(&mut view, None);
    let response = signer.path("platform-response.json");
    finish(&mut view, &response);
    quit(view);
    assert!(signer.journal().is_empty());

    let receiver = Installation::new();
    let mut view = launch(&receiver, &[]);
    menu(&mut view, TRUST);
    view.step("Enrollment file", &typed(text(&public)));
    view.step(FINGERPRINT_FIELD, &typed(&key.fingerprint));
    view.send(&format!(
        "{}\r{}\r{RIGHT}\r",
        RIGHT.repeat(mode),
        RIGHT.repeat(class)
    ));
    view.step(
        "Companion fingerprint",
        &typed(&enrollment.keys().companion().unwrap().public.fingerprint),
    );
    view.send(ENTER);
    let preview = view.see("Trust these keys");
    row(&preview, &["Mode", key.mode.as_str()]);
    view.send(ENTER);
    view.see("Signer trusted");
    assert!(verify_file(&mut view, &response, ACCEPT));
    let facts = view.see("PRIMARY SIGNATURE");
    let (_, primary) = facts.split_once("PRIMARY SIGNATURE").unwrap();
    row(primary, &["Signature valid", "yes"]);
    for flag in ["User presence (UP)", "User verification (UV)"] {
        assert_eq!(
            primary
                .lines()
                .any(|l| l.contains(flag) && l.contains("yes")),
            hello
        );
    }
    assert!(receiver.journal().is_empty());
    quit(view);
}

#[test]
#[trace(
    "FR-018-AC-2",
    "FR-018-AC-6",
    "FR-018-AC-7",
    "FR-018-AC-12",
    "FR-018-AC-13",
    "NFR-002-AC-2"
)]
fn platform_hello_dual_signing_and_offline_verification() {
    platform_round_trip(true);
}

#[test]
#[trace(
    "FR-018-AC-2",
    "FR-018-AC-6",
    "FR-018-AC-7",
    "FR-018-AC-12",
    "FR-018-AC-13",
    "NFR-002-AC-2"
)]
fn platform_fingerprint_dual_signing_and_offline_verification() {
    platform_round_trip(false);
}
