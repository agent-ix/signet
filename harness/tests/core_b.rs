// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Two-key enrollment and ordered two-step signing: an ML-DSA companion file
//! key and a security key from the fake provider. Run only in the harness image
//! (`make fido-harness`). The `PM-` numbers are rows of the path matrix.
mod support;

use std::{path::Path, time::Duration};

use ix_signet::{
    acceptance::SelectedPolicy,
    attempt::FailureClass,
    enrollment::{EnrollmentPlan, KeyRequest},
    identity::LocalPolicy,
    keys::{default_class, KeyRole, KeyType, SignerMode},
    openssh::OpenSsh,
    session::{EnrollStage, OperatorAction, Session, SessionView, SignStage, Stage},
    statement::{Profile, Request},
    workflow, ErrorCode, ErrorLayer,
};
use ix_trace_rs::trace;
use signet_fido_harness::scenario::{Device, Scenario};
use support::{eventually, statement, Finished, Installation, Terminal, PIN};

/// A fixture protecting a companion key that lives only in the container.
const PASSPHRASE: &str = "companion-fixture-passphrase";
/// Set on a test that runs itself as one step on its own terminal.
const STEP: &str = "SIGNET_HARNESS_STEP";
const SESSION: &str = "SIGNET_HARNESS_SESSION";

const SIGNED: Stage = Stage::Sign(SignStage::Verified);
const PARTIAL: Stage = Stage::Sign(SignStage::PartiallySigned);
const FAILED: Stage = Stage::Sign(SignStage::ObservedFailure);
const INTERRUPTED: (ErrorCode, ErrorLayer) = (ErrorCode::Interrupted, ErrorLayer::Session);

const DUAL: [&str; 7] = [
    "--plain",
    "enroll",
    "--mode",
    "yubikey-touch",
    "--companion",
    "--principal",
    "operator",
];

fn run(installation: &Installation, arguments: &[&str], passphrase: &str) -> Finished {
    Terminal::spawn(&installation.signet(arguments)).converse(passphrase, PIN)
}
fn dual() -> Installation {
    let installation = Installation::new();
    let finished = run(&installation, &DUAL, PASSPHRASE);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    installation
}
/// A signing session for the enrolled pair, expiring in `seconds`.
fn session(installation: &Installation, seconds: u64) -> String {
    let statement = statement(&installation.enrollment(), seconds);
    installation.import(&Request::new(statement, Profile::FullV2).unwrap())
}
fn view(installation: &Installation, session: &str) -> SessionView {
    SessionView::read(&installation.sessions(), session.parse().unwrap()).unwrap()
}
fn stage(installation: &Installation, session: &str) -> Stage {
    view(installation, session).stage()
}
fn only_session(installation: &Installation) -> String {
    let listed = workflow::list(&installation.sessions()).unwrap();
    assert_eq!(listed.len(), 1);
    listed[0].session_id.to_string()
}
fn sign(installation: &Installation, session: &str, passphrase: &str) -> Finished {
    run(
        installation,
        &["--plain", "sign", "--session", session],
        passphrase,
    )
}
/// Run `test` again on its own terminal with `STEP` set to the installation.
fn step_process(installation: &Installation, test: &str, session: &str) -> Finished {
    Terminal::spawn(&[
        "/usr/bin/env".into(),
        format!("{STEP}={}", installation.path("").display()),
        format!("{SESSION}={session}"),
        std::env::current_exe().unwrap().display().to_string(),
        "--exact".into(),
        test.into(),
        "--include-ignored".into(),
        "--nocapture".into(),
    ])
    .converse(PASSPHRASE, PIN)
}
fn step_target() -> Option<(std::path::PathBuf, String)> {
    Some((
        std::env::var(STEP).ok()?.into(),
        std::env::var(SESSION).ok()?,
    ))
}
/// Sign exactly the next step, as a process that then ends.
fn sign_one(installation: &Path, session: &str) {
    let tool = OpenSsh::new(&installation.join("bin/ssh-keygen")).unwrap();
    let mut session = Session::open(
        &installation.join("home/sessions"),
        session.parse().unwrap(),
    )
    .unwrap();
    let attempt = workflow::sign_step(
        &mut session,
        &tool,
        &LocalPolicy::new(&installation.join("home/policy")),
        OperatorAction::Unknown,
    )
    .unwrap();
    assert!(attempt.refusal.is_none(), "{:?}", attempt.refusal);
}

/// PM-190, PM-198 and PM-200.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace(
    "FR-015-AC-3",
    "FR-015-AC-6",
    "FR-015-AC-8",
    "FR-015-AC-10",
    "FR-004-AC-25",
    "FR-004-AC-24"
)]
fn a_dual_enrollment_publishes_both_keys_and_signs_both_in_order() {
    let installation = dual();
    let enrolled = only_session(&installation);
    assert_eq!(
        stage(&installation, &enrolled),
        Stage::Enroll(EnrollStage::Published)
    );
    let enrollment = installation.enrollment();
    assert_eq!(
        enrollment
            .signers()
            .iter()
            .map(|signer| (signer.role, signer.key_type))
            .collect::<Vec<_>>(),
        [
            (KeyRole::Companion, KeyType::Mldsa44Ed25519),
            (KeyRole::Primary, KeyType::Ed25519Sk)
        ]
    );
    let allowed =
        std::fs::read_to_string(installation.path("home/policy/allowed-signers")).unwrap();
    assert_eq!(allowed.lines().count(), 2);

    let session = session(&installation, 300);
    let before = installation.journal().len();
    let response = installation.path("response.json");
    let finished = run(
        &installation,
        &[
            "--plain",
            "sign",
            "--session",
            &session,
            "--output",
            response.to_str().unwrap(),
        ],
        PASSPHRASE,
    );
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    let companion = finished.transcript.find("Enter passphrase").unwrap();
    let touch = finished.transcript.find("Confirm user presence").unwrap();
    assert!(companion < touch, "{}", finished.transcript);
    assert_eq!(installation.calls_since(before).len(), 1);
    assert_eq!(stage(&installation, &session), SIGNED);
    let (exit, verdict) = installation.signet_json(&[
        "verify",
        "--response",
        response.to_str().unwrap(),
        "--audience",
        "local",
    ]);
    assert_eq!(exit, Some(0), "{verdict}");
    assert_eq!(verdict["grade"], "approved");
    assert_eq!(verdict["tier"], "post_quantum_dual");
}

/// PM-194.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-015-AC-5")]
fn a_companion_without_a_passphrase_is_never_recorded() {
    let installation = Installation::new();
    let finished = run(&installation, &DUAL, "");
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    assert!(
        finished.transcript.contains("opens without a passphrase"),
        "{}",
        finished.transcript
    );
    let session = only_session(&installation);
    let saved = view(&installation, &session);
    assert_eq!(saved.stage(), Stage::Enroll(EnrollStage::ObservedSuccess));
    assert!(saved.key_path(KeyRole::Companion).exists());
    assert!(!installation.path("home/policy/enrollment.json").exists());
    assert_eq!(installation.journal(), Vec::new());
}

/// PM-196.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-16", "FR-004-AC-25")]
fn a_failed_primary_generation_keeps_the_recorded_companion() {
    let installation = Installation::new();
    installation.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    let finished = run(&installation, &DUAL, PASSPHRASE);
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    let session = only_session(&installation);
    let saved = view(&installation, &session);
    assert_eq!(saved.stage(), Stage::Enroll(EnrollStage::ObservedFailure));
    let work = saved.record().enrolling().unwrap();
    assert!(work.steps[0].identity.is_some());
    assert!(work.steps[1].identity.is_none());
    assert_eq!(
        saved.record().attempt().unwrap().failure_class,
        Some(FailureClass::DeviceNotFound)
    );
}

/// PM-195 and PM-199.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-25", "FR-012-AC-1", "FR-015-AC-3")]
fn an_enrollment_stopped_after_the_companion_is_continued() {
    if let Some((installation, _)) = step_target() {
        let tool = OpenSsh::new(&installation.join("bin/ssh-keygen")).unwrap();
        let policy = LocalPolicy::new(&installation.join("home/policy"));
        let plan = EnrollmentPlan::admit(
            "operator",
            [
                KeyRequest {
                    role: KeyRole::Companion,
                    mode: SignerMode::Software,
                    declared_class: default_class(SignerMode::Software),
                    key_type: Some(KeyType::Mldsa44Ed25519),
                },
                KeyRequest::primary(SignerMode::YubikeyTouch),
            ],
        )
        .unwrap();
        let mut session = workflow::begin_enrollment(
            &installation.join("home/sessions"),
            &tool,
            &plan,
            &policy,
            None,
        )
        .unwrap();
        let attempt =
            workflow::enroll_step(&mut session, &tool, &policy, OperatorAction::Unknown).unwrap();
        assert!(attempt.refusal.is_none(), "{:?}", attempt.refusal);
        return;
    }
    let installation = Installation::new();
    let finished = step_process(
        &installation,
        "an_enrollment_stopped_after_the_companion_is_continued",
        "",
    );
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    let session = only_session(&installation);
    assert_eq!(
        stage(&installation, &session),
        Stage::Enroll(EnrollStage::PartiallyEnrolled)
    );
    let mut open = installation.open(&session);
    let refused =
        workflow::publish_enrollment(&mut open, &installation.tool(), &installation.policy())
            .unwrap_err();
    assert_eq!((refused.code, refused.layer), INTERRUPTED);
    assert!(!installation.path("home/policy/enrollment.json").exists());
    drop(open);
    let finished = run(
        &installation,
        &["--plain", "enroll", "--session", &session],
        PASSPHRASE,
    );
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(
        stage(&installation, &session),
        Stage::Enroll(EnrollStage::Published)
    );
}

/// PM-202, PM-203, PM-205 and PM-208.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace(
    "FR-004-AC-24",
    "FR-015-AC-10",
    "FR-008-AC-2",
    "FR-004-AC-21",
    "FR-004-AC-8"
)]
fn a_partial_signature_set_yields_nothing_until_it_is_complete() {
    if let Some((installation, session)) = step_target() {
        sign_one(&installation, &session);
        return;
    }
    let installation = dual();
    let session = session(&installation, 300);
    let finished = step_process(
        &installation,
        "a_partial_signature_set_yields_nothing_until_it_is_complete",
        &session,
    );
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(stage(&installation, &session), PARTIAL);

    let saved = view(&installation, &session);
    let refused = workflow::response(&saved).map(drop).unwrap_err();
    assert_eq!((refused.code, refused.layer), INTERRUPTED);
    let verifier = SelectedPolicy::built_in().unwrap();
    let refused = workflow::export(
        &saved,
        &installation.tool(),
        &installation.policy(),
        &verifier,
    )
    .map(drop)
    .unwrap_err();
    assert_eq!((refused.code, refused.layer), INTERRUPTED);
    let companion = saved.record().signing().unwrap().steps[0]
        .verified
        .clone()
        .unwrap();
    let signature = saved.directory().join(format!(
        "attempts/{}/request.json.sig",
        companion.operation_id
    ));
    drop(saved);

    // A changed or removed earlier signature stops the next step before any
    // child: the refusal comes ahead of the terminal check.
    let original = std::fs::read(&signature).unwrap();
    let calls = installation.journal().len();
    for changed in [Some(&b"changed"[..]), None] {
        match changed {
            Some(bytes) => std::fs::write(&signature, bytes).unwrap(),
            None => std::fs::remove_file(&signature).unwrap(),
        }
        let mut open = installation.open(&session);
        let refused = workflow::sign_step(
            &mut open,
            &installation.tool(),
            &installation.policy(),
            OperatorAction::Unknown,
        )
        .map(drop)
        .unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Artifact, ErrorLayer::Session),
            "{refused:?}"
        );
        drop(open);
        let finished = sign(&installation, &session, PASSPHRASE);
        assert_ne!(finished.exit, 0, "{}", finished.transcript);
    }
    assert_eq!(installation.journal().len(), calls);
    std::fs::write(&signature, original).unwrap();
    // A removed file comes back with the private mode it had.
    std::fs::set_permissions(
        &signature,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(stage(&installation, &session), PARTIAL);

    installation.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    let finished = sign(&installation, &session, PASSPHRASE);
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(stage(&installation, &session), FAILED);
    let operation = view(&installation, &session).record().operation_id;
    let (exit, summary) = installation.signet_json(&["retry", "--session", &session]);
    assert_eq!(exit, Some(0), "{summary}");
    let saved = view(&installation, &session);
    assert_eq!(saved.stage(), PARTIAL);
    assert_ne!(saved.record().operation_id, operation);
    assert!(saved.record().signing().unwrap().steps[0]
        .verified
        .is_some());
    drop(saved);

    installation.script(&Scenario::default());
    let finished = sign(&installation, &session, PASSPHRASE);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    // The companion does not sign again.
    assert!(
        !finished.transcript.contains("Enter passphrase"),
        "{}",
        finished.transcript
    );
    assert_eq!(stage(&installation, &session), SIGNED);
}

/// PM-204.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-15")]
fn a_window_that_closes_between_the_steps_admits_no_second_signature() {
    if let Some((installation, session)) = step_target() {
        sign_one(&installation, &session);
        return;
    }
    let installation = dual();
    let session = session(&installation, 8);
    let finished = step_process(
        &installation,
        "a_window_that_closes_between_the_steps_admits_no_second_signature",
        &session,
    );
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    std::thread::sleep(Duration::from_secs(10));
    let record = std::fs::read(
        view(&installation, &session)
            .directory()
            .join("session.json"),
    );
    let calls = installation.journal().len();
    let finished = sign(&installation, &session, PASSPHRASE);
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    assert!(
        finished.transcript.contains("the request window is closed"),
        "{}",
        finished.transcript
    );
    assert_eq!(installation.journal().len(), calls);
    assert_eq!(stage(&installation, &session), PARTIAL);
    assert_eq!(
        std::fs::read(
            view(&installation, &session)
                .directory()
                .join("session.json")
        )
        .unwrap(),
        record.unwrap()
    );
}

/// PM-206.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-012-AC-6")]
fn a_wrong_companion_passphrase_is_its_own_failure_class() {
    let installation = dual();
    let session = session(&installation, 300);
    let calls = installation.journal().len();
    let finished = sign(&installation, &session, "not the passphrase");
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    let saved = view(&installation, &session);
    assert_eq!(saved.stage(), FAILED);
    assert_eq!(
        saved.record().attempt().unwrap().failure_class,
        Some(FailureClass::KeyFileRefused),
        "{}",
        finished.transcript
    );
    assert!(saved.record().signing().unwrap().steps[0]
        .verified
        .is_none());
    assert_eq!(installation.journal().len(), calls);
}

/// PM-207: a companion-key signature found at the primary step's path. OpenSSH
/// itself refuses a swapped handle, so the signature is placed and reconciled.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-015-AC-9")]
fn a_step_signed_by_the_other_enrolled_key_is_refused() {
    if let Some((installation, session)) = step_target() {
        sign_one(&installation, &session);
        return;
    }
    let installation = dual();
    let session = session(&installation, 300);
    let finished = step_process(
        &installation,
        "a_step_signed_by_the_other_enrolled_key_is_refused",
        &session,
    );
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    // Leave the primary attempt without a result.
    installation.script(&Scenario {
        device: Device::Unresponsive,
        ..Scenario::default()
    });
    let before = installation.journal().len();
    let mut terminal =
        Terminal::spawn(&installation.signet(&["--plain", "sign", "--session", &session]));
    eventually("the provider call", || {
        installation.journal().len() > before
    });
    terminal.send(b"\x03");
    terminal.finish();

    let saved = view(&installation, &session);
    let payload = saved.directory().join(format!(
        "attempts/{}/request.json",
        saved.record().operation_id
    ));
    let work = saved.record().signing().unwrap();
    let namespace = work.request.statement().fields().purpose.namespace();
    let companion = installation
        .enrollment()
        .keys()
        .iter()
        .next()
        .unwrap()
        .handle
        .clone();
    let signed = Terminal::spawn(&[
        installation.keygen().display().to_string(),
        "-Y".into(),
        "sign".into(),
        "-n".into(),
        namespace.into(),
        "-f".into(),
        companion.display().to_string(),
        payload.display().to_string(),
    ])
    .converse(PASSPHRASE, PIN);
    assert_eq!(signed.exit, 0, "{}", signed.transcript);
    drop(saved);

    let (_, reconciled) = installation.signet_json(&["resume", "--session", &session]);
    assert_eq!(reconciled["refusal"]["code"], "identity", "{reconciled}");
    assert_eq!(reconciled["refusal"]["layer"], "identity", "{reconciled}");
    assert_eq!(stage(&installation, &session), FAILED);
}

/// A Windows Hello declaration states its tier before any key exists and always
/// carries a post-quantum companion.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-17", "FR-015-AC-2")]
fn a_windows_hello_declaration_states_its_tier_and_needs_a_companion() {
    let installation = Installation::new();
    let mut arguments = DUAL.to_vec();
    arguments.extend(["--class", "windows-hello-tpm"]);
    let alone: Vec<&str> = arguments
        .iter()
        .copied()
        .filter(|argument| *argument != "--companion")
        .collect();
    let finished = run(&installation, &alone, PASSPHRASE);
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    assert!(workflow::list(&installation.sessions()).unwrap().is_empty());

    let finished = run(&installation, &arguments, PASSPHRASE);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    let statement = finished
        .transcript
        .find("this primary key is tier classical_256: it needs a companion key")
        .unwrap_or_else(|| panic!("{}", finished.transcript));
    let first_prompt = finished.transcript.find("Enter passphrase").unwrap();
    assert!(statement < first_prompt, "{}", finished.transcript);
}
