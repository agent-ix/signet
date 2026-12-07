// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Each user story from the command line, with the release binary and the fake
//! provider. Run only in the harness image (`make fido-harness`). The `PM-`
//! numbers are rows of the path matrix.
mod support;

use std::path::Path;

use ix_signet::{
    enrollment::PublicEnrollment,
    session::{EnrollStage, SessionView, SignStage, Stage},
    workflow,
};
use ix_trace_rs::trace;
use serde_json::Value;
use signet_fido_harness::scenario::{Device, Operation, Scenario};
use support::{statement, Finished, Installation, Terminal, PIN};

/// A fixture protecting a companion key that lives only in the container.
const PASSPHRASE: &str = "companion-fixture-passphrase";

fn run(installation: &Installation, arguments: &[&str]) -> Finished {
    Terminal::spawn(&installation.signet(arguments)).converse(PASSPHRASE, PIN)
}
fn succeed(installation: &Installation, arguments: &[&str]) -> Finished {
    let finished = run(installation, arguments);
    assert_eq!(finished.exit, 0, "{arguments:?}: {}", finished.transcript);
    finished
}
fn answered(installation: &Installation, arguments: &[&str]) -> Value {
    let (code, value) = installation.signet_json(arguments);
    assert_eq!(code, Some(0), "{arguments:?}: {value}");
    value
}
/// The code and layer of a refused command.
fn refused(installation: &Installation, arguments: &[&str]) -> (String, String) {
    let (code, value) = installation.signet_json(arguments);
    assert_ne!(code, Some(0), "{arguments:?}");
    (
        value["code"].as_str().unwrap_or_default().to_owned(),
        value["layer"].as_str().unwrap_or_default().to_owned(),
    )
}
fn pair(code: &str, layer: &str) -> (String, String) {
    (code.into(), layer.into())
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn enrolled(companion: bool) -> Installation {
    let installation = Installation::new();
    let mut arguments = vec![
        "--plain",
        "enroll",
        "--mode",
        "yubikey-touch",
        "--principal",
        "operator",
    ];
    if companion {
        arguments.push("--companion");
    }
    succeed(&installation, &arguments);
    installation
}
fn only_session(installation: &Installation) -> String {
    let listed = workflow::list(&installation.sessions()).unwrap();
    assert_eq!(listed.len(), 1);
    listed[0].session_id.to_string()
}
fn stage(installation: &Installation, session: &str) -> Stage {
    SessionView::read(&installation.sessions(), session.parse().unwrap())
        .unwrap()
        .stage()
}
fn signatures_made(installation: &Installation) -> usize {
    installation
        .journal()
        .iter()
        .filter(|call| call.operation == Operation::Sign && call.failure.is_none())
        .count()
}
/// The public enrollment of the signer, written by `trust export`.
fn exported(installation: &Installation) -> (std::path::PathBuf, PublicEnrollment) {
    let public = installation.path("public.json");
    answered(
        installation,
        &["trust", "export", "--output", text(&public)],
    );
    let enrollment = PublicEnrollment::decode(&std::fs::read(&public).unwrap()).unwrap();
    (public, enrollment)
}
/// A request file for the signer, made by `requester` from its statement.
fn requested(requester: &Installation, signer: &Installation, name: &str) -> std::path::PathBuf {
    let source = requester.path(&format!("{name}-statement.json"));
    std::fs::write(
        &source,
        serde_json::to_vec(&statement(&signer.enrollment(), 600)).unwrap(),
    )
    .unwrap();
    let request = requester.path(&format!("{name}-request.json"));
    answered(
        requester,
        &[
            "request",
            "--statement",
            text(&source),
            "--output",
            text(&request),
        ],
    );
    request
}
/// Sign a request file into a response file.
fn signed(installation: &Installation, request: &Path) -> std::path::PathBuf {
    let response = request.with_extension("response.json");
    succeed(
        installation,
        &[
            "--plain",
            "sign",
            "--request",
            text(request),
            "--output",
            text(&response),
        ],
    );
    response
}
/// The receiver's import of `public` into its own policy.
fn import<'a>(
    public: &'a Path,
    enrollment: &'a PublicEnrollment,
    policy: &'a Path,
) -> Vec<&'a str> {
    let primary = enrollment.keys().primary();
    let mut arguments = vec![
        "--policy",
        text(policy),
        "trust",
        "import",
        "--file",
        text(public),
        "--fingerprint",
        &primary.fingerprint,
        "--mode",
        "yubikey-touch",
        "--class",
        "yubikey-fido2",
    ];
    if let Some(companion) = enrollment.keys().companion() {
        arguments.extend(["--companion-fingerprint", &companion.fingerprint]);
    }
    arguments
}

/// US-001: a dual signature stops between its keys and is finished, without
/// signing the first again.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-21", "FR-004-AC-24", "FR-006-AC-6", "FR-006-AC-10")]
fn us001_interrupted_dual_signing_is_resumed() {
    let signer = enrolled(true);
    let request = requested(&signer, &signer, "dual");
    signer.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    let failed = run(&signer, &["--plain", "sign", "--request", text(&request)]);
    assert_ne!(failed.exit, 0);
    assert!(
        failed.transcript.contains("attempt_failed/"),
        "{}",
        failed.transcript
    );
    let listed = answered(&signer, &["status"]);
    let session = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["summary"]["kind"] == "sign")
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        stage(&signer, &session),
        Stage::Sign(SignStage::ObservedFailure)
    );
    signer.script(&Scenario::default());
    answered(&signer, &["retry", "--session", &session]);
    assert_eq!(
        stage(&signer, &session),
        Stage::Sign(SignStage::PartiallySigned)
    );
    let before = signatures_made(&signer);
    succeed(&signer, &["--plain", "sign", "--session", &session]);
    assert_eq!(stage(&signer, &session), Stage::Sign(SignStage::Verified));
    assert_eq!(signatures_made(&signer), before + 1);
}

/// US-002: setup reports each route and changes nothing.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-1", "FR-005-AC-6", "FR-006-AC-1")]
fn us002_setup_reports_each_route() {
    let installation = Installation::new();
    let report = answered(&installation, &["setup"]);
    assert_eq!(report["software"]["capability"], "available");
    let routes = report["key_types"].as_array().unwrap();
    for key_type in ["ed25519_sk", "ecdsa_sk", "mldsa44_ed25519"] {
        let route = routes
            .iter()
            .find(|route| route["key_type"] == key_type)
            .unwrap_or_else(|| panic!("{key_type}: {report}"));
        assert_eq!(route["capability"], "available", "{key_type}");
    }
    assert_ne!(report["macos_native"]["capability"], "available");
    assert!(!installation.path("home").exists());
    assert!(installation.journal().is_empty());
}

/// US-003: enrollment publishes the identity.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-3", "FR-005-AC-5", "FR-006-AC-1")]
fn us003_enroll_and_publish() {
    let signer = enrolled(false);
    let session = only_session(&signer);
    assert_eq!(
        stage(&signer, &session),
        Stage::Enroll(EnrollStage::Published)
    );
    assert_eq!(
        answered(&signer, &["status", "--session", &session])["stage"],
        "published"
    );
    assert_eq!(signer.enrollment().principal(), "operator");
}

/// US-005: a host with no signer makes a request for somebody else's.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-23", "FR-001-AC-1", "FR-006-AC-9")]
fn us005_request_on_a_host_with_no_signer() {
    let signer = enrolled(false);
    let requester = Installation::new();
    let request = requested(&requester, &signer, "elsewhere");
    assert!(request.exists());
    assert!(!requester.path("home").exists());
    // The signer signs what the other host made.
    assert!(signed(&signer, &request).exists());
}

/// US-006: import, sign once, and write the verified response again.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-3", "FR-006-AC-8", "FR-006-AC-9")]
fn us006_import_sign_and_write_the_response_again() {
    let signer = enrolled(false);
    let request = requested(&signer, &signer, "once");
    let response = signed(&signer, &request);
    assert_eq!(signatures_made(&signer), 1);
    let session = answered(&signer, &["status"])
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["summary"]["kind"] == "sign")
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let again = signer.path("again.json");
    answered(
        &signer,
        &["response", "--session", &session, "--output", text(&again)],
    );
    let read =
        |path: &Path| serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(read(&again), read(&response));
    assert_eq!(signatures_made(&signer), 1);
}

/// US-007: accepted once; grading again consumes and accepts nothing.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-002-AC-2", "FR-003-AC-2", "FR-017-AC-6")]
fn us007_accept_once_and_reevaluate() {
    let signer = enrolled(false);
    let request = requested(&signer, &signer, "accept");
    let response = signed(&signer, &request);
    let verify = |command| {
        [
            command,
            "--response",
            text(&response),
            "--audience",
            "local",
        ]
    };
    let accepted = answered(&signer, &verify("verify"));
    assert_eq!(accepted["accepted"], true);
    assert_eq!(accepted["grade"], "approved");
    assert_eq!(refused(&signer, &verify("verify")).1, "replay");
    let again = answered(&signer, &verify("reevaluate"));
    assert_eq!(again["grade"], "approved");
    assert_eq!(again["accepted"], false);
}

/// US-008: public evidence holds no private path.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-008-AC-1", "FR-008-AC-2")]
fn us008_export_public_evidence() {
    let signer = enrolled(false);
    let enrollment_session = only_session(&signer);
    let evidence = signer.path("evidence.json");
    assert_eq!(
        refused(
            &signer,
            &[
                "evidence",
                "export",
                "--session",
                &enrollment_session,
                "--output",
                text(&evidence)
            ]
        ),
        pair("interrupted", "session")
    );
    let request = requested(&signer, &signer, "evidence");
    signed(&signer, &request);
    let session = answered(&signer, &["status"])
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["summary"]["kind"] == "sign")
        .unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    answered(
        &signer,
        &[
            "evidence",
            "export",
            "--session",
            &session,
            "--output",
            text(&evidence),
        ],
    );
    let written = std::fs::read_to_string(&evidence).unwrap();
    assert!(written.contains("signature_digest"));
    assert!(!written.contains(text(&signer.path(""))));
}

/// US-009: saved work is listed, retried and archived.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-006-AC-6", "FR-004-AC-21", "FR-004-AC-22")]
fn us009_list_retry_and_archive() {
    let signer = enrolled(false);
    let request = requested(&signer, &signer, "recover");
    signer.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    assert_ne!(
        run(&signer, &["--plain", "sign", "--request", text(&request)]).exit,
        0
    );
    let listed = answered(&signer, &["status"]);
    let entry = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["summary"]["kind"] == "sign")
        .unwrap();
    assert_eq!(entry["summary"]["stage"], "observed_failure");
    assert!(entry["summary"]["next_action"].is_string());
    let session = entry["session_id"].as_str().unwrap().to_owned();
    assert_eq!(
        answered(&signer, &["retry", "--session", &session])["stage"],
        "not_started"
    );
    answered(&signer, &["archive", "--session", &session]);
    let after = answered(&signer, &["status"]);
    assert_eq!(after.as_array().unwrap().len(), 1);
}

/// The hand-over of one public enrollment and a receiver's acceptance.
fn hand_over(companion: bool) {
    let signer = enrolled(companion);
    let (public, enrollment) = exported(&signer);
    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let arguments = import(&public, &enrollment, &policy);
    let preview = answered(&receiver, &arguments);
    assert_eq!(preview["imported"], false);
    assert!(!policy.exists());
    let mut confirmed = arguments.clone();
    confirmed.extend(["--confirm", preview["digest"].as_str().unwrap()]);
    let imported = answered(&receiver, &confirmed);
    assert_eq!(imported["imported"], true);
    assert_eq!(
        imported["keys"].as_array().unwrap().len(),
        if companion { 2 } else { 1 }
    );
    let request = requested(&receiver, &signer, "handed");
    let response = signed(&signer, &request);
    let accepted = answered(
        &receiver,
        &[
            "--policy",
            text(&policy),
            "verify",
            "--response",
            text(&response),
            "--audience",
            "local",
        ],
    );
    assert_eq!(accepted["accepted"], true, "{accepted}");
    // A verifier policy never signs.
    let refusal = run(
        &receiver,
        &[
            "--plain",
            "--policy",
            text(&policy),
            "sign",
            "--request",
            text(&request),
        ],
    );
    assert_ne!(refusal.exit, 0);
    assert!(
        refusal.transcript.contains("policy/policy"),
        "{}",
        refusal.transcript
    );
}

/// US-010.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-014-AC-1", "FR-014-AC-2", "FR-014-AC-3", "FR-014-AC-5")]
fn us010_trust_hand_over() {
    hand_over(false);
}

/// US-010 with a companion: PM-188.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-014-AC-2", "FR-015-AC-6")]
fn us010_dual_trust_hand_over() {
    hand_over(true);
}
