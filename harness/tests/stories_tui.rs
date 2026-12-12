// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The stories from the terminal view: the release binary on a
//! pseudo-terminal, read from the screen it draws. Run only in the harness image
//! (`make fido-harness`).
mod support;
// Signet's own screen reader; the view has no test seam.
#[path = "../../tests/common/view.rs"]
mod view;

use std::path::Path;

use ix_signet::{
    enrollment::PublicEnrollment,
    identity::{IdentityPolicy, LocalPolicy},
    keys::{KeyRole, KeyType},
    session::{EnrollStage, SessionView, SignStage, Stage},
    statement::Request,
    workflow::{self, PolicyOverview},
};
use ix_trace_rs::trace;
use signet_fido_harness::{
    image,
    scenario::{Device, Scenario, DELAY_FILE},
};
use support::{assert_contained, Finished, Installation, Terminal, PIN};
use view::{ViewDriver, CLEAR, ENTER, ESCAPE, INTERRUPT};

const PASSPHRASE: &str = "companion-fixture-passphrase";

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn typed(value: &str) -> String {
    format!("{value}{ENTER}")
}
fn down(rows: usize) -> String {
    format!("{}{ENTER}", "j".repeat(rows))
}
fn launch(installation: &Installation, arguments: &[&str]) -> ViewDriver {
    assert_contained();
    let keygen = installation.keygen();
    let mut all = vec!["--keygen", text(&keygen)];
    all.extend(arguments);
    ViewDriver::launch(image::SIGNET, &installation.path("home"), &all)
}
// The menu, as rows below the first entry.
const ENROLL: usize = 1;
const CREATE: usize = 2;
const SIGN: usize = 3;
const VERIFY: usize = 4;
const STATUS: usize = 5;
const EXPORT: usize = 6;
const TRUST: usize = 7;
/// Choose a menu entry from wherever the selection is.
fn menu(view: &mut ViewDriver, entry: usize) {
    // Nine entries: up eight rows from anywhere reaches the first after wrapping.
    let screen = view.see("09 Exit");
    let at = (1..=9)
        .find(|row| screen.contains(&format!("› {row:02} ")))
        .unwrap()
        - 1;
    let steps = (entry + 9 - at) % 9;
    view.send(&down(steps));
}
fn run(installation: &Installation, arguments: &[&str]) -> Finished {
    Terminal::spawn(&installation.signet(arguments)).converse(PASSPHRASE, PIN)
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
    let finished = run(&installation, &arguments);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    installation
}
/// A session of one kind.
fn session(installation: &Installation, kind: &str) -> SessionView {
    let found = workflow::list(&installation.sessions())
        .unwrap()
        .into_iter()
        .find(|entry| {
            entry
                .summary
                .as_ref()
                .is_some_and(|summary| summary.kind_name() == kind)
        })
        .unwrap();
    SessionView::read(&installation.sessions(), found.session_id).unwrap()
}
/// Confirm one signing step, answer its handoff when it asks for something (a
/// touch key does not), and give the report.
fn sign_step(view: &mut ViewDriver, asked: Option<(&str, &str)>) {
    view.step("Review the exact request", ENTER);
    if let Some((prompt, answer)) = asked {
        view.prompt(prompt, &typed(answer));
    }
    view.step("Report your interaction", ENTER);
}
const FINGERPRINT_FIELD: &str = "Expected primary fingerprint";
/// Fill the create-request flow from the signer of the selected policy or of a
/// public enrollment file.
fn create_request(view: &mut ViewDriver, public: Option<&Path>, output: &Path) {
    menu(view, CREATE);
    view.step("What are you approving?", &down(1));
    match public {
        None => view.step("Who signs it?", ENTER),
        Some(public) => {
            view.step("Who signs it?", &down(1));
            view.step("Public enrollment file path", &typed(text(public)));
        }
    }
    view.step("Criterion", &typed("FR-007-AC-11"));
    view.step("Record ID", &typed("record-1"));
    view.step("Expected verifier audience", ENTER);
    view.step(
        "Subject SHA-256 digest",
        &typed(&format!("sha256:{}", "0".repeat(64))),
    );
    // The lifetime field starts at the default.
    let screen = view.see("Lifetime in seconds");
    assert!(screen.contains("300"), "{screen}");
    view.send(&format!("{CLEAR}600{ENTER}"));
    view.step("Fresh request output path", &typed(text(output)));
    view.see("Request written");
}

/// EA-244's functional workflow with a simulated authenticator, including the
/// terminal prompts, public evidence, and a receiver with its own trust policy.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace(
    "FR-007-AC-15",
    "FR-008-AC-1",
    "FR-015-AC-3",
    "FR-014-AC-2",
    "FR-014-AC-5",
    "FR-017-AC-1",
    "FR-017-AC-6",
    "FR-017-AC-9"
)]
fn dual_mode_from_the_view() {
    let signer = Installation::new();
    let signer_policy = signer.path("attest-policy");
    let mut view = launch(&signer, &["--policy", text(&signer_policy)]);
    menu(&mut view, ENROLL);
    view.step("Choose your signer", &down(1));
    let key_choices = view.see("Choose the primary key type");
    row(&key_choices, &["›", "ed25519-sk"]);
    view.send(ENTER);
    view.step("Add a post-quantum companion key?", &down(1));
    view.step("Principal to authorize", &format!("{CLEAR}attest{ENTER}"));
    view.step("Continue to OpenSSH", ENTER);
    // The companion is generated first, then the security key.
    view.prompt("(empty for no passphrase): ", &typed(PASSPHRASE));
    view.prompt("Enter same passphrase again: ", &typed(PASSPHRASE));
    view.prompt("Enter PIN for", &typed(PIN));
    view.prompt("(empty for no passphrase): ", ENTER);
    view.prompt("Enter same passphrase again: ", ENTER);
    let screen = view.see("Signer enrolled");
    let enrollment = LocalPolicy::new(&signer_policy)
        .snapshot()
        .unwrap()
        .enrollment;
    let keys: Vec<_> = enrollment.keys().iter().map(|key| &key.public).collect();
    assert_eq!(
        keys.iter()
            .map(|key| (key.role, key.key_type))
            .collect::<Vec<_>>(),
        [
            (KeyRole::Companion, KeyType::Mldsa44Ed25519),
            (KeyRole::Primary, KeyType::Ed25519Sk)
        ]
    );
    row(&screen, &["Principal", "attest"]);
    let companion = row(&screen, &["Companion fingerprint", &keys[0].fingerprint]);
    let primary = row(&screen, &["Primary fingerprint", &keys[1].fingerprint]);
    assert!(companion < primary, "{screen}");

    let public = signer.path("public.json");
    export_enrollment(&mut view, &public);
    let request = signer.path("request.json");
    create_request(&mut view, None, &request);
    let created = Request::decode(&std::fs::read(&request).unwrap()).unwrap();
    assert_eq!(created.statement().fields().principal, "attest");
    assert_eq!(created.statement().fields().signers, enrollment.signers());
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    view.step("Review the exact request", ENTER);
    view.prompt("Enter passphrase", &typed(PASSPHRASE));
    view.step("Report your interaction", &down(1));
    view.see("Review the exact request");
    view.skip_received_prompts();
    view.send(ENTER);
    view.see_prompt("Confirm user presence");
    view.step("Report your interaction", &down(1));
    view.step("Signed and verified", ENTER);
    let response = signer.path("response.json");
    view.step("Fresh Response output path", &typed(text(&response)));
    view.see("Response written");
    quit(view);

    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let mut view = launch(&receiver, &["--policy", text(&policy)]);
    menu(&mut view, TRUST);
    view.step("Hand a public enrollment over", &down(1));
    view.step("Public enrollment file path", &typed(text(&public)));
    view.step(FINGERPRINT_FIELD, &typed(&keys[1].fingerprint));
    view.step("Expected signer mode", &down(1));
    view.step("Expected declared class", &down(1));
    view.step("Is a companion key expected?", &down(1));
    view.step(
        "Expected companion fingerprint",
        &typed(&keys[0].fingerprint),
    );
    let preview = view.see("Trust these keys");
    assert!(!policy.exists(), "the preview wrote something");
    row(&preview, &["Principal", "attest"]);
    let (companion, primary) = preview.split_once("PRIMARY KEY").unwrap();
    let (_, companion) = companion.split_once("COMPANION KEY").unwrap();
    for (section, facts) in [
        (
            companion,
            [
                keys[0].fingerprint.as_str(),
                "software",
                "mldsa44-ed25519 (post_quantum_dual)",
                "requires no user presence",
            ],
        ),
        (
            primary,
            [
                keys[1].fingerprint.as_str(),
                "yubikey_fido2",
                "ed25519-sk (classical_256)",
                "requires user presence (a touch)",
            ],
        ),
    ] {
        for fact in facts {
            assert!(section.contains(fact), "{fact}: {preview}");
        }
    }
    row(companion, &["Mode", "software"]);
    row(companion, &["Declared class", "software"]);
    row(primary, &["Mode", "yubikey_touch"]);
    row(primary, &["Declared class", "yubikey_fido2"]);
    view.send(ENTER);
    view.see("Signer trusted");

    // Either signature alone is incomplete and accepts nothing.
    let whole: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&response).unwrap()).unwrap();
    assert_eq!(whole["signatures"].as_array().unwrap().len(), 2);
    for (removed, absent) in [(0, "COMPANION SIGNATURE"), (1, "PRIMARY SIGNATURE")] {
        let mut partial = whole.clone();
        partial["signatures"]
            .as_array_mut()
            .unwrap()
            .remove(removed);
        let path = receiver.path(&format!("partial-{removed}.json"));
        std::fs::write(&path, serde_json::to_vec(&partial).unwrap()).unwrap();
        assert!(!verify_file(&mut view, &path, ACCEPT));
        let screen = view.see("INDEPENDENT CHECKS");
        row(&screen, &["Grade", "Incomplete"]);
        let (_, observed) = screen.split_once(absent).unwrap();
        let present = observed
            .lines()
            .find(|line| line.contains("Present"))
            .unwrap();
        let value = present.split("Present").nth(1).unwrap().trim_start();
        assert!(value.starts_with("no"), "{screen}");
    }
    assert!(verify_file(&mut view, &response, ACCEPT));
    let screen = view.see("INDEPENDENT CHECKS");
    row(&screen, &["Grade", "Approved"]);
    for role in ["COMPANION SIGNATURE", "PRIMARY SIGNATURE"] {
        assert!(screen.contains(role), "{screen}");
    }
    quit(view);

    for (installation, policy, command, accepted) in [
        (&signer, &signer_policy, "verify", true),
        (&receiver, &policy, "reevaluate", false),
    ] {
        let (exit, verdict) = installation.signet_json(&[
            "--policy",
            text(policy),
            command,
            "--response",
            text(&response),
            "--audience",
            "local",
        ]);
        assert_eq!(exit, Some(0), "{verdict}");
        assert_eq!(verdict["grade"], "approved", "{verdict}");
        assert_eq!(verdict["accepted"], accepted, "{verdict}");
        assert_eq!(verdict["tier"], "post_quantum_dual", "{verdict}");
        let primary = &verdict["signatures"][1];
        assert_eq!(primary["role"], "primary", "{verdict}");
        assert_eq!(primary["signature_valid"], true, "{verdict}");
        assert_eq!(primary["user_present"], true, "{verdict}");
    }

    let session = workflow::summary(&session(&signer, "sign"));
    let evidence_path = signer.path("evidence.json");
    let (exit, evidence) = signer.signet_json(&[
        "--policy",
        text(&signer_policy),
        "evidence",
        "export",
        "--session",
        &session.session_id.to_string(),
        "--output",
        text(&evidence_path),
    ]);
    assert_eq!(exit, Some(0), "{evidence}");
    let written = std::fs::read_to_string(&evidence_path).unwrap();
    assert!(!written.contains(text(&signer.path(""))));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&written).unwrap(),
        evidence
    );
    assert_eq!(evidence["response"], whole);
    let steps = evidence["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2, "{evidence}");
    for (step, role) in steps.iter().zip(["companion", "primary"]) {
        assert_eq!(step["role"], role, "{evidence}");
        assert_eq!(step["operator_action"], "confirmed", "{evidence}");
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-7")]
fn unsupported_primary_is_refused_before_enrollment_starts() {
    let signer = Installation::new();
    let mut view = launch(&signer, &[]);
    menu(&mut view, 0);
    let setup = view.see("Local capabilities");
    row(&setup, &["ecdsa384-sk", "Not supported"]);

    menu(&mut view, ENROLL);
    view.step("Choose your signer", &down(1));
    view.step("Choose the primary key type", &down(1));
    view.step("Add a post-quantum companion key?", &down(1));
    view.step("Principal to authorize", &format!("{CLEAR}attest{ENTER}"));
    view.step("Continue to OpenSSH", ENTER);
    let refusal = view.see("unavailable/tool:");
    assert!(
        refusal.contains("does not support key type ecdsa384-sk"),
        "{refusal}"
    );
    quit(view);

    assert!(!signer.path("home/policy").exists());
    assert!(workflow::list(&signer.sessions()).unwrap().is_empty());
    assert!(signer.journal().is_empty());
}

/// US-001 from the view: a dual signature stops between its keys and is
/// finished after a retry. The report is optional.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-14", "FR-004-AC-24", "FR-004-AC-21", "FR-007-AC-11")]
fn us001_interrupted_dual_signing_is_resumed_tui() {
    let signer = enrolled(true);
    let request = signer.path("request.json");
    let mut view = launch(&signer, &[]);
    create_request(&mut view, None, &request);
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    sign_step(&mut view, Some(("Enter passphrase", PASSPHRASE)));
    signer.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    // Back at the report records no claim and keeps the refusal.
    view.step("Review the exact request", ENTER);
    view.step("Report your interaction", ESCAPE);
    view.see("attempt_failed/");
    assert_eq!(
        session(&signer, "sign").stage(),
        Stage::Sign(SignStage::ObservedFailure)
    );
    signer.script(&Scenario::default());
    menu(&mut view, STATUS);
    // The sessions are listed by random id: find the signing one's row.
    view.step(
        "Choose a session",
        &down(row_in(&signer, "observed_failure")),
    );
    view.step("Retry: return the attempt", ENTER);
    view.step("Retry this signing session", ENTER);
    view.see("partially_signed");
    menu(&mut view, SIGN);
    view.step("Choose what to sign", &down(1));
    sign_step(&mut view, None);
    view.step("Signed and verified", ENTER);
    let response = signer.path("response.json");
    view.step("Fresh Response output path", &typed(text(&response)));
    view.step("Response written", ESCAPE);
    assert!(view.ended());
    // The command line accepts what the view wrote.
    let (code, verdict) = signer.signet_json(&[
        "verify",
        "--response",
        text(&response),
        "--audience",
        "local",
    ]);
    assert_eq!((code, &verdict["accepted"]), (Some(0), &true.into()));
}

/// Run as one process: begin a dual enrollment, make the companion and stop.
const STEP: &str = "SIGNET_HARNESS_STEP";
fn begin_dual_and_stop(installation: &Path) {
    use ix_signet::{enrollment::EnrollmentRoute, keys::SignerMode, openssh::OpenSsh};
    let tool = OpenSsh::new(&installation.join("bin/ssh-keygen")).unwrap();
    let policy = LocalPolicy::new(&installation.join("home/policy"));
    let plan = EnrollmentRoute {
        companion: true,
        ..EnrollmentRoute::new(SignerMode::YubikeyTouch)
    }
    .plan("operator")
    .unwrap();
    let mut session = workflow::begin_enrollment(
        &installation.join("home/sessions"),
        &tool,
        &plan,
        &policy,
        None,
    )
    .unwrap();
    let attempt = workflow::enroll_step(
        &mut session,
        &tool,
        &policy,
        ix_signet::session::OperatorAction::Unknown,
    )
    .unwrap();
    assert!(attempt.refusal.is_none(), "{:?}", attempt.refusal);
}

/// US-003 from the view: an enrollment stopped after its companion is continued
/// and published.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-25", "FR-005-AC-16", "FR-007-AC-10")]
fn us003_enroll_and_publish_tui() {
    if let Ok(installation) = std::env::var(STEP) {
        begin_dual_and_stop(Path::new(&installation));
        return;
    }
    let signer = Installation::new();
    let step = Terminal::spawn(&[
        "/usr/bin/env".into(),
        format!("{STEP}={}", signer.path("").display()),
        std::env::current_exe().unwrap().display().to_string(),
        "--exact".into(),
        "us003_enroll_and_publish_tui".into(),
        "--include-ignored".into(),
        "--nocapture".into(),
    ])
    .converse(PASSPHRASE, PIN);
    assert_eq!(step.exit, 0, "{}", step.transcript);
    assert_eq!(
        session(&signer, "enroll").stage(),
        Stage::Enroll(EnrollStage::PartiallyEnrolled)
    );
    let mut view = launch(&signer, &[]);
    menu(&mut view, STATUS);
    view.step("Choose a session", ENTER);
    view.step("Continue the enrollment", ENTER);
    view.step("Continue to OpenSSH", ENTER);
    view.prompt("Enter PIN for", &typed(PIN));
    view.prompt("(empty for no passphrase): ", ENTER);
    view.prompt("Enter same passphrase again: ", ENTER);
    view.step("Signer enrolled", ESCAPE);
    assert!(view.ended());
    assert_eq!(
        session(&signer, "enroll").stage(),
        Stage::Enroll(EnrollStage::Published)
    );
    assert_eq!(signer.enrollment().signers().len(), 2);
}

/// PM-157: an interrupt typed while an operation works is held until it
/// returns, so its writes are complete, and the view then leaves.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-13", "FR-014-AC-4")]
fn ctrl_c_while_working_leaves_after_the_operation() {
    let signer = enrolled(false);
    let public = signer.path("public.json");
    workflow::export_trust(&signer.policy(), &public).unwrap();
    let fingerprint = signer.enrollment().primary().public.fingerprint.clone();
    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let mut view = launch(&receiver, &["--policy", text(&policy)]);
    menu(&mut view, TRUST);
    view.step("Hand a public enrollment over", &down(1));
    view.step("Public enrollment file path", &typed(text(&public)));
    view.step(FINGERPRINT_FIELD, &typed(&fingerprint));
    view.step("Expected signer mode", &down(1));
    view.step("Expected declared class", &down(1));
    view.step("Is a companion key expected?", ENTER);
    view.see("Trust these keys");
    assert!(!policy.exists(), "the preview wrote something");
    std::fs::write(receiver.path(DELAY_FILE), "1500").unwrap();
    view.send(ENTER);
    view.step("Writing the verifier policy", INTERRUPT);
    assert!(view.ended());
    assert!(matches!(
        workflow::policy_overview(&LocalPolicy::new(&policy)),
        PolicyOverview::Verifier(principal) if principal == "operator"
    ));
}

/// PM-159: every goal is reachable from the view, and what it writes the
/// command line reads, and the reverse.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-11", "FR-013-AC-4", "FR-007-AC-12")]
fn every_goal_completes_from_the_view() {
    let signer = Installation::new();
    let mut view = launch(&signer, &[]);
    // Enroll.
    menu(&mut view, ENROLL);
    view.step("Choose your signer", &down(1));
    // One key type or the default of several.
    if view.see_either(
        "Choose the primary key type",
        "Add a post-quantum companion key?",
    ) {
        view.send(ENTER);
    }
    view.step("Add a post-quantum companion key?", ENTER);
    view.step("Principal to authorize", ENTER);
    view.step("Continue to OpenSSH", ENTER);
    view.prompt("Enter PIN for", &typed(PIN));
    view.prompt("(empty for no passphrase): ", ENTER);
    view.prompt("Enter same passphrase again: ", ENTER);
    view.see("Signer enrolled");
    // Hand the enrollment over.
    let public = signer.path("public.json");
    export_enrollment(&mut view, &public);
    // Create a request, import and sign it, write the response.
    let request = signer.path("request.json");
    create_request(&mut view, Some(&public), &request);
    let response = signer.path("response.json");
    sign_file(&mut view, &request, &response);
    // Export evidence of it.
    let evidence = signer.path("evidence.json");
    menu(&mut view, EXPORT);
    view.step("Choose a session to export", ENTER);
    view.step("What should be written?", &down(1));
    view.step("Fresh public output path", &typed(text(&evidence)));
    view.see("Public artifact exported");
    view.send(ESCAPE);
    assert!(view.ended());

    // The receiver, on its own policy directory.
    let enrollment = PublicEnrollment::decode(&std::fs::read(&public).unwrap()).unwrap();
    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let mut view = launch(&receiver, &["--policy", text(&policy)]);
    preview_import(&mut view, &public, &enrollment.keys().primary().fingerprint);
    view.send(ENTER);
    view.see("Signer trusted");
    assert!(!verify_file(&mut view, &response, REEVALUATE));
    assert!(verify_file(&mut view, &response, ACCEPT));
    view.send(ESCAPE);
    assert!(view.ended());

    // A request from the command line, a failure, then retry and archive.
    let from_cli = requested(&signer, "cli");
    signer.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    let mut view = launch(&signer, &[]);
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&from_cli)));
    view.step("Review the exact request", ENTER);
    view.step("Report your interaction", ENTER);
    view.see("attempt_failed/");
    menu(&mut view, STATUS);
    view.step(
        "Choose a session",
        &down(row_in(&signer, "observed_failure")),
    );
    view.step("Retry: return the attempt", ENTER);
    view.step("Retry this signing session", ENTER);
    view.see("not_started");
    let before = workflow::list(&signer.sessions()).unwrap();
    menu(&mut view, STATUS);
    view.step("Choose a session", &down(row_in(&signer, "not_started")));
    // Sign, then Archive.
    view.step("Archive: move it out", &down(1));
    view.step("Archive this session", ENTER);
    view.see("Session archived");
    view.send(ESCAPE);
    assert!(view.ended());
    assert_eq!(
        workflow::list(&signer.sessions()).unwrap().len(),
        before.len() - 1
    );
}

/// Export the signer's public enrollment from a launched view.
fn export_enrollment(view: &mut ViewDriver, output: &Path) {
    menu(view, TRUST);
    view.step("Hand a public enrollment over", ENTER);
    view.step("Fresh public enrollment output path", &typed(text(output)));
    view.see("Public enrollment written");
}
/// Import a touch key's public enrollment, up to its preview.
fn preview_import(view: &mut ViewDriver, public: &Path, fingerprint: &str) {
    menu(view, TRUST);
    view.step("Hand a public enrollment over", &down(1));
    view.step("Public enrollment file path", &typed(text(public)));
    view.step(FINGERPRINT_FIELD, &typed(fingerprint));
    view.step("Expected signer mode", &down(1));
    view.step("Expected declared class", &down(1));
    view.step("Is a companion key expected?", ENTER);
    view.see("Trust these keys");
}
/// Import and sign a request file with a touch key and write its Response.
fn sign_file(view: &mut ViewDriver, request: &Path, response: &Path) {
    menu(view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(request)));
    sign_step(view, None);
    view.step("Signed and verified", ENTER);
    view.step("Fresh Response output path", &typed(text(response)));
    view.see("Response written");
}
/// Verify from the view; whether the screen says it was accepted.
fn verify_file(view: &mut ViewDriver, response: &Path, receipt: usize) -> bool {
    menu(view, VERIFY);
    view.step("Public response JSON file path", &typed(text(response)));
    view.step("Independently expected audience", ENTER);
    view.step("How should it be verified?", &down(receipt));
    let screen = view.see("INDEPENDENT CHECKS");
    let row = screen
        .lines()
        .find(|line| line.contains("Accepted"))
        .unwrap();
    row.contains("yes")
}
const ACCEPT: usize = 0;
const REEVALUATE: usize = 1;
/// The row of the listed session in `stage`.
fn row_in(installation: &Installation, stage: &str) -> usize {
    workflow::list(&installation.sessions())
        .unwrap()
        .into_iter()
        .position(|entry| {
            entry
                .summary
                .is_some_and(|summary| summary.stage_name() == stage)
        })
        .unwrap()
}
/// A request file for the signer, made by the command line.
fn requested(signer: &Installation, name: &str) -> std::path::PathBuf {
    let source = signer.path(&format!("{name}-statement.json"));
    std::fs::write(
        &source,
        serde_json::to_vec(&support::statement(&signer.enrollment(), 600)).unwrap(),
    )
    .unwrap();
    let request = signer.path(&format!("{name}-request.json"));
    let (code, value) = signer.signet_json(&[
        "request",
        "--statement",
        text(&source),
        "--output",
        text(&request),
    ]);
    assert_eq!(code, Some(0), "{value}");
    request
}
/// The line of `screen` holding every part, as its position.
fn row(screen: &str, parts: &[&str]) -> usize {
    screen
        .lines()
        .position(|line| parts.iter().all(|part| line.contains(part)))
        .unwrap_or_else(|| panic!("no row {parts:?}:\n{screen}"))
}
fn quit(mut view: ViewDriver) {
    view.send(ESCAPE);
    assert!(view.ended());
}

/// US-002 from the view.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-6", "FR-007-AC-12", "FR-007-AC-9")]
fn us002_setup_reports_each_route_tui() {
    let installation = Installation::new();
    let mut view = launch(&installation, &[]);
    view.see("Not configured");
    menu(&mut view, 0);
    let screen = view.see("SSH-KEYGEN KEY TYPES");
    for key_type in ["ed25519-sk", "ecdsa-sk", "mldsa44-ed25519"] {
        let row = screen.lines().find(|line| line.contains(key_type)).unwrap();
        assert!(row.contains("Available"), "{screen}");
    }
    quit(view);
    assert!(!installation.path("home").exists());
}

/// US-005 from the view: a host with no signer, from a public enrollment file.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-23", "FR-007-AC-11")]
fn us005_request_on_a_host_with_no_signer_tui() {
    let signer = enrolled(false);
    let public = signer.path("public.json");
    workflow::export_trust(&signer.policy(), &public).unwrap();
    let requester = Installation::new();
    let request = requester.path("request.json");
    let mut view = launch(&requester, &[]);
    create_request(&mut view, Some(&public), &request);
    quit(view);
    assert!(request.exists());
    assert!(!requester.path("home/sessions").exists());
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    quit(view);
}

/// US-006 from the view: import, sign, and write the response twice.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-006-AC-8", "FR-007-AC-11")]
fn us006_import_sign_and_write_the_response_again_tui() {
    let signer = enrolled(false);
    let request = requested(&signer, "again");
    let (first, again) = (signer.path("first.json"), signer.path("again.json"));
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &first);
    menu(&mut view, EXPORT);
    view.step("Choose a session to export", ENTER);
    view.step("What should be written?", ENTER);
    view.step("Fresh public output path", &typed(text(&again)));
    view.see("Public artifact exported");
    quit(view);
    let read = |path: &Path| {
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).unwrap()).unwrap()
    };
    assert_eq!(read(&first), read(&again));
}

/// US-007 from the view: re-evaluation accepts nothing, acceptance is once.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-002-AC-2", "FR-017-AC-6", "FR-006-AC-10")]
fn us007_accept_once_and_reevaluate_tui() {
    let signer = enrolled(false);
    let request = requested(&signer, "accept");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    assert!(!verify_file(&mut view, &response, REEVALUATE));
    assert!(verify_file(&mut view, &response, ACCEPT));
    menu(&mut view, VERIFY);
    view.step("Public response JSON file path", &typed(text(&response)));
    view.step("Independently expected audience", ENTER);
    view.step("How should it be verified?", ENTER);
    view.see("/replay: ");
    quit(view);
}

/// US-008 from the view.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-008-AC-1", "FR-008-AC-2", "FR-007-AC-10")]
fn us008_export_public_evidence_tui() {
    let signer = enrolled(false);
    let mut view = launch(&signer, &[]);
    // An enrollment has nothing to export.
    menu(&mut view, EXPORT);
    view.see("No session has a result to export");
    let request = requested(&signer, "evidence");
    sign_file(&mut view, &request, &signer.path("response.json"));
    let evidence = signer.path("evidence.json");
    menu(&mut view, EXPORT);
    view.step("Choose a session to export", ENTER);
    view.step("What should be written?", &down(1));
    view.step("Fresh public output path", &typed(text(&evidence)));
    view.see("Public artifact exported");
    quit(view);
    let written = std::fs::read_to_string(&evidence).unwrap();
    assert!(written.contains("signature_digest"));
    assert!(!written.contains(text(&signer.path(""))));
}

/// US-009 from the view: a failed attempt is listed, retried and archived.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-10", "FR-004-AC-21", "FR-004-AC-22")]
fn us009_list_retry_and_archive_tui() {
    let signer = enrolled(false);
    let request = requested(&signer, "recover");
    signer.script(&Scenario {
        device: Device::Absent,
        ..Scenario::default()
    });
    let mut view = launch(&signer, &[]);
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    sign_step(&mut view, None);
    view.see("attempt_failed/");
    menu(&mut view, STATUS);
    view.step(
        "Choose a session",
        &down(row_in(&signer, "observed_failure")),
    );
    view.step("Retry: return the attempt", ENTER);
    view.step("Retry this signing session", ENTER);
    view.see("not_started");
    menu(&mut view, STATUS);
    view.step("Choose a session", &down(row_in(&signer, "not_started")));
    // The offers are Sign, then Archive.
    view.step("Archive: move it out", &down(1));
    view.step("Archive this session", ENTER);
    view.see("Session archived");
    quit(view);
    assert_eq!(workflow::list(&signer.sessions()).unwrap().len(), 1);
}

/// US-010 from the view: export, preview, import, and verify as the receiver.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-014-AC-1", "FR-014-AC-2", "FR-014-AC-5", "FR-007-AC-12")]
fn us010_trust_hand_over_tui() {
    let signer = enrolled(false);
    let public = signer.path("public.json");
    let request = requested(&signer, "handed");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    export_enrollment(&mut view, &public);
    sign_file(&mut view, &request, &response);
    quit(view);
    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let mut view = launch(&receiver, &["--policy", text(&policy)]);
    preview_import(
        &mut view,
        &public,
        &signer.enrollment().primary().public.fingerprint,
    );
    assert!(!policy.exists(), "the preview wrote something");
    view.send(ENTER);
    view.see("Signer trusted");
    assert!(verify_file(&mut view, &response, ACCEPT));
    quit(view);
}
