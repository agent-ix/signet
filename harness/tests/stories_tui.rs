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
    identity::LocalPolicy,
    session::{EnrollStage, SessionView, SignStage, Stage},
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
    // The sessions are listed by id; choose the signing one.
    let screen = view.see("Choose a session");
    let first_is_sign = screen
        .lines()
        .find(|line| line.contains(" · "))
        .is_some_and(|line| line.contains("sign · "));
    view.send(&down(usize::from(!first_is_sign)));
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
    menu(&mut view, TRUST);
    view.step("Hand a public enrollment over", ENTER);
    view.step("Fresh public enrollment output path", &typed(text(&public)));
    view.see("Public enrollment written");
    // Create a request, import and sign it, write the response.
    let request = signer.path("request.json");
    create_request(&mut view, Some(&public), &request);
    let response = signer.path("response.json");
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    sign_step(&mut view, None);
    view.step("Signed and verified", ENTER);
    view.step("Fresh Response output path", &typed(text(&response)));
    view.see("Response written");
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
    menu(&mut view, TRUST);
    view.step("Hand a public enrollment over", &down(1));
    view.step("Public enrollment file path", &typed(text(&public)));
    view.step(
        FINGERPRINT_FIELD,
        &typed(&enrollment.keys().primary().fingerprint),
    );
    view.step("Expected signer mode", &down(1));
    view.step("Expected declared class", &down(1));
    view.step("Is a companion key expected?", ENTER);
    view.step("Trust these keys", ENTER);
    view.see("Signer trusted");
    for (receipt, accepted) in [(1, "no"), (0, "yes")] {
        menu(&mut view, VERIFY);
        view.step("Public response JSON file path", &typed(text(&response)));
        view.step("Independently expected audience", ENTER);
        view.step("How should it be verified?", &down(receipt));
        let screen = view.see("INDEPENDENT CHECKS");
        let row = screen
            .lines()
            .find(|line| line.contains("Accepted"))
            .unwrap();
        assert!(row.contains(accepted), "{screen}");
    }
    view.send(ESCAPE);
    assert!(view.ended());

    // A request from the command line, a failure, then retry and archive.
    let source = signer.path("statement.json");
    std::fs::write(
        &source,
        serde_json::to_vec(&support::statement(&signer.enrollment(), 600)).unwrap(),
    )
    .unwrap();
    let from_cli = signer.path("cli-request.json");
    let (code, _) = signer.signet_json(&[
        "request",
        "--statement",
        text(&source),
        "--output",
        text(&from_cli),
    ]);
    assert_eq!(code, Some(0));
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
    let failed = workflow::list(&signer.sessions())
        .unwrap()
        .into_iter()
        .position(|entry| {
            entry
                .summary
                .is_some_and(|summary| summary.stage_name() == "observed_failure")
        })
        .unwrap();
    menu(&mut view, STATUS);
    view.step("Choose a session", &down(failed));
    view.step("Retry: return the attempt", ENTER);
    view.step("Retry this signing session", ENTER);
    view.see("not_started");
    let before = workflow::list(&signer.sessions()).unwrap();
    let retried = before
        .iter()
        .position(|entry| {
            entry
                .summary
                .as_ref()
                .is_some_and(|summary| summary.stage_name() == "not_started")
        })
        .unwrap();
    menu(&mut view, STATUS);
    view.step("Choose a session", &down(retried));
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
