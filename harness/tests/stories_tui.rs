// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The stories from the terminal view: the release binary on a
//! pseudo-terminal, read from the screen it draws. Run only in the harness image
//! (`make fido-harness`).
#[path = "stories_tui/edges.rs"]
mod edges;
#[path = "stories_tui/platform.rs"]
mod platform;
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
const ENROLL: &str = "Set up signing";
const CREATE: &str = "Create request";
const SIGN: &str = "Sign request";
const VERIFY: &str = "Verify response";
const STATUS: &str = "Saved sessions";
const EXPORT: &str = "Export results";
const TRUST: &str = "Trust a signer";
const SHARE: &str = "Share signer";
const SUPPORT: &str = "Check OpenSSH";
const RIGHT: &str = "\x1b[C";
const DETAILS: &str = "\x1bOQ";

/// Read the visible actions in order. Policy changes which entries are offered.
fn menu(view: &mut ViewDriver, entry: &str) {
    let screen = view.see("ACTIVITY");
    let actions = [
        ENROLL, CREATE, SIGN, VERIFY, STATUS, EXPORT, TRUST, SHARE, SUPPORT, "Exit",
    ];
    let mut rows = Vec::new();
    let mut current = None;
    for line in screen.lines().filter(|line| line.starts_with('│')) {
        let column = line.chars().take(28).collect::<String>();
        if let Some(action) = actions.iter().find(|name| column.contains(**name)) {
            if column.contains('›') {
                current = Some(rows.len());
            }
            rows.push(*action);
        }
    }
    let at = current.unwrap_or_else(|| panic!("no focus: {screen}"));
    let to = rows
        .iter()
        .position(|name| *name == entry)
        .unwrap_or_else(|| panic!("missing {entry}: {screen}"));
    view.send(&down((to + rows.len() - at) % rows.len()));
}
fn run(installation: &Installation, arguments: &[&str]) -> Finished {
    Terminal::spawn(&installation.signet(arguments)).converse(PASSPHRASE, PIN)
}
fn enroll_security_key(view: &mut ViewDriver, method: usize) {
    menu(view, ENROLL);
    view.step(
        "Signing method",
        &format!("{}\r\r\roperator\r\r", RIGHT.repeat(method)),
    );
    view.step("Continue to OpenSSH", ENTER);
    view.see_prompt("Set up signing  /  Primary key  /  OpenSSH");
    view.prompt("Enter PIN for", &typed(PIN));
    view.prompt("(empty for no passphrase): ", ENTER);
    view.prompt("Enter same passphrase again: ", ENTER);
    view.see("Signer enrolled");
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
    view.step("Optional interaction note", ENTER);
}
const FINGERPRINT_FIELD: &str = "Primary fingerprint";
/// Fill the create-request flow from the signer of the selected policy or of a
/// public enrollment file.
fn create_request(view: &mut ViewDriver, public: Option<&Path>, output: &Path) {
    menu(view, CREATE);
    view.step("Review request", &format!("{RIGHT}{ENTER}"));
    match public {
        None => view.step("Local policy", ENTER),
        Some(public) => {
            if view.see_either("Local policy", "Enrollment file") {
                view.send(&format!("{RIGHT}\r"));
            }
            view.step("Enrollment file", &typed(text(public)));
        }
    }
    view.step("Criterion", &typed("FR-007-AC-11"));
    view.step("Record ID", &typed("record-1"));
    view.step("Audience", ENTER);
    view.step(
        "Subject digest",
        &typed(&format!("sha256:{}", "0".repeat(64))),
    );
    let screen = view.see("Valid for (seconds)");
    row(&screen, &["Valid for (seconds)", "300"]);
    view.send(&format!("{CLEAR}600{ENTER}"));
    view.step("Save request to", &typed(text(output)));
    view.send(ENTER);
    let review = view.see("Save this request?");
    assert!(review.contains("Criterion: FR-007-AC-11"), "{review}");
    assert!(!output.exists());
    view.send(ENTER);
    let result = view.see("Request written");
    row(&result, &["Criterion", "FR-007-AC-11"]);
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
    view.step("Signing method", &format!("{RIGHT}{ENTER}"));
    let choices = view.see("YubiKey only");
    row(&choices, &["›", "Post-quantum"]);
    assert!(row(&choices, &["Post-quantum"]) < row(&choices, &["Primary key type"]));
    view.send(&format!("{RIGHT}{ENTER}"));
    let screen = view.see("Both keys must sign");
    row(&screen, &["›", "Primary key type", "ed25519-sk"]);
    view.send(ENTER);
    view.step("Your public name", "attest\r\r");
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
    row(&screen, &["Signer name", "attest"]);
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
    view.step("Optional interaction note", &down(1));
    view.see("Review the exact request");
    view.skip_received_prompts();
    view.send(ENTER);
    view.see_prompt("Confirm user presence");
    view.step("Optional interaction note", &down(1));
    view.step("Signed and verified", ENTER);
    let response = signer.path("response.json");
    view.step("Save response to", &typed(text(&response)));
    view.see("Response written");
    quit(view);

    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let mut view = launch(&receiver, &["--policy", text(&policy)]);
    menu(&mut view, TRUST);
    view.step("Enrollment file", &typed(text(&public)));
    view.step(FINGERPRINT_FIELD, &typed(&keys[1].fingerprint));
    view.send(&format!("{RIGHT}\r{RIGHT}\r{RIGHT}\r"));
    view.step("Companion fingerprint", &typed(&keys[0].fingerprint));
    view.send(ENTER);
    let preview = view.see("Trust these keys");
    assert!(!policy.exists(), "the preview wrote something");
    row(&preview, &["Signer name", "attest"]);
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
    menu(&mut view, SUPPORT);
    view.step("SIGNING OPTIONS", DETAILS);
    let setup = view.see("SSH-KEYGEN KEY TYPES");
    row(&setup, &["ecdsa384-sk", "Not supported"]);

    menu(&mut view, ENROLL);
    view.step(
        "Signing method",
        &format!("{RIGHT}\r{RIGHT}\r{RIGHT}\rattest\r\r"),
    );
    let refusal = view.see("unavailable/tool:");
    assert!(
        refusal.contains("does not support key type ecdsa384-sk"),
        "{refusal}"
    );
    view.step("Check", ESCAPE);
    view.see("Not configured");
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
    view.step("Optional interaction note", ESCAPE);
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
    view.step("Save response to", &typed(text(&response)));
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
    view.step("Enrollment file", &typed(text(&public)));
    view.step(FINGERPRINT_FIELD, &typed(&fingerprint));
    view.send(&format!("{RIGHT}\r{RIGHT}\r\r\r"));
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
    view.step("Signing method", &format!("{RIGHT}\r\r\roperator\r\r"));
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
    view.step("Save export to", &typed(text(&evidence)));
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
    view.step("Optional interaction note", ENTER);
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
    menu(view, SHARE);
    view.step("Save enrollment to", &typed(text(output)));
    view.see("Public enrollment written");
}
/// Import a touch key's public enrollment, up to its preview.
fn preview_import(view: &mut ViewDriver, public: &Path, fingerprint: &str) {
    menu(view, TRUST);
    view.step("Enrollment file", &typed(text(public)));
    view.step(FINGERPRINT_FIELD, &typed(fingerprint));
    view.send(&format!("{RIGHT}\r{RIGHT}\r\r\r"));
    view.see("Trust these keys");
}
/// Import and sign a request file with a touch key and write its Response.
fn sign_file(view: &mut ViewDriver, request: &Path, response: &Path) {
    menu(view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(request)));
    sign_step(view, None);
    view.step("Signed and verified", ENTER);
    view.step("Save response to", &typed(text(response)));
    view.see("Response written");
}
/// Verify from the view; whether the screen says it was accepted.
fn verify_file(view: &mut ViewDriver, response: &Path, receipt: usize) -> bool {
    menu(view, VERIFY);
    view.step("Response file", &typed(text(response)));
    view.step("Expected audience", ENTER);
    if receipt == ACCEPT {
        view.send(RIGHT);
    }
    view.send("\r\r");
    let report = view.see("Show evidence and exact request");
    assert!(report.contains("Signer name"), "{report}");
    if receipt == REEVALUATE {
        assert!(report.contains("Check only"), "{report}");
    }
    view.send(DETAILS);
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
#[trace(
    "FR-005-AC-1",
    "FR-005-AC-6",
    "FR-007-AC-5",
    "FR-007-AC-12",
    "FR-007-AC-9",
    "FR-007-AC-10",
    "FR-007-AC-16",
    "FR-018-AC-16"
)]
fn us002_setup_reports_each_route_tui() {
    let installation = Installation::new();
    let mut view = launch(&installation, &[]);
    view.see("Not configured");
    menu(&mut view, SUPPORT);
    let summary = view.see("Toggle details");
    row(&summary, &["Local signer", "Not set up"]);
    row(&summary, &["Software key", "Supported"]);
    row(&summary, &["Post-quantum", "Supported"]);
    row(&summary, &["✓ YubiKey signing", "Supported"]);
    row(&summary, &["✓ OpenSSH", "10.6p2"]);
    row(&summary, &["✓ FIDO provider", "helper working"]);
    row(&summary, &["Fingerprint", "Could not check"]);
    row(&summary, &["Fingerprint key", "Native signing unavailable"]);
    row(&summary, &["TPM", "Not detected"]);
    row(&summary, &["Using", text(&installation.keygen())]);
    assert!(
        summary.contains("LINUX") && !summary.contains("USB connected"),
        "{summary}"
    );
    assert!(summary.contains("› Set up signing"), "{summary}");
    for diagnostic in [
        "classical_",
        "macOS identity",
        "Windows Hello",
        "policy/policy",
        "not offered",
        "mldsa",
        "× Local policy",
    ] {
        assert!(!summary.contains(diagnostic), "{summary}");
    }
    view.send(DETAILS);
    let screen = view.see("UNAVAILABLE ACTIONS");
    assert!(
        !screen.contains("macOS") && !screen.contains("windows_hello_tpm"),
        "{screen}"
    );
    for action in ["import_request", "verify", "reevaluate", "trust_export"] {
        assert!(
            screen.contains(&format!("policy/policy: {action} is not offered")),
            "{screen}"
        );
    }
    for key_type in ["ed25519-sk", "ecdsa-sk", "mldsa44-ed25519"] {
        let row = screen.lines().find(|line| line.contains(key_type)).unwrap();
        assert!(row.contains("Available"), "{screen}");
    }
    view.send(DETAILS);
    let restored = view.see("SIGNING OPTIONS");
    assert!(
        restored.contains("› Set up signing") && !restored.contains("policy/policy"),
        "{restored}"
    );
    quit(view);
    assert!(installation.journal().is_empty());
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
    view.step("Save export to", &typed(text(&again)));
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
    view.step("Response file", &typed(text(&response)));
    view.send(&format!("\r{RIGHT}\r\r"));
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
    view.step("Save export to", &typed(text(&evidence)));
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

/// Editing a draft must never create a policy or ask the device to act.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-9", "FR-005-AC-17")]
fn setup_edits_stay_local_until_confirmation() {
    let signer = Installation::new();
    let mut view = launch(&signer, &[]);
    let home = view.see("Not configured");
    assert!(
        !home.contains("01 ") && !home.contains("Sign request"),
        "{home}"
    );
    menu(&mut view, ENROLL);
    let setup = view.see("Signing method");
    assert!(
        !setup.contains("operator") && !setup.contains("EDIT PUBLIC VALUE"),
        "{setup}"
    );
    row(&setup, &["Post-quantum", "Off", "Ed25519"]);
    view.send(&format!("\r{RIGHT}"));
    let hybrid = view.see("On · hybrid key");
    row(&hybrid, &["Primary", "mldsa44-ed25519"]);
    assert!(!hybrid.contains("Companion"));
    view.step("Review setup", DETAILS);
    view.step("SSH-KEYGEN KEY TYPES", ESCAPE);
    view.step("On · hybrid key", ENTER);
    view.step("Your public name", "two words\r");
    view.step("without spaces", &format!("{CLEAR}alice@example.org\r\r"));
    let review = view.see("Review signer setup");
    row(&review, &["Signer name", "alice@example.org"]);
    assert!(review.contains("mldsa44-ed25519"), "{review}");
    view.send("j\r");
    let edited = view.see("Signing method");
    row(&edited, &["Signer name", "alice@example.org"]);
    view.send(ESCAPE);
    view.see("Not configured");
    quit(view);
    assert!(signer.journal().is_empty());
    assert!(!signer.path("home").exists());
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-16")]
fn linux_cycles_only_through_software_and_yubikey_methods() {
    let signer = Installation::new();
    let mut view = launch(&signer, &[]);
    menu(&mut view, ENROLL);
    view.step("Signing method", RIGHT);
    for label in [
        "YubiKey · touch",
        "YubiKey · user verification",
        "YubiKey · no required touch",
    ] {
        let screen = view.see(label);
        row(&screen, &["Post-quantum", "Off", "YubiKey only"]);
        view.send(RIGHT);
    }
    let wrapped = view.see("Software key");
    assert!(
        !wrapped.contains("Windows Hello") && !wrapped.contains("CTK reference"),
        "{wrapped}"
    );
    view.send(ESCAPE);
    view.see("Not configured");
    quit(view);
    assert!(signer.journal().is_empty());
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-5", "FR-007-AC-11", "FR-004-AC-23")]
fn review_and_edit_each_request_purpose_before_writing() {
    let signer = enrolled(false);
    let mut view = launch(&signer, &[]);
    for (index, (label, first, second)) in [
        ("EA approval", "agent-ix/signet", "EA-257"),
        ("Manual attestation", "FR-007-AC-5", "EA-257"),
        (
            "Relay instruction",
            "draco:signet:code",
            "Review the report",
        ),
        ("CLI command", "cargo fmt --check", "/work/signet"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = signer.path(&format!("draft-{index}.json"));
        menu(&mut view, CREATE);
        view.see("Review request");
        if index > 0 {
            view.send(&RIGHT.repeat(index));
        }
        view.step(label, &format!("\r\r{first}\r{second}\r\rBAD\r"));
        view.step(
            "64 lowercase hexadecimal",
            &format!("{CLEAR}sha256:{}\r\r{}\r\r", "b".repeat(64), text(&path)),
        );
        let review = view.see("Save this request?");
        assert!(
            review.contains(first) && review.contains(second),
            "{review}"
        );
        assert!(!path.exists());
        view.step("Edit request", "j\r");
        let edit = view.see("Review request");
        assert!(edit.contains(first) && edit.contains(second), "{edit}");
        view.send("\x1b[A\r");
        view.step("Save this request?", ENTER);
        let result = view.see("Request written");
        assert!(
            result.contains(first) && result.contains(second),
            "{result}"
        );
        let request = Request::decode(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            request.statement().fields().purpose.single_use(),
            index >= 2
        );
    }
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-5", "FR-007-AC-10", "FR-017-AC-6")]
fn verification_explains_wrong_audience_and_check_only() {
    let signer = enrolled(false);
    let request = requested(&signer, "wrong-audience");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    menu(&mut view, VERIFY);
    view.step("Response file", &typed(text(&response)));
    view.step("Expected audience", "-wrong\r\r\r");
    view.see("policy/request:");
    assert!(!verify_file(&mut view, &response, REEVALUATE));
    view.step("INDEPENDENT CHECKS", DETAILS);
    view.see("Passed current policy");
    assert!(verify_file(&mut view, &response, ACCEPT));
    quit(view);
}

/// The same device can produce two very different kinds of evidence.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace(
    "FR-003-AC-14",
    "FR-007-AC-3",
    "FR-007-AC-4",
    "FR-007-AC-5",
    "FR-007-AC-11"
)]
fn verified_and_no_touch_signatures_show_their_actual_flags() {
    for (method, flags, observed) in [(2, 0x05, "yes"), (3, 0x00, "no")] {
        let signer = Installation::new();
        let mut view = launch(&signer, &[]);
        enroll_security_key(&mut view, method);
        let request = requested(&signer, "flags");
        let response = signer.path("response.json");
        let before = signer.journal().len();
        menu(&mut view, SIGN);
        view.step("Choose what to sign", ENTER);
        view.step("Request file path", &typed(text(&request)));
        view.see("Review the exact request");
        view.skip_received_prompts();
        view.send(ENTER);
        view.see_prompt("Expires: ");
        view.see_prompt("OpenSSH hides typed secrets.");
        view.see_prompt("Sign request  /  Primary key  /  OpenSSH");
        if method == 2 {
            view.prompt("Enter PIN for ED25519-SK key", &typed(PIN));
        }
        view.step("Optional interaction note", ENTER);
        view.step("Signed and verified", ENTER);
        view.step("Save response to", &typed(text(&response)));
        view.see("Response written");
        let calls = signer.calls_since(before);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].pin_given, method == 2);
        assert_eq!(calls[0].reported_flags, Some(flags));
        assert!(verify_file(&mut view, &response, ACCEPT));
        let evidence = view.see("INDEPENDENT CHECKS");
        row(&evidence, &["User presence (UP)", observed]);
        row(&evidence, &["User verification (UV)", observed]);
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-3", "FR-007-AC-4", "FR-007-AC-15", "NFR-001-AC-2")]
fn single_software_or_hybrid_key_is_created_only_after_review() {
    for (pq, key_type) in [("", KeyType::Ed25519), (RIGHT, KeyType::Mldsa44Ed25519)] {
        let signer = Installation::new();
        assert_contained();
        let mut view = ViewDriver::in_color(
            image::SIGNET,
            &signer.path("home"),
            &["--keygen", text(&signer.keygen())],
        );
        menu(&mut view, ENROLL);
        view.step("Signing method", &format!("\r{pq}\rsmoke\r\r"));
        let review = view.see("Review signer setup");
        assert!(review.contains(key_type.keygen_name()), "{review}");
        assert!(!signer.path("home/policy").exists());
        view.send(ENTER);
        view.see_prompt("Set up signing  /  Primary key  /  OpenSSH");
        view.prompt("Enter passphrase", &typed(PASSPHRASE));
        view.prompt("Enter same passphrase again", &typed(PASSPHRASE));
        let result = view.see("Signer enrolled");
        assert!(
            view.emitted("\x1b[?1049h"),
            "alternate screen was never entered"
        );
        assert!(
            !view.emitted("\x1b[?1049l"),
            "left the alternate screen during enrollment"
        );
        assert!(view.emitted("\x1b[38;5;117m"), "missing color accent");
        assert!(!view.emitted(PASSPHRASE), "OpenSSH input was echoed");
        let enrollment = signer.enrollment();
        assert!(enrollment.keys().companion().is_none());
        assert_eq!(enrollment.primary().public.key_type, key_type);
        row(&result, &["Signer name", "smoke"]);
        row(
            &result,
            &[
                "Primary fingerprint",
                &enrollment.primary().public.fingerprint,
            ],
        );
        assert!(signer.journal().is_empty());
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-007-AC-1", "FR-007-AC-6", "FR-007-AC-7", "FR-007-AC-13")]
fn compact_setup_keeps_focus_and_scrollable_details() {
    assert_contained();
    let signer = Installation::new();
    let mut view = ViewDriver::launch_at(
        image::SIGNET,
        &signer.path("home"),
        &["--keygen", text(&signer.keygen())],
        12,
        48,
    );
    view.step("Not configured", ENTER);
    view.step("Signing method", DETAILS);
    let first = view.see("PgUp/Dn");
    view.send("\x1b[6~");
    let second = view.see("2/");
    assert_ne!(first, second);
    view.send(ESCAPE);
    view.step("Signing method", "\r\r");
    let name = view.see("› Signer name");
    assert!(name.contains("Esc") && name.contains("Enter"), "{name}");
    view.send(&"a".repeat(80));
    view.step("aaaaaaaaaa▏", INTERRUPT);
    assert!(view.ended());
    assert!(!signer.path("home").exists());
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-014-AC-2", "FR-014-AC-5", "FR-007-AC-5", "FR-007-AC-7")]
fn trust_edits_preserve_independent_expectations_and_refuse_a_changed_file() {
    let signer = enrolled(false);
    let public = signer.path("public.json");
    workflow::export_trust(&signer.policy(), &public).unwrap();
    let receiver = Installation::new();
    let policy = receiver.path("receiver-policy");
    let mut view = launch(&receiver, &["--policy", text(&policy)]);
    let enrollment = signer.enrollment();
    let fingerprint = &enrollment.primary().public.fingerprint;
    preview_import(&mut view, &public, fingerprint);
    view.step("Edit expected details", "j\r");
    let edited = view.see("Compare with enrollment");
    row(&edited, &["Primary fingerprint", fingerprint]);
    row(&edited, &["Expected mode", "yubikey_touch"]);
    view.send("\x1b[A\r");
    view.see("Trust these keys");
    let original = std::fs::read(&public).unwrap();
    let mut changed = original.clone();
    changed.push(b'\n');
    std::fs::write(&public, changed).unwrap();
    view.send(ENTER);
    view.see("preview it again");
    assert!(!policy.exists());
    std::fs::write(&public, original).unwrap();
    preview_import(&mut view, &public, fingerprint);
    view.send(ESCAPE);
    view.see("Not configured");
    quit(view);
    assert!(!policy.exists());
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-006-AC-9", "FR-007-AC-10", "FR-007-AC-11")]
fn export_refuses_existing_files_then_allows_a_fresh_path_without_resigning() {
    let signer = enrolled(false);
    let request = requested(&signer, "export");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    let before = signer.journal().len();
    let occupied = signer.path("existing.json");
    std::fs::write(&occupied, b"keep me").unwrap();
    let fresh = signer.path("again.json");
    for path in [&occupied, &fresh] {
        menu(&mut view, EXPORT);
        view.step("Choose a session to export", ENTER);
        view.step("What should be written?", ENTER);
        view.step("Save export to", &typed(text(path)));
        if path == &occupied {
            view.see("the output path cannot be created fresh");
            assert_eq!(std::fs::read(&occupied).unwrap(), b"keep me");
        } else {
            view.see("Public artifact exported");
            assert_eq!(
                std::fs::read(&fresh).unwrap(),
                std::fs::read(&response).unwrap()
            );
        }
    }
    quit(view);
    assert!(signer.calls_since(before).is_empty());
}
