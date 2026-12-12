// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Negative paths and recovery through the same PTY as the happy paths.
use super::*;
use ix_signet::session::OperatorAction;
use signet_fido_harness::scenario::{Failure, Pin, Protocol, Touch};
use view::snapshot;

fn review_file(view: &mut ViewDriver, request: &Path) {
    menu(view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(request)));
    view.see("Review the exact request");
}

fn touch_setup(view: &mut ViewDriver) {
    menu(view, ENROLL);
    view.step("Signing method", &format!("{RIGHT}\r\r\roperator\r\r"));
    view.step("Review signer setup", ENTER);
}

fn open_session(view: &mut ViewDriver, signer: &Installation, stage: &str) {
    menu(view, STATUS);
    view.step("Choose a session", &down(row_in(signer, stage)));
    view.see("Leave it for later");
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-3", "FR-007-AC-4", "FR-005-AC-16", "FR-012-AC-6")]
fn enrollment_failures_restore_the_view_and_never_publish() {
    let base = Scenario::default;
    for (scenario, answer, prompts, failure) in [
        (
            Scenario {
                device: Device::Absent,
                ..base()
            },
            PIN,
            0,
            Failure::NoDevice,
        ),
        (
            Scenario {
                device: Device::RemovedDuringOperation,
                ..base()
            },
            PIN,
            1,
            Failure::Removed,
        ),
        (
            Scenario {
                pin: Pin::Blocked,
                ..base()
            },
            PIN,
            1,
            Failure::PinBlocked,
        ),
        (
            Scenario {
                touch: Touch::TimedOut,
                ..base()
            },
            PIN,
            1,
            Failure::TouchTimedOut,
        ),
        (
            Scenario {
                touch: Touch::Declined,
                ..base()
            },
            PIN,
            2,
            Failure::TouchDeclined,
        ),
        (base(), "000000", 2, Failure::PinWrong),
    ] {
        let signer = Installation::new();
        signer.script(&scenario);
        let mut view = launch(&signer, &[]);
        touch_setup(&mut view);
        for _ in 0..prompts {
            view.prompt("Enter PIN", &typed(answer));
        }
        view.see("Operation needs attention");
        assert_eq!(signer.journal().last().unwrap().failure, Some(failure));
        assert!(!signer.path("home/policy/enrollment.json").exists());
        assert_eq!(
            session(&signer, "enroll").stage(),
            Stage::Enroll(EnrollStage::ObservedFailure)
        );
        let calls = signer.journal().len();
        open_session(&mut view, &signer, "observed_failure");
        view.send(ESCAPE);
        view.see("ACTIVITY");
        assert_eq!(
            signer.journal().len(),
            calls,
            "viewing an error repeated enrollment"
        );
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-3", "FR-007-AC-14", "FR-004-AC-21", "FR-012-AC-6")]
fn signing_device_failures_keep_each_refusal_and_allow_explicit_recovery() {
    let base = Scenario::default;
    for (scenario, failure) in [
        (
            Scenario {
                device: Device::RemovedDuringOperation,
                ..base()
            },
            Failure::Removed,
        ),
        (
            Scenario {
                touch: Touch::Declined,
                ..base()
            },
            Failure::TouchDeclined,
        ),
        (
            Scenario {
                touch: Touch::TimedOut,
                ..base()
            },
            Failure::TouchTimedOut,
        ),
        (
            Scenario {
                authenticator: "other".into(),
                ..base()
            },
            Failure::ForeignCredential,
        ),
    ] {
        let signer = enrolled(false);
        let request = requested(&signer, "device");
        signer.script(&scenario);
        let mut view = launch(&signer, &[]);
        review_file(&mut view, &request);
        view.send(ENTER);
        let note = view.see("Optional interaction note");
        assert!(note.contains("attempt_failed/"), "{note}");
        view.send("jj\r");
        assert!(view
            .see("Operation needs attention")
            .contains("attempt_failed/"));
        assert_eq!(signer.journal().last().unwrap().failure, Some(failure));
        let saved = session(&signer, "sign");
        assert_eq!(saved.stage(), Stage::Sign(SignStage::ObservedFailure));
        assert_eq!(
            workflow::summary(&saved).operator_action,
            OperatorAction::CancelAttempted
        );
        assert!(workflow::response(&saved).is_err());
        drop(saved);
        open_session(&mut view, &signer, "observed_failure");
        view.step("Retry: return the attempt", ENTER);
        view.step("Retry this signing session", "j\r");
        view.see("Configured as");
        assert_eq!(
            session(&signer, "sign").stage(),
            Stage::Sign(SignStage::ObservedFailure)
        );
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-4", "FR-007-AC-14", "FR-003-AC-14", "FR-012-AC-6")]
fn verification_key_failures_do_not_turn_an_operator_note_into_success() {
    let base = Scenario::default;
    for (scenario, answer, failure) in [
        (base(), "000000", Failure::PinWrong),
        (
            Scenario {
                pin: Pin::Blocked,
                ..base()
            },
            PIN,
            Failure::PinBlocked,
        ),
        (
            Scenario {
                pin: Pin::NotSet,
                ..base()
            },
            PIN,
            Failure::PinNotSet,
        ),
        (
            Scenario {
                protocol: Protocol::U2fOnly,
                ..base()
            },
            PIN,
            Failure::Unsupported,
        ),
    ] {
        let signer = Installation::new();
        let finished = run(
            &signer,
            &[
                "--plain",
                "enroll",
                "--mode",
                "yubikey-uv",
                "--principal",
                "operator",
            ],
        );
        assert_eq!(finished.exit, 0);
        let request = requested(&signer, "verification");
        signer.script(&scenario);
        let mut view = launch(&signer, &[]);
        review_file(&mut view, &request);
        view.send(ENTER);
        view.prompt("Enter PIN for ED25519-SK key", &typed(answer));
        view.step("Optional interaction note", "j\r");
        assert!(view
            .see("Operation needs attention")
            .contains("attempt_failed/"));
        let saved = session(&signer, "sign");
        assert_eq!(signer.journal().last().unwrap().failure, Some(failure));
        assert_eq!(
            workflow::summary(&saved).operator_action,
            OperatorAction::Confirmed
        );
        assert!(workflow::response(&saved).is_err());
        assert!(!view.emitted("\x1b[?1049l"));
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-3", "FR-007-AC-13", "FR-007-AC-14", "FR-004-AC-21")]
fn interrupt_during_device_wait_returns_control_without_repeating_the_sign_step() {
    let signer = enrolled(false);
    let request = requested(&signer, "interrupt");
    signer.script(&Scenario {
        device: Device::Unresponsive,
        ..Scenario::default()
    });
    let mut view = launch(&signer, &[]);
    review_file(&mut view, &request);
    let before = signer.journal().len();
    view.send(ENTER);
    support::eventually("the pending provider call", || {
        signer.journal().len() > before
    });
    let call = signer.calls_since(before).remove(0);
    assert_eq!(call.failure, Some(Failure::Unresponsive));
    view.send(INTERRUPT);
    view.step("Optional interaction note", ESCAPE);
    view.see("Operation needs attention");
    support::eventually("the child helper to stop", || {
        std::fs::read_to_string(format!("/proc/{}/status", call.pid))
            .map_or(true, |s| s.contains("State:\tZ"))
    });
    let saved = session(&signer, "sign");
    assert_eq!(saved.stage(), Stage::Sign(SignStage::UnknownInteraction));
    assert!(workflow::response(&saved).is_err());
    drop(saved);
    open_session(&mut view, &signer, "unknown_interaction");
    view.step("Retry: return the attempt", ESCAPE);
    view.see("ACTIVITY");
    assert_eq!(signer.calls_since(before).len(), 1);
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-003-AC-2", "FR-003-AC-14", "FR-007-AC-14", "FR-008-AC-2")]
fn corrupt_and_presence_deficient_signatures_never_become_responses() {
    for scenario in [
        Scenario {
            corrupt_signature: true,
            ..Scenario::default()
        },
        Scenario {
            reported_flags: Some(0),
            ..Scenario::default()
        },
    ] {
        let signer = enrolled(false);
        let request = requested(&signer, "rejected");
        signer.script(&scenario);
        let mut view = launch(&signer, &[]);
        review_file(&mut view, &request);
        view.send(ENTER);
        view.step("Optional interaction note", ESCAPE);
        let refusal = view.see("Operation needs attention");
        assert!(
            refusal.contains(if scenario.corrupt_signature {
                "the signature does not verify"
            } else {
                "presence/"
            }),
            "{refusal}"
        );
        let saved = session(&signer, "sign");
        assert_eq!(saved.stage(), Stage::Sign(SignStage::ObservedFailure));
        assert!(workflow::response(&saved).is_err());
        menu(&mut view, EXPORT);
        view.see("No session has a result to export");
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-1", "FR-007-AC-7", "FR-007-AC-9", "FR-007-AC-10")]
fn empty_home_navigation_and_cancellation_are_read_only() {
    let signer = Installation::new();
    let mut view = launch(&signer, &[]);
    let home = view.see("Not configured");
    assert!(!home.contains(SIGN) && !home.contains(VERIFY) && !home.contains(SHARE));
    for (action, marker) in [
        (STATUS, "Enroll a signer or import"),
        (EXPORT, "No session has a result"),
        (SUPPORT, "LINUX"),
    ] {
        menu(&mut view, action);
        view.see(marker);
    }
    for (action, marker) in [
        (ENROLL, "Signing method"),
        (CREATE, "Enrollment file"),
        (TRUST, "Primary fingerprint"),
    ] {
        menu(&mut view, action);
        view.step(marker, ESCAPE);
        let dashboard = view.see("Not configured");
        assert!(!dashboard.contains("Operation needs attention"));
    }
    view.send("q");
    assert!(view.ended());
    assert!(signer.journal().is_empty());
    assert!(!signer.path("home").exists());
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace(
    "FR-007-AC-1",
    "FR-007-AC-5",
    "FR-007-AC-6",
    "FR-007-AC-9",
    "FR-007-AC-10"
)]
fn signer_support_survives_resize_scroll_and_return_without_changing_policy() {
    let signer = enrolled(false);
    let before = snapshot(&signer.path("home"));
    let mut view = launch(&signer, &[]);
    menu(&mut view, SUPPORT);
    let summary = view.see("LINUX");
    row(&summary, &["Configured as", "operator"]);
    assert!(
        summary.contains("› Create request") && !summary.contains("policy/policy"),
        "{summary}"
    );
    view.resize(12, 48);
    view.see_when("compact summary", |s| {
        s.contains("LINUX") && s.contains("1/") && s.contains("Toggle details")
    });
    view.send(DETAILS);
    view.step("OpenSSH details", "\x1b[6~");
    view.step("2/", DETAILS);
    let restored = view.see_when("summary at top", |s| {
        s.contains("LINUX") && s.contains("1/")
    });
    row(&restored, &["Configured as", "operator"]);
    assert!(
        restored.contains("› Create request") && restored.contains("Toggle details"),
        "{restored}"
    );
    quit(view);
    assert_eq!(before, snapshot(&signer.path("home")));
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7")]
fn live_resize_preserves_draft_cursor_and_detail_return() {
    let signer = Installation::new();
    let mut view = launch(&signer, &[]);
    menu(&mut view, ENROLL);
    view.step("Signing method", &format!("\r{RIGHT}\ralice"));
    view.see("alice▏");
    for suffix in ["@", "wo", "r", "k"] {
        view.resize(12, 48);
        view.see_when("compact signer name", |screen| {
            screen.contains("› Signer name") && !screen.contains("SIGNING KEYS")
        });
        view.send(suffix);
        let small = view.see(&format!("{suffix}▏"));
        assert!(!small.contains("SIGNING KEYS"), "{small}");
        view.send(DETAILS);
        view.step("Esc Return to setup", "\x1b[6~");
        view.see("PgUp/Dn  2/");
        view.resize(40, 100);
        // The PTY resize returns before the application receives SIGWINCH.
        // Only a wide frame can contain this entire line without a wrap.
        view.step(
            "USB presence alone does not verify a security key. Enrollment checks the device.",
            ESCAPE,
        );
        let restored = view.see("SIGNING KEYS");
        row(&restored, &["› Signer name", &format!("{suffix}▏")]);
        row(&restored, &["Post-quantum", "On · hybrid key"]);
    }
    view.see("alice@work▏");
    view.send("\r\r");
    view.step("Review signer setup", ESCAPE);
    view.see("Not configured");
    quit(view);
    assert!(!signer.path("home").exists());
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-11")]
fn request_purpose_and_source_changes_preserve_separate_drafts() {
    let signer = enrolled(false);
    let mut view = launch(&signer, &[]);
    menu(&mut view, CREATE);
    view.step("Review request", "\r\ralpha\rbravo");
    view.step("bravo▏", "\x1b[A\x1b[A\x1b[A\x1b[C");
    let switched = view.see("Manual attestation");
    assert!(!switched.contains("alpha") && !switched.contains("bravo"));
    view.send("\r\x1b[C\rpublic.json\rFR-007\rEA-258");
    view.step("EA-258▏", "\x1b[A\x1b[A\x1b[A\x1b[A\x1b[D");
    let restored = view.see("EA approval");
    row(&restored, &["Repository", "alpha"]);
    row(&restored, &["Record ID", "bravo"]);
    row(&restored, &["Enrollment file", "public.json"]);
    view.send("\r\x1b[D\r\r\r\r");
    view.step(
        "Local policy",
        &format!("sha256:{}\r{CLEAR}0\r", "a".repeat(64)),
    );
    view.step(
        "positive whole number",
        &format!("{CLEAR}18446744073709551616\r"),
    );
    view.send(&"\x7f".repeat(21));
    view.send("300\r\r");
    view.step("Enter save request to.", ESCAPE);
    view.see("Configured as");
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-006-AC-10", "FR-007-AC-7", "FR-007-AC-11", "FR-012-AC-2")]
fn malformed_files_fail_at_the_boundary_without_creating_sessions_or_receipts() {
    let signer = enrolled(false);
    let before = snapshot(&signer.path("home"));
    let mut view = launch(&signer, &[]);
    for (index, bytes) in [
        b"".as_slice(),
        b"{}",
        b"\xff",
        b"{\"version\":2,\"version\":2}",
        &vec![b'x'; 1_100_000],
    ]
    .into_iter()
    .enumerate()
    {
        let file = signer.path(&format!("bad-{index}.json"));
        std::fs::write(&file, bytes).unwrap();
        menu(&mut view, SIGN);
        view.step("Choose what to sign", ENTER);
        view.step("Request file path", &typed(text(&file)));
        let refused = view.see("Operation needs attention");
        assert!(refused.contains("/request:"), "{refused}");
        menu(&mut view, VERIFY);
        view.step("Response file", &typed(text(&file)));
        view.step("Expected audience", &format!("\r{RIGHT}\r\r"));
        let refused = view.see("Operation needs attention");
        assert!(refused.contains("/request:"), "{refused}");
        assert_eq!(snapshot(&signer.path("home")), before);
    }
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-7", "FR-007-AC-10", "FR-007-AC-11", "FR-007-AC-14")]
fn sign_from_saved_operation_decline_then_finish_without_writing() {
    let signer = enrolled(false);
    let path = requested(&signer, "saved");
    let request = Request::decode(&std::fs::read(&path).unwrap()).unwrap();
    signer.import(&request);
    let before = snapshot(&signer.sessions());
    let calls = signer.journal().len();
    let mut view = launch(&signer, &[]);
    open_session(&mut view, &signer, "not_started");
    view.send(ENTER);
    view.step("Review the exact request", "j\r");
    view.see("Configured as");
    assert_eq!(snapshot(&signer.sessions()), before);
    assert_eq!(signer.journal().len(), calls);
    open_session(&mut view, &signer, "not_started");
    view.send(ENTER);
    view.step("Review the exact request", ENTER);
    view.step("Optional interaction note", ESCAPE);
    view.step("Signed and verified", "j\r");
    let result = view.see("ACTIVITY");
    row(&result, &["Your note", "No note"]);
    assert!(workflow::response(&session(&signer, "sign")).is_ok());
    assert_eq!(signer.calls_since(calls).len(), 1);
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-006-AC-6", "FR-007-AC-10", "FR-012-AC-5", "FR-013-AC-6")]
fn locked_and_damaged_sessions_never_hide_the_healthy_entry() {
    let signer = enrolled(false);
    let path = requested(&signer, "locked");
    let id = signer.import(&Request::decode(&std::fs::read(path).unwrap()).unwrap());
    let record = signer.sessions().join(&id).join("session.json");
    let mut view = launch(&signer, &[]);
    let mut lock = Some(signer.open(&id));
    for damaged in [false, true] {
        if damaged {
            std::fs::write(&record, b"{}").unwrap();
        }
        let before = snapshot(&signer.sessions());
        menu(&mut view, STATUS);
        let listed = view.see("unreadable");
        row(&listed, &["published"]);
        row(&listed, &["unreadable", &id[..8]]);
        let index = workflow::list(&signer.sessions())
            .unwrap()
            .iter()
            .position(|e| e.session_id.to_string() == id)
            .unwrap();
        view.send(&down(index));
        let shown = view.see("Leave it for later");
        assert!(shown.contains("Unreadable"), "{shown}");
        assert!(
            !shown.contains("Retry: return") && !shown.contains("Continue the enrollment"),
            "{shown}"
        );
        if !damaged {
            assert!(shown.contains("locked/session:"));
        }
        view.send(ESCAPE);
        view.see("ACTIVITY");
        assert_eq!(before, snapshot(&signer.sessions()));
        if !damaged {
            drop(lock.take());
        }
    }
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-004-AC-22", "FR-007-AC-7", "FR-007-AC-10")]
fn cancel_archive_leaves_the_same_session_and_bytes() {
    let signer = enrolled(false);
    let before = snapshot(&signer.sessions());
    let mut view = launch(&signer, &[]);
    for key in [ESCAPE, "j\r"] {
        open_session(&mut view, &signer, "published");
        view.step("Archive: move it out", ENTER);
        view.step("Archive this session", key);
        view.see("Configured as");
        assert_eq!(snapshot(&signer.sessions()), before);
    }
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace(
    "FR-007-AC-5",
    "FR-007-AC-12",
    "FR-017-AC-4",
    "FR-017-AC-5",
    "FR-017-AC-6",
    "FR-017-AC-7"
)]
fn stricter_verifier_rules_deny_acceptance_without_spending_the_nonce() {
    let signer = enrolled(false);
    let request = requested(&signer, "policy");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    quit(view);
    let policy = signer.path("verifier.json");
    for (types, minimum, pq, grade) in [
        (
            vec!["mldsa44_ed25519"],
            "classical_256",
            false,
            "WeakAlgorithm",
        ),
        (
            vec!["ed25519_sk", "ecdsa384_sk"],
            "classical_384",
            false,
            "BelowPolicy",
        ),
        (
            vec!["ed25519_sk", "mldsa44_ed25519"],
            "classical_256",
            true,
            "PostQuantumMissing",
        ),
    ] {
        let rule = serde_json::json!({"version":1, "default_rule":{"accepted_key_types":types,"minimum_tier":minimum,"require_post_quantum":pq}});
        std::fs::write(&policy, rule.to_string()).unwrap();
        let mut view = launch(&signer, &["--verifier-policy", text(&policy)]);
        for operation in [ACCEPT, REEVALUATE] {
            assert!(!verify_file(&mut view, &response, operation));
            let detail = view.see("INDEPENDENT CHECKS");
            row(&detail, &["Grade", grade]);
            row(&detail, &["Signature valid", "yes"]);
            row(&detail, &["Principal trusted", "yes"]);
        }
        quit(view);
    }
    let mut view = launch(&signer, &[]);
    assert!(verify_file(&mut view, &response, ACCEPT));
    quit(view);
    let mut view = launch(&signer, &["--verifier-policy", text(&policy)]);
    assert!(!verify_file(&mut view, &response, REEVALUATE));
    row(
        &view.see("INDEPENDENT CHECKS"),
        &["Grade", "PostQuantumMissing"],
    );
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-5", "FR-017-AC-1", "FR-017-AC-4", "FR-017-AC-5")]
fn signature_for_another_request_fails_before_single_use_consumption() {
    let signer = enrolled(false);
    let request = requested(&signer, "authentic");
    let different = requested(&signer, "different");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&response).unwrap()).unwrap();
    // Keep the request and nonce identical across both acceptance attempts.
    let other = signer.path("other-response.json");
    sign_file(&mut view, &different, &other);
    let mut other: serde_json::Value =
        serde_json::from_slice(&std::fs::read(other).unwrap()).unwrap();
    assert_ne!(json["signatures"], other["signatures"]);
    json["signatures"] = other["signatures"].take();
    let swapped = signer.path("swapped.json");
    std::fs::write(&swapped, json.to_string()).unwrap();
    assert!(!verify_file(&mut view, &swapped, ACCEPT));
    let checks = view.see("INDEPENDENT CHECKS");
    row(&checks, &["Grade", "InvalidSignature"]);
    row(&checks, &["Signature valid", "no"]);
    view.step("INDEPENDENT CHECKS", DETAILS);
    view.see("Invalid signature");
    assert!(verify_file(&mut view, &response, ACCEPT));
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-003-AC-14", "FR-017-AC-1", "FR-017-AC-4", "FR-007-AC-5")]
fn deficient_presence_is_a_separate_observation_even_when_the_signature_is_valid() {
    use ix_signet::statement::{Response, SignatureEntry};
    let signer = enrolled(false);
    let request = requested(&signer, "no-flag");
    signer.script(&Scenario {
        reported_flags: Some(0),
        ..Scenario::default()
    });
    let mut view = launch(&signer, &[]);
    review_file(&mut view, &request);
    view.send(ENTER);
    view.step("Optional interaction note", ENTER);
    view.see("Operation needs attention");
    let kept = session(&signer, "sign");
    let response = Response::new(
        kept.record().signing().unwrap().request.clone(),
        vec![SignatureEntry {
            role: KeyRole::Primary,
            signature: std::fs::read_to_string(kept.signature_path()).unwrap(),
        }],
    )
    .unwrap();
    let path = signer.path("deficient.json");
    std::fs::write(&path, serde_json::to_vec(&response).unwrap()).unwrap();
    assert!(!verify_file(&mut view, &path, ACCEPT));
    let evidence = view.see("INDEPENDENT CHECKS");
    row(&evidence, &["Grade", "PresenceMissing"]);
    row(&evidence, &["Signature valid", "yes"]);
    row(&evidence, &["User presence (UP)", "no"]);
    view.send(DETAILS);
    view.see("Required device flags missing");
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-004-AC-15", "FR-007-AC-11", "FR-007-AC-3")]
fn closed_and_future_requests_are_refused_before_the_signing_prompt() {
    use ix_signet::statement::{Profile, Statement};
    let signer = enrolled(false);
    let mut view = launch(&signer, &[]);
    let before = snapshot(&signer.sessions());
    let calls = signer.journal().len();
    for offset in [-3600, 3600] {
        let mut fields = support::statement(&signer.enrollment(), 600)
            .fields()
            .clone();
        fields.issued_at = fields.issued_at.checked_add_signed(offset).unwrap();
        fields.expires_at = Some(fields.issued_at + 600);
        let request = Request::new(Statement::try_from(fields).unwrap(), Profile::FullV2).unwrap();
        let path = signer.path("closed.json");
        std::fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
        menu(&mut view, SIGN);
        view.step("Choose what to sign", ENTER);
        view.step("Request file path", &typed(text(&path)));
        view.see("the request window is closed");
        assert_eq!(snapshot(&signer.sessions()), before);
        assert_eq!(signer.journal().len(), calls);
    }
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-014-AC-2", "FR-014-AC-5", "FR-007-AC-5")]
fn trust_rejects_each_independent_mismatch_and_a_missing_companion() {
    let signer = enrolled(true);
    let public = signer.path("dual.json");
    workflow::export_trust(&signer.policy(), &public).unwrap();
    let receiver = Installation::new();
    let mut view = launch(&receiver, &[]);
    let enrollment = signer.enrollment();
    let primary = &enrollment.primary().public.fingerprint;
    let companion = &enrollment.keys().companion().unwrap().public.fingerprint;
    for (fingerprint, mode, class, second) in [
        (companion, RIGHT, RIGHT, Some(companion)),
        (primary, "", RIGHT, Some(companion)),
        (primary, RIGHT, "", Some(companion)),
        (primary, RIGHT, RIGHT, None),
        (primary, RIGHT, RIGHT, Some(primary)),
    ] {
        menu(&mut view, TRUST);
        view.step("Enrollment file", &typed(text(&public)));
        view.step(FINGERPRINT_FIELD, &typed(fingerprint));
        view.send(&format!("{mode}\r{class}\r"));
        if let Some(value) = second {
            view.send(RIGHT);
            view.step("Companion fingerprint", &format!("\r{value}\r\r"));
        } else {
            view.send("\r\r");
        }
        let refused = view.see("Operation needs attention");
        assert!(refused.contains("identity/identity:"), "{refused}");
        assert!(!receiver.path("home/policy").exists());
    }
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-006-AC-9", "FR-014-AC-1", "FR-007-AC-7")]
fn existing_and_symlinked_output_targets_are_preserved_in_trust_export() {
    let signer = enrolled(false);
    let file = signer.path("existing");
    let link = signer.path("link");
    let missing = signer.path("missing/parent.json");
    std::fs::write(&file, b"existing contents").unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let mut view = launch(&signer, &[]);
    for target in [&file, &link, &missing] {
        menu(&mut view, SHARE);
        view.step("Save enrollment to", &typed(text(target)));
        view.see("invalid/output:");
        assert_eq!(std::fs::read(&file).unwrap(), b"existing contents");
        assert!(link.is_symlink());
        assert!(!missing.exists());
    }
    menu(&mut view, SHARE);
    view.step("Save enrollment to", ESCAPE);
    view.see("Configured as");
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-017-AC-1", "FR-017-AC-3", "FR-017-AC-4", "FR-007-AC-5")]
fn different_verifier_keys_distinguish_wrong_key_type_and_untrusted_identity() {
    let signer = enrolled(false);
    let request = requested(&signer, "other");
    let response = signer.path("response.json");
    let mut view = launch(&signer, &[]);
    sign_file(&mut view, &request, &response);
    quit(view);
    for (mode, expected) in [
        ("software", "KeyTypeMismatch"),
        ("yubikey-touch", "Untrusted"),
    ] {
        let receiver = Installation::new();
        let done = run(
            &receiver,
            &["--plain", "enroll", "--mode", mode, "--principal", "other"],
        );
        assert_eq!(done.exit, 0);
        let mut view = launch(&receiver, &[]);
        assert!(!verify_file(&mut view, &response, ACCEPT));
        let evidence = view.see("INDEPENDENT CHECKS");
        row(&evidence, &["Grade", expected]);
        row(&evidence, &["Signature valid", "yes"]);
        row(&evidence, &["Principal trusted", "no"]);
        row(
            &evidence,
            &[
                "Key type matches",
                if mode == "software" { "no" } else { "yes" },
            ],
        );
        quit(view);
    }
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-004-AC-10", "FR-005-AC-16", "FR-007-AC-7", "FR-007-AC-10")]
fn publishing_a_recovered_identity_requires_confirmation_and_never_regenerates() {
    // Stop a real enrollment at the persisted boundary before publication.
    const PREPARE: &str = "SIGNET_HARNESS_READY_TO_PUBLISH";
    if let Ok(root) = std::env::var(PREPARE) {
        use ix_signet::{enrollment::EnrollmentRoute, keys::SignerMode, openssh::OpenSsh};
        let root = Path::new(&root);
        let tool = OpenSsh::new(&root.join("bin/ssh-keygen")).unwrap();
        let policy = LocalPolicy::new(&root.join("home/policy"));
        let plan = EnrollmentRoute::new(SignerMode::YubikeyTouch)
            .plan("ready")
            .unwrap();
        let mut saved =
            workflow::begin_enrollment(&root.join("home/sessions"), &tool, &plan, &policy, None)
                .unwrap();
        let step =
            workflow::enroll_step(&mut saved, &tool, &policy, OperatorAction::Unknown).unwrap();
        assert!(step.refusal.is_none());
        return;
    }
    let signer = Installation::new();
    let done = Terminal::spawn(&[
        "/usr/bin/env".into(),
        format!("{PREPARE}={}", signer.path("").display()),
        std::env::current_exe().unwrap().display().to_string(),
        "--exact".into(),
        "edges::publishing_a_recovered_identity_requires_confirmation_and_never_regenerates".into(),
        "--include-ignored".into(),
        "--nocapture".into(),
    ])
    .converse(PASSPHRASE, PIN);
    assert_eq!(done.exit, 0);
    let ready = session(&signer, "enroll");
    assert_eq!(ready.stage(), Stage::Enroll(EnrollStage::ReadyToPublish));
    let key = ready
        .record()
        .enrolling()
        .unwrap()
        .enrollment()
        .unwrap()
        .unwrap();
    drop(ready);
    let before = signer.journal().len();
    let mut view = launch(&signer, &[]);
    open_session(&mut view, &signer, "ready_to_publish");
    view.step("Publish this exact identity", ENTER);
    view.step("Publish recovered identity", ESCAPE);
    view.see("Not configured");
    assert!(!signer.path("home/policy/enrollment.json").exists());
    open_session(&mut view, &signer, "ready_to_publish");
    view.step("Publish this exact identity", ENTER);
    view.step("Publish recovered identity", ENTER);
    let shown = view.see("Signer enrolled");
    row(
        &shown,
        &["Primary fingerprint", &key.primary().public.fingerprint],
    );
    assert_eq!(signer.enrollment(), key);
    assert_eq!(signer.journal().len(), before);
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-004-AC-12", "FR-007-AC-11", "FR-007-AC-7")]
fn a_duplicate_import_cannot_create_another_session_or_sign_a_second_time() {
    let signer = enrolled(false);
    let request = requested(&signer, "repeat");
    let mut view = launch(&signer, &[]);
    review_file(&mut view, &request);
    view.send(ESCAPE);
    view.see("Configured as");
    let first = session(&signer, "sign").record().session_id;
    let before = snapshot(&signer.sessions());
    let count = signer.journal().len();
    menu(&mut view, SIGN);
    view.step("Choose what to sign", ENTER);
    view.step("Request file path", &typed(text(&request)));
    view.see("Operation needs attention");
    assert_eq!(snapshot(&signer.sessions()), before);
    assert_eq!(signer.journal().len(), count);
    menu(&mut view, SIGN);
    view.step("Choose what to sign", "j\r");
    sign_step(&mut view, None);
    view.step("Signed and verified", ENTER);
    view.step("Save response to", ESCAPE);
    view.see("ACTIVITY");
    let saved = session(&signer, "sign");
    assert_eq!(saved.record().session_id, first);
    assert!(workflow::response(&saved).is_ok());
    assert_eq!(signer.calls_since(count).len(), 1);
    quit(view);
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-9", "FR-007-AC-10", "FR-007-AC-12")]
fn malformed_policy_and_a_missing_tool_do_not_start_enrollment() {
    let signer = Installation::new();
    let damaged = signer.path("bad");
    std::fs::create_dir(&damaged).unwrap();
    std::fs::write(damaged.join("enrollment.json"), b"{}").unwrap();
    let before = snapshot(&damaged);
    let mut view = launch(&signer, &["--policy", text(&damaged)]);
    let home = view.see("Local policy needs attention");
    for unavailable in [ENROLL, SIGN, VERIFY, SHARE] {
        assert!(!home.contains(unavailable), "{home}");
    }
    menu(&mut view, SUPPORT);
    let summary = view.see("LINUX");
    row(&summary, &["Local policy", "Needs attention"]);
    assert!(
        !summary.contains("Not set up") && !summary.contains("not offered"),
        "{summary}"
    );
    view.send(DETAILS);
    let details = view.see("UNAVAILABLE ACTIONS");
    assert!(
        details.contains("policy/policy: enroll is not offered"),
        "{details}"
    );
    quit(view);
    assert_eq!(before, snapshot(&damaged));
    let missing = signer.path("missing/ssh-keygen");
    for action in [ENROLL, SUPPORT] {
        let mut view = ViewDriver::launch(
            image::SIGNET,
            &signer.path("home"),
            &["--keygen", text(&missing)],
        );
        view.see("Not configured");
        menu(&mut view, action);
        let refused = view.see("Operation needs attention");
        assert!(refused.contains("/tool:"), "{refused}");
        quit(view);
    }
    assert!(signer.journal().is_empty());
    assert!(!signer.path("home").exists());
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-007-AC-7", "FR-007-AC-13")]
fn interrupt_each_public_form_without_creating_or_mutating_durable_state() {
    let fresh = Installation::new();
    let configured = enrolled(false);
    for (installation, action, marker) in [
        (&fresh, ENROLL, "Review setup"),
        (&fresh, TRUST, "Compare with enrollment"),
        (&configured, CREATE, "Review request"),
        (&configured, VERIFY, "Check response"),
        (&configured, SHARE, "Save enrollment to"),
    ] {
        let before = snapshot(&installation.path("home"));
        let mut view = launch(installation, &[]);
        menu(&mut view, action);
        view.step(marker, INTERRUPT);
        assert!(view.ended());
        assert_eq!(snapshot(&installation.path("home")), before);
    }
}

#[test]
#[ignore = "runs only in the harness image: make tui-harness"]
#[trace("FR-006-AC-3", "FR-007-AC-12", "FR-007-AC-16", "FR-005-AC-9")]
fn status_follows_the_configured_tool_refreshes_and_honors_a_flag() {
    let selected = Installation::new();
    let other = Installation::new();
    let home = selected.path("home");
    let settings = home.join(".ix/signet");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(
        settings.join("config.json"),
        serde_json::json!({"keygen":selected.keygen()}).to_string(),
    )
    .unwrap();
    let before = snapshot(&home);
    let mut view = ViewDriver::launch(image::SIGNET, &home, &[]);
    menu(&mut view, SUPPORT);
    let screen = view.see("SIGNING OPTIONS");
    row(&screen, &["Using", text(&selected.keygen())]);
    row(&screen, &["✓ FIDO provider", "helper working"]);
    std::fs::rename(
        selected.path("libexec/ssh-sk-helper"),
        selected.path("removed"),
    )
    .unwrap();
    menu(&mut view, SUPPORT);
    let changed = view.see("Helper not found");
    row(&changed, &["! FIDO provider", "Helper not found"]);
    row(&changed, &["YubiKey signing", "Support unknown"]);
    quit(view);

    let mut view = ViewDriver::launch(image::SIGNET, &home, &["--keygen", text(&other.keygen())]);
    menu(&mut view, SUPPORT);
    let screen = view.see("SIGNING OPTIONS");
    row(&screen, &["Using", text(&other.keygen())]);
    row(&screen, &["✓ FIDO provider", "helper working"]);
    assert!(!screen.contains(text(&selected.keygen())));
    quit(view);
    assert_eq!(before, snapshot(&home));
    assert!(selected.journal().is_empty() && other.journal().is_empty());
}
