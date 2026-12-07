// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
#![cfg(feature = "runtime")]
mod common;
use common::Fixture;
use ix_signet::{
    session::{self, OperatorAction, SignStage, Stage},
    workflow::{self, CompletionEvidence},
    Error, ErrorCode, ErrorLayer,
};
use ix_trace_rs::trace;

#[test]
#[trace(
    "FR-011-AC-1",
    "FR-011-AC-2",
    "FR-004-AC-2",
    "FR-004-AC-5",
    "FR-004-AC-9"
)]
fn durable_ticket_unknown_keeps_exit_and_late_artifact_until_explicit_resume() {
    let fixture = Fixture::new();
    let mut session = fixture.request();
    let selection = workflow::prepare_sign(&session, &fixture.tool, &fixture.policy).unwrap();
    let path = session.directory().join("session.json");
    let payload = session.payload_path();
    let ticket = workflow::begin_sign_work(
        &mut session,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown,
    )
    .unwrap();
    let disk: session::SessionRecord =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(disk.stage(), Stage::Sign(SignStage::AwaitingHuman));
    assert_eq!(
        common::sign(
            &fixture.tool,
            &fixture.enrollment.primary().handle,
            &payload,
            selection.namespace()
        )
        .unwrap(),
        Some(0)
    );
    let error = ticket
        .complete(
            &fixture.tool,
            &fixture.policy,
            CompletionEvidence::unknown(
                Some(0),
                Error::new(
                    ErrorCode::Cancelled,
                    ErrorLayer::Request,
                    "operator cancelled",
                ),
            )
            .with_operator_action(OperatorAction::CancelAttempted),
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Cancelled);
    assert_eq!(session.stage(), Stage::Sign(SignStage::UnknownInteraction));
    let attempt = session.record().attempt().unwrap();
    assert_eq!(attempt.command_exit, Some(0));
    assert!(attempt.verification.is_none());
    assert_eq!(
        session.record().operator_action(),
        OperatorAction::CancelAttempted
    );
    assert!(workflow::prepare_sign(&session, &fixture.tool, &fixture.policy).is_err());
    workflow::reconcile(&mut session, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(session.stage(), Stage::Sign(SignStage::Verified));
    let step = &session.record().signing().unwrap().steps[0];
    assert_eq!(step.verified.as_ref().unwrap().command_exit, Some(0));
    assert_eq!(step.operator_action, OperatorAction::CancelAttempted);
}

#[test]
#[trace("FR-011-AC-1", "FR-011-AC-2", "FR-004-AC-3", "FR-004-AC-8")]
fn common_admission_refuses_existing_signature_drift_and_other_session_selection() {
    let fixture = Fixture::new();
    let first = fixture.request();
    let selection = workflow::prepare_sign(&first, &fixture.tool, &fixture.policy).unwrap();
    let mut other = fixture.request();
    assert!(workflow::begin_sign_work(
        &mut other,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown
    )
    .is_err());
    assert_eq!(other.stage(), Stage::Sign(SignStage::NotStarted));
    first.write_attempt_request().unwrap();
    session::write_new(
        &first.signature_path(),
        b"unobserved signature",
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    let before = std::fs::read(first.directory().join("session.json")).unwrap();
    assert_eq!(
        workflow::prepare_sign(&first, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    assert_eq!(
        std::fs::read(first.signature_path()).unwrap(),
        b"unobserved signature"
    );
    assert_eq!(
        std::fs::read(first.directory().join("session.json")).unwrap(),
        before
    );
    other.write_attempt_request().unwrap();
    let selection = workflow::prepare_sign(&other, &fixture.tool, &fixture.policy).unwrap();
    session::atomic_write(
        &other.payload_path(),
        b"mutated",
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    let refused = workflow::begin_sign_work(
        &mut other,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown,
    )
    .map(drop)
    .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Artifact);
    assert_eq!(other.stage(), Stage::Sign(SignStage::NotStarted));
}

#[test]
#[trace("FR-011-AC-1", "FR-011-AC-2", "FR-004-AC-2")]
fn failed_save_grants_no_ticket_and_abandoned_ticket_never_replays() {
    let fixture = Fixture::new();
    let mut selected = fixture.request();
    let selection = workflow::prepare_sign(&selected, &fixture.tool, &fixture.policy).unwrap();
    let checkpoint = selected.directory().join("session.json");
    std::fs::remove_file(&checkpoint).unwrap();
    std::fs::create_dir(&checkpoint).unwrap();
    assert!(workflow::begin_sign_work(
        &mut selected,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown
    )
    .is_err());
    assert!(!selected.signature_path().exists());
    let mut abandoned = fixture.request();
    let selection = workflow::prepare_sign(&abandoned, &fixture.tool, &fixture.policy).unwrap();
    drop(
        workflow::begin_sign_work(
            &mut abandoned,
            &fixture.tool,
            &fixture.policy,
            &selection,
            OperatorAction::Unknown,
        )
        .unwrap(),
    );
    let id = abandoned.record().session_id;
    drop(abandoned);
    let mut reopened = session::Session::open(&fixture.root, id).unwrap();
    assert!(workflow::prepare_sign(&reopened, &fixture.tool, &fixture.policy).is_err());
    workflow::reconcile(&mut reopened, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(reopened.stage(), Stage::Sign(SignStage::UnknownInteraction));
    assert!(!reopened.signature_path().exists());
}

#[test]
#[trace("FR-011-AC-1", "FR-011-AC-2")]
fn completion_save_failure_reports_storage_and_preserves_original_failure_code() {
    let fixture = Fixture::new();
    let mut selected = fixture.request();
    let selection = workflow::prepare_sign(&selected, &fixture.tool, &fixture.policy).unwrap();
    let directory = selected.directory().to_owned();
    let moved = fixture.directory.path().join("moved-session");
    let ticket = workflow::begin_sign_work(
        &mut selected,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown,
    )
    .unwrap();
    std::fs::rename(&directory, &moved).unwrap();
    let error = ticket
        .complete(
            &fixture.tool,
            &fixture.policy,
            CompletionEvidence::unknown(
                Some(0),
                Error::new(
                    ErrorCode::Cancelled,
                    ErrorLayer::Request,
                    "operator cancelled",
                ),
            ),
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Storage);
    assert_eq!(
        error.context.get("operation_failure").map(String::as_str),
        Some("cancelled")
    );
    assert!(selected.record().attempt().unwrap().verification.is_none());
    std::fs::rename(&moved, &directory).unwrap();
    let persisted: session::SessionRecord =
        serde_json::from_slice(&std::fs::read(directory.join("session.json")).unwrap()).unwrap();
    assert_eq!(persisted.stage(), Stage::Sign(SignStage::AwaitingHuman));
}

#[test]
#[trace("FR-011-AC-2", "FR-011-AC-5", "FR-004-AC-5", "FR-004-AC-9")]
fn guarded_deadline_keeps_explicit_operator_report_and_known_exit() {
    let fixture = Fixture::new();
    let mut selected = fixture.request();
    let selection = workflow::prepare_sign(&selected, &fixture.tool, &fixture.policy).unwrap();
    let ticket = workflow::begin_sign_work(
        &mut selected,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown,
    )
    .unwrap();
    let evidence =
        CompletionEvidence::observed(Some(0)).with_operator_action(OperatorAction::Confirmed);
    let error = ticket
        .complete_guarded(&fixture.tool, &fixture.policy, evidence, &|| {
            Err(Error::new(
                ErrorCode::Timeout,
                ix_signet::ErrorLayer::Tool,
                "phase deadline expired",
            ))
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Timeout);
    assert_eq!(selected.stage(), Stage::Sign(SignStage::UnknownInteraction));
    let attempt = selected.record().attempt().unwrap();
    assert_eq!(attempt.command_exit, Some(0));
    assert!(attempt.verification.is_none());
    assert_eq!(
        selected.record().operator_action(),
        OperatorAction::Confirmed
    );
}

/// PM-081 and PM-106: a signature of the wrong namespace, of another key or cut
/// short refuses the step, is kept, and yields no Response by any route.
#[test]
#[trace("FR-001-AC-3", "FR-003-AC-2", "FR-008-AC-2", "FR-006-AC-5")]
fn a_rejected_signature_refuses_the_step_and_yields_no_response() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let interrupted = (ErrorCode::Interrupted, ErrorLayer::Session);
    for case in [
        "namespace",
        "second-signature namespace",
        "foreign key",
        "truncated",
    ] {
        let mut session = fixture.request();
        let selection = workflow::prepare_sign(&session, &fixture.tool, &fixture.policy).unwrap();
        let payload = session.payload_path();
        let path = session.signature_path();
        let export_to = ix_signet::acceptance::SelectedPolicy::built_in().unwrap();
        let ticket = workflow::begin_sign_work(
            &mut session,
            &fixture.tool,
            &fixture.policy,
            &selection,
            OperatorAction::Unknown,
        )
        .unwrap();
        let signer = if case == "foreign key" {
            &other
        } else {
            &fixture
        };
        let namespace = match case {
            "namespace" => "file",
            "second-signature namespace" => "engineering-assurance-second-signature",
            _ => selection.namespace(),
        };
        common::sign(
            &fixture.tool,
            &signer.enrollment.primary().handle,
            &payload,
            namespace,
        )
        .unwrap();
        if case == "truncated" {
            let whole = std::fs::read(&path).unwrap();
            std::fs::write(&path, &whole[..whole.len() / 2]).unwrap();
        }
        let kept = std::fs::read(&path).unwrap();
        let refused = ticket
            .complete(
                &fixture.tool,
                &fixture.policy,
                CompletionEvidence::observed(Some(0)),
            )
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Signature, ErrorLayer::Identity),
            "{case}"
        );
        assert_eq!(
            session.stage(),
            Stage::Sign(SignStage::ObservedFailure),
            "{case}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), kept, "{case}");
        let none = workflow::response(&session).map(drop).unwrap_err();
        assert_eq!((none.code, none.layer), interrupted, "{case}");
        // Reconciling reports the same state and still yields nothing.
        workflow::reconcile(&mut session, &fixture.tool, &fixture.policy).unwrap();
        assert_eq!(
            session.stage(),
            Stage::Sign(SignStage::ObservedFailure),
            "{case}"
        );
        let none = workflow::response(&session).map(drop).unwrap_err();
        assert_eq!((none.code, none.layer), interrupted, "{case}");
        let id = session.record().session_id;
        drop(session);
        let view = session::SessionView::read(&fixture.root, id).unwrap();
        let none = workflow::export(&view, &fixture.tool, &fixture.policy, &export_to)
            .map(drop)
            .unwrap_err();
        assert_eq!((none.code, none.layer), interrupted, "{case}");
    }
}
