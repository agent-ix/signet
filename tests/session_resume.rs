// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Saved signing sessions: reconciliation, strict records, locks, public
//! export and private storage. Enrollment sessions are in the library's own
//! tests, since only they can begin one without a terminal.
mod common;
use common::Fixture;
use ix_signet::acceptance::{accept, SelectedPolicy, SystemClock};
use ix_signet::enrollment::Enrollment;
use ix_signet::grading::Grade;
use ix_signet::replay::ReplayStore;
use ix_signet::{
    identity::IdentityPolicy,
    session::{
        self, OperationKind, OperatorAction, Session, SessionView, SignStage, Stage,
        SESSION_VERSION,
    },
    statement::Response,
    workflow, Error, ErrorCode, ErrorLayer,
};
use ix_trace_rs::trace;
use serde_json::Value;

const VERIFIED: Stage = Stage::Sign(SignStage::Verified);

fn kind(error: &Error) -> (ErrorCode, ErrorLayer) {
    (error.code, error.layer)
}
/// A resumed signature is accepted by its receiver exactly once.
fn accepts_once(fixture: &Fixture, response: &Response) {
    let receiver = fixture.policy.receiver().unwrap();
    let verifier = SelectedPolicy::built_in().unwrap();
    let replay = ReplayStore::new(&fixture.directory.path().join("replay")).unwrap();
    let verify = || {
        accept(
            response,
            &receiver,
            &verifier,
            "local",
            &SystemClock,
            &fixture.tool,
            &replay,
        )
    };
    assert!(verify().unwrap().accepted());
    assert_eq!(verify().unwrap_err().code, ErrorCode::Replay);
}
/// Rewrite the saved record's JSON, as damage or tampering would.
fn damage(session: Session, change: impl FnOnce(&mut Value)) -> ix_signet::Result<Session> {
    let id = session.record().session_id;
    let root = session.directory().parent().unwrap().to_owned();
    let path = session.directory().join("session.json");
    let mut record = serde_json::to_value(session.record()).unwrap();
    change(&mut record);
    drop(session);
    session::atomic_write(
        &path,
        &serde_json::to_vec(&record).unwrap(),
        ErrorLayer::Session,
    )
    .unwrap();
    Session::open(&root, id)
}
/// A session whose parent died during the attempt, with or without the
/// signature its child left.
fn abandoned(fixture: &Fixture, signed: bool) -> Session {
    let mut session = fixture.request();
    let selection = workflow::prepare_sign(&session, &fixture.tool, &fixture.policy).unwrap();
    let payload = session.payload_path();
    drop(
        workflow::begin_sign_work(
            &mut session,
            &fixture.tool,
            &fixture.policy,
            &selection,
            OperatorAction::Unknown,
        )
        .unwrap(),
    );
    if signed {
        common::sign(
            &fixture.tool,
            &fixture.enrollment.primary().handle,
            &payload,
            selection.namespace(),
        )
        .unwrap();
    }
    session
}
fn step_signature(session: &Session) -> std::path::PathBuf {
    let verified = session.record().signing().unwrap().steps[0]
        .verified
        .clone()
        .unwrap();
    session.directory().join(format!(
        "attempts/{}/request.json.sig",
        verified.operation_id
    ))
}

/// PM-078 and PM-100: reconciliation never signs; a late signature is verified
/// once and reading it again changes nothing.
#[test]
#[trace(
    "FR-004-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-5",
    "FR-004-AC-9",
    "FR-002-AC-3"
)]
fn interrupted_sign_reconciles_success_without_replay_or_ui_inference() {
    let fixture = Fixture::new();
    let mut session = abandoned(&fixture, false);
    let reconciled = workflow::reconcile(&mut session, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(
        reconciled.refusal.as_ref().map(kind),
        Some((ErrorCode::Interrupted, ErrorLayer::Session))
    );
    assert_eq!(session.stage(), Stage::Sign(SignStage::UnknownInteraction));
    assert!(!session.signature_path().exists());
    assert!(workflow::prepare_sign(&session, &fixture.tool, &fixture.policy).is_err());

    let mut signed = abandoned(&fixture, true);
    let reconciled = workflow::reconcile(&mut signed, &fixture.tool, &fixture.policy).unwrap();
    assert!(reconciled.refusal.is_none());
    assert_eq!(signed.stage(), VERIFIED);
    assert_eq!(signed.record().operator_action(), OperatorAction::Unknown);
    let before = std::fs::read(signed.directory().join("session.json")).unwrap();
    workflow::reconcile(&mut signed, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(
        std::fs::read(signed.directory().join("session.json")).unwrap(),
        before
    );
    accepts_once(&fixture, &workflow::response(&signed).unwrap());
}

/// PM-114 and PM-241.
#[test]
#[trace(
    "FR-004-AC-3",
    "FR-004-AC-6",
    "FR-004-AC-8",
    "FR-005-AC-3",
    "FR-003-AC-9"
)]
fn artifact_identity_and_version_mismatches_refuse() {
    let fixture = Fixture::new();
    for payload in [true, false] {
        let mut signed = fixture.signed();
        let path = if payload {
            step_signature(&signed).with_file_name("request.json")
        } else {
            step_signature(&signed)
        };
        session::atomic_write(&path, b"changed", ErrorLayer::Session).unwrap();
        let reconciled = workflow::reconcile(&mut signed, &fixture.tool, &fixture.policy).unwrap();
        assert_eq!(
            reconciled.refusal.as_ref().map(kind),
            Some((ErrorCode::Artifact, ErrorLayer::Session))
        );
        assert_eq!(signed.stage(), VERIFIED);
        assert_eq!(
            workflow::response(&signed).map(drop).unwrap_err().code,
            ErrorCode::Artifact
        );
    }
    // The record cannot be made to name another installation's private key.
    let other = Fixture::new();
    let pending = fixture.request();
    let mut key = fixture.enrollment.primary().clone();
    key.handle = other.enrollment.primary().handle.clone();
    let elsewhere = Enrollment::new("operator", vec![key]).unwrap();
    let pending = damage(pending, |record| {
        record["work"]["sign"]["enrollment"] = serde_json::to_value(&elsewhere).unwrap();
    })
    .unwrap();
    assert_eq!(
        workflow::prepare_sign(&pending, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Identity
    );
    assert_eq!(pending.stage(), Stage::Sign(SignStage::NotStarted));

    let refused = damage(fixture.request(), |record| {
        record["version"] = (SESSION_VERSION - 1).into();
    })
    .map(drop)
    .unwrap_err();
    assert_eq!(kind(&refused), (ErrorCode::Invalid, ErrorLayer::Session));
}

/// PM-067.
#[test]
#[trace("FR-004-AC-4", "FR-002-AC-2")]
fn locks_exclude_parallel_resume_and_nonce_acceptance() {
    let fixture = Fixture::new();
    let session = fixture.request();
    let id = session.record().session_id;
    for refused in [
        Session::open(&fixture.root, id).map(drop).unwrap_err(),
        SessionView::read(&fixture.root, id).map(drop).unwrap_err(),
    ] {
        assert_eq!(kind(&refused), (ErrorCode::Locked, ErrorLayer::Session));
    }
    drop(session);
    let reader = SessionView::read(&fixture.root, id).unwrap();
    assert_eq!(reader.record().kind(), OperationKind::Sign);
    SessionView::read(&fixture.root, id).unwrap();
    assert_eq!(
        Session::open(&fixture.root, id).map(drop).unwrap_err().code,
        ErrorCode::Locked
    );
}

/// PM-107.
#[test]
#[trace(
    "FR-008-AC-1",
    "FR-008-AC-2",
    "NFR-001-AC-1",
    "NFR-001-M-1",
    "NFR-001-M-2",
    "FR-005-AC-4"
)]
fn export_is_allowlisted_and_private_storage_has_restrictive_permissions() {
    let fixture = Fixture::new();
    let signed = fixture.signed();
    let poison = "DO_NOT_EXPORT_PRIVATE_HANDLE_OR_SERIAL";
    session::write_new(
        &signed.directory().join("unreviewed-attestation.bin"),
        poison.as_bytes(),
        ErrorLayer::Session,
    )
    .unwrap();
    let verifier = SelectedPolicy::built_in().unwrap();
    let id = signed.record().session_id;
    #[cfg(unix)]
    let (directory, signature) = (signed.directory().to_owned(), step_signature(&signed));
    drop(signed);
    let view = SessionView::read(&fixture.root, id).unwrap();
    let evidence = workflow::export(&view, &fixture.tool, &fixture.policy, &verifier).unwrap();
    let encoded = serde_json::to_string(&evidence).unwrap();
    assert!(!encoded.contains(poison));
    assert!(!encoded.contains("verify_stderr"));
    assert!(!encoded.contains("handle"));
    assert!(!encoded.contains(fixture.directory.path().to_str().unwrap()));
    assert_eq!(evidence.verification.grade(), Grade::Approved);
    assert!(!evidence.verification.accepted());
    assert_eq!(evidence.steps.len(), 1);
    assert_eq!(evidence.steps[0].operator_action, OperatorAction::Unknown);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(signature.parent().unwrap()), 0o700);
        for path in [
            directory.join("session.json"),
            signature.with_file_name("request.json"),
            signature.clone(),
        ] {
            assert_eq!(mode(&path), 0o600, "{}", path.display());
        }
        let insecure = fixture.directory.path().join("insecure");
        std::fs::create_dir(&insecure).unwrap();
        std::fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(session::private_dir(&insecure, ErrorLayer::Session).is_err());
        let mut pending = fixture.request();
        pending.write_attempt_request().unwrap();
        symlink(&signature, pending.signature_path()).unwrap();
        assert_eq!(
            workflow::reconcile(&mut pending, &fixture.tool, &fixture.policy)
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
    }
    let incomplete = fixture.request();
    let id = incomplete.record().session_id;
    drop(incomplete);
    let view = SessionView::read(&fixture.root, id).unwrap();
    assert_eq!(
        workflow::export(&view, &fixture.tool, &fixture.policy, &verifier)
            .unwrap_err()
            .code,
        ErrorCode::Interrupted
    );
}

/// PM-066: a signature already at the attempt's path is never overwritten.
#[cfg(unix)]
#[test]
#[trace("FR-004-AC-18")]
fn no_signing_command_follows_a_symlinked_signature_path() {
    let fixture = Fixture::new();
    let payload = fixture.directory.path().join("other.json");
    session::write_new(&payload, b"message", ErrorLayer::Session).unwrap();
    std::os::unix::fs::symlink(
        "/nonexistent/outside-signet",
        ix_signet::openssh::signature_path(&payload),
    )
    .unwrap();
    let refused = common::sign(
        &fixture.tool,
        &fixture.enrollment.primary().handle,
        &payload,
        "git",
    )
    .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Artifact);
}

/// A verified session takes no further attempt or publication.
#[test]
#[trace("FR-004-AC-7", "FR-012-AC-4")]
fn operations_a_state_does_not_offer_change_nothing() {
    let fixture = Fixture::new();
    let mut signed = fixture.signed();
    let before = std::fs::read(signed.directory().join("session.json")).unwrap();
    for refused in [
        workflow::prepare_sign(&signed, &fixture.tool, &fixture.policy)
            .map(drop)
            .unwrap_err(),
        workflow::retry(&mut signed).unwrap_err(),
        workflow::publish_enrollment(&mut signed, &fixture.tool, &fixture.policy)
            .map(drop)
            .unwrap_err(),
    ] {
        assert_eq!(
            kind(&refused),
            (ErrorCode::Interrupted, ErrorLayer::Session)
        );
    }
    assert_eq!(
        std::fs::read(signed.directory().join("session.json")).unwrap(),
        before
    );
}

/// PM-063.
#[test]
#[trace("FR-004-AC-8", "FR-004-AC-6", "FR-004-AC-9", "FR-004-AC-19")]
fn manifest_kind_identity_and_observed_artifacts_are_protected() {
    let fixture = Fixture::new();
    let changes: [fn(&mut Value); 5] = [
        |record| record["artifacts"] = serde_json::json!(["../outside.sig"]),
        |record| record["work"]["sign"]["stage"] = "published".into(),
        |record| record["work"]["sign"]["steps"] = serde_json::json!([]),
        |record| record["work"]["sign"]["request_digest"] = "sha256:wrong".into(),
        |record| record["unknown_field"] = true.into(),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let refused = damage(fixture.request(), change).map(drop).unwrap_err();
        assert_eq!(
            kind(&refused),
            (ErrorCode::Artifact, ErrorLayer::Session),
            "malformed record {index}"
        );
    }
    let mut signed = fixture.signed();
    std::fs::remove_file(step_signature(&signed)).unwrap();
    let reconciled = workflow::reconcile(&mut signed, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(
        reconciled.refusal.as_ref().map(kind),
        Some((ErrorCode::Artifact, ErrorLayer::Session))
    );

    // Another tool prepares no signature for this session.
    let mut pending = fixture.request();
    let wrong = ix_signet::openssh::OpenSsh::new(std::path::Path::new("/usr/bin/false")).unwrap();
    assert_eq!(
        workflow::prepare_sign(&pending, &wrong, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Identity
    );
    // Nor does a changed or symlinked enrolled public key.
    let public = fixture.enrollment.primary().public_key.clone();
    let original = std::fs::read(&public).unwrap();
    std::fs::write(&public, b"ssh-ed25519 changed").unwrap();
    assert_eq!(
        workflow::prepare_sign(&pending, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Identity
    );
    std::fs::write(&public, &original).unwrap();
    workflow::reconcile(&mut pending, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(pending.stage(), Stage::Sign(SignStage::NotStarted));
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = fixture.directory.path().join("outside-must-not-be-created");
        let lock = fixture.directory.path().join("dangling-lock");
        symlink(&outside, &lock).unwrap();
        assert_eq!(
            session::lock_file(&lock, ErrorLayer::Session)
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
        let checkpoint = fixture.directory.path().join("dangling-checkpoint");
        symlink(&outside, &checkpoint).unwrap();
        assert_eq!(
            session::atomic_write(&checkpoint, b"must not write", ErrorLayer::Session)
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
        assert!(!outside.exists());
    }
}

#[test]
#[trace("FR-005-AC-3")]
fn a_malformed_signer_policy_is_a_policy_refusal() {
    let fixture = Fixture::new();
    let path = fixture.policy.directory().join("enrollment.json");
    let original = std::fs::read(&path).unwrap();
    for field in ["version", "principal", "allowed_signers_digest", "extra"] {
        let mut malformed: Value = serde_json::from_slice(&original).unwrap();
        malformed[field] = match field {
            "version" => 1.into(),
            "principal" => "invalid principal".into(),
            "allowed_signers_digest" => "wrong digest".into(),
            _ => true.into(),
        };
        session::atomic_write(
            &path,
            &serde_json::to_vec(&malformed).unwrap(),
            ErrorLayer::Session,
        )
        .unwrap();
        let refused = fixture.policy.snapshot().map(drop).unwrap_err();
        assert_eq!(
            kind(&refused),
            (ErrorCode::Policy, ErrorLayer::Policy),
            "{field}"
        );
    }
}

/// PM-062: a session that does not own its request's claim never signs.
#[test]
#[trace("FR-004-AC-2", "FR-004-AC-12")]
fn a_session_without_its_claim_cannot_sign() {
    let fixture = Fixture::new();
    let orphan = fixture.request();
    let work = orphan.record().signing().unwrap();
    let claim = fixture.root.join(format!(
        "request-{}",
        work.request_digest.trim_start_matches("sha256:")
    ));
    assert_eq!(
        std::fs::read(&claim).unwrap(),
        orphan.record().session_id.to_string().as_bytes()
    );
    let before = std::fs::read(orphan.directory().join("session.json")).unwrap();
    for replacement in [None, Some(uuid::Uuid::new_v4().to_string())] {
        if claim.exists() {
            std::fs::remove_file(&claim).unwrap();
        }
        if let Some(other) = replacement {
            session::write_new(&claim, other.as_bytes(), ErrorLayer::Session).unwrap();
        }
        let refused = workflow::prepare_sign(&orphan, &fixture.tool, &fixture.policy).unwrap_err();
        assert_eq!(
            kind(&refused),
            (ErrorCode::Interrupted, ErrorLayer::Session)
        );
    }
    assert_eq!(
        std::fs::read(orphan.directory().join("session.json")).unwrap(),
        before
    );
}

#[test]
#[trace("FR-004-AC-11")]
fn a_verified_record_requires_its_observations_and_artifacts() {
    let fixture = Fixture::new();
    let unverified = damage(fixture.request(), |record| {
        record["work"]["sign"]["stage"] = "verified".into();
    });
    assert!(unverified.is_err());
    let changes: [fn(&mut Value); 3] = [
        |record| record["work"]["sign"]["steps"][0]["verified"] = Value::Null,
        |record| {
            record["work"]["sign"]["steps"][0]["verified"]["verification"]["principal_trusted"] =
                false.into()
        },
        |record| {
            record["work"]["sign"]["steps"][0]["verified"]["signature_digest"] =
                ix_signet::statement::digest(b"other").into()
        },
    ];
    for (index, change) in changes.into_iter().enumerate() {
        assert!(
            damage(fixture.signed(), change).is_err(),
            "incomplete verified record {index} opened"
        );
    }
    let signed = fixture.signed();
    std::fs::remove_file(step_signature(&signed)).unwrap();
    assert!(damage(signed, |_| {}).is_err());
}
