// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
use common::Fixture;
use ix_signet::{
    identity::LocalPolicy,
    openssh::{PromptMode, SignerMode},
    session::{self, OperationKind, OperatorAction, ReplayStore, Session, Stage},
    statement::Profile,
    workflow, ErrorCode,
};
use ix_trace_rs::trace;
use std::sync::{Arc, Barrier};
fn rewrite_checkpoint(session: Session, change: impl FnOnce(&mut session::SessionRecord)) -> Session {
    let id = session.record().session_id;
    let root = session.directory().parent().unwrap().to_owned();
    let path = session.directory().join("session.json");
    let mut record = session.record().clone();
    change(&mut record);
    drop(session);
    session::atomic_write(&path, &serde_json::to_vec(&record).unwrap()).unwrap();
    Session::open(&root, id).unwrap()
}
#[test]
#[trace("FR-004-AC-1", "FR-004-AC-2", "FR-004-AC-5")]
fn interrupted_create_never_retries_with_or_without_artifacts() {
    let fixture = Fixture::new();
    let mut session = workflow::begin_enrollment(
        &fixture.root,
        &fixture.tool,
        SignerMode::Software,
        "operator",
    )
    .unwrap();
    let session = rewrite_checkpoint(session, |r| r.stage = Stage::AwaitingHuman);
    let id = session.record().session_id;
    drop(session);
    let mut session = Session::open(&fixture.root, id).unwrap();
    workflow::resume(&mut session, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(session.record().stage, Stage::UnknownInteraction);
    assert!(!session.key_path().exists());
    assert_eq!(
        workflow::run_enrollment(&mut session, &fixture.tool, PromptMode::BatchFixture, None)
            .unwrap_err()
            .code,
        ErrorCode::Interrupted
    );
    drop(session);
    let mut existing = workflow::begin_enrollment(
        &fixture.root,
        &fixture.tool,
        SignerMode::Software,
        "operator",
    )
    .unwrap();
    let existing = rewrite_checkpoint(existing, |r| r.stage = Stage::AwaitingHuman);
    assert_eq!(
        fixture
            .tool
            .generate(
                SignerMode::Software,
                &existing.key_path(),
                PromptMode::BatchFixture
            )
            .unwrap(),
        Some(0)
    );
    let key_metadata = std::fs::metadata(existing.key_path()).unwrap();
    let id = existing.record().session_id;
    drop(existing);
    let mut existing = Session::open(&fixture.root, id).unwrap();
    workflow::resume(&mut existing, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(existing.record().stage, Stage::ReadyToPublish);
    assert_eq!(existing.record().operator_action, OperatorAction::Unknown);
    assert_eq!(
        std::fs::metadata(existing.key_path())
            .unwrap()
            .modified()
            .unwrap(),
        key_metadata.modified().unwrap()
    );
    assert!(existing.record().enrollment.is_some());
}
#[test]
#[trace("FR-004-AC-2", "FR-004-AC-3", "FR-004-AC-5", "FR-002-AC-3")]
fn interrupted_sign_reconciles_success_without_replay_or_ui_inference() {
    let fixture = Fixture::new();
    let mut session = fixture.request();
    let mut session = rewrite_checkpoint(session, |r| {r.stage = Stage::AwaitingHuman; r.operator_action = OperatorAction::CancelAttempted;});
    workflow::resume(&mut session, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(session.record().stage, Stage::UnknownInteraction);
    assert!(!session.signature_path().exists());
    assert_eq!(
        workflow::sign(
            &mut session,
            &fixture.tool,
            &fixture.policy,
            PromptMode::BatchFixture,
            OperatorAction::Unknown
        )
        .unwrap_err()
        .code,
        ErrorCode::Interrupted
    );
    let mut signed = fixture.request();
    let mut signed = rewrite_checkpoint(signed, |r| r.stage = Stage::AwaitingHuman);
    let request = signed.record().request.as_ref().unwrap();
    fixture
        .tool
        .sign(
            fixture.enrollment.mode,
            &fixture.enrollment.handle,
            &signed.payload_path(),
            request.statement.purpose.namespace(),
            PromptMode::BatchFixture,
        )
        .unwrap();
    workflow::resume(&mut signed, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(signed.record().stage, Stage::Verified);
    assert_eq!(signed.record().operator_action, OperatorAction::Unknown);
    let digest = signed.record().signature_digest.clone();
    workflow::resume(&mut signed, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(signed.record().signature_digest, digest);
    let response = workflow::response(&signed).unwrap();
    let replay = ReplayStore::new(&fixture.directory.path().join("replay")).unwrap();
    assert!(
        workflow::verify(
            &response,
            &fixture.tool,
            &fixture.policy,
            "local",
            150,
            &replay
        )
        .unwrap()
        .accepted
    );
    assert_eq!(
        workflow::verify(
            &response,
            &fixture.tool,
            &fixture.policy,
            "local",
            150,
            &replay
        )
        .unwrap_err()
        .code,
        ErrorCode::Replay
    );
}
#[test]
#[trace("FR-004-AC-3", "FR-004-AC-6", "FR-005-AC-3")]
fn artifact_identity_and_version_mismatches_refuse() {
    let fixture = Fixture::new();
    let mut signed = fixture.signed();
    session::atomic_write(&signed.payload_path(), b"{}").unwrap();
    assert_eq!(
        workflow::resume(&mut signed, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    let mut signed = fixture.signed();
    session::atomic_write(&signed.signature_path(), b"changed").unwrap();
    assert_eq!(
        workflow::resume(&mut signed, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    let mut pending = fixture.request();
    let other = Fixture::new();
    let mut pending = rewrite_checkpoint(pending, |r| r.enrollment.as_mut().unwrap().handle = other.enrollment.handle.clone());
    workflow::sign(
        &mut pending,
        &fixture.tool,
        &fixture.policy,
        PromptMode::BatchFixture,
        OperatorAction::Unknown,
    )
    .unwrap();
    assert_eq!(pending.record().stage, Stage::ObservedFailure);
    assert!(
        !pending
            .record()
            .verification
            .as_ref()
            .unwrap()
            .principal_trusted
    );
    let session = fixture.request();
    let id = session.record().session_id;
    let path = session.directory().join("session.json");
    let mut record = session.record().clone();
    record.version = 2;
    drop(session);
    session::atomic_write(&path, &serde_json::to_vec(&record).unwrap()).unwrap();
    assert!(Session::open(&fixture.root, id).is_err());
    let empty = LocalPolicy::new(&fixture.directory.path().join("missing-policy"));
    assert!(workflow::begin_request(
        &fixture.root,
        &fixture.tool,
        &empty,
        fixture.statement(),
        Profile::FullV1
    )
    .is_err());
}
#[test]
#[trace("FR-004-AC-4", "FR-002-AC-2")]
fn locks_exclude_parallel_resume_and_nonce_acceptance() {
    let fixture = Fixture::new();
    let session = fixture.request();
    let id = session.record().session_id;
    assert!(matches!(Session::open(&fixture.root,id),Err(error) if error.code==ErrorCode::Locked));
    drop(session);
    assert_eq!(
        Session::open(&fixture.root, id).unwrap().record().kind,
        OperationKind::Sign
    );
    let request = Arc::new(fixture.request().record().request.clone().unwrap());
    let barrier = Arc::new(Barrier::new(2));
    let directory = fixture.directory.path().join("replay");
    session::private_dir(&directory).unwrap();
    let outcomes = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..2 {
            let request = Arc::clone(&request);
            let barrier = Arc::clone(&barrier);
            let directory = directory.clone();
            handles.push(scope.spawn(move || {
                let store = ReplayStore::new(&directory).unwrap();
                barrier.wait();
                store.consume(&request, "local", 150)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes.iter().filter(|v| v.is_ok()).count(), 1);
    assert!(outcomes
        .iter()
        .filter_map(|v| v.as_ref().err())
        .all(|e| matches!(e.code, ErrorCode::Locked | ErrorCode::Replay)));
}
#[test]
#[trace("FR-008-AC-1", "FR-008-AC-2", "NFR-001-AC-1", "FR-005-AC-4")]
fn export_is_allowlisted_and_private_storage_has_restrictive_permissions() {
    let fixture = Fixture::new();
    let mut signed = fixture.signed();
    let poison = "DO_NOT_EXPORT_PRIVATE_HANDLE_OR_SERIAL";
    session::write_new(
        &signed.directory().join("unreviewed-attestation.bin"),
        poison.as_bytes(),
    )
    .unwrap();
    let evidence = workflow::export(&mut signed, &fixture.tool, &fixture.policy).unwrap();
    let encoded = serde_json::to_string(&evidence).unwrap();
    assert!(!encoded.contains(poison));
    assert!(!encoded.contains("verify_stderr"));
    assert!(!encoded.contains("handle"));
    assert!(!encoded.contains(fixture.directory.path().to_str().unwrap()));
    assert!(evidence.verification.signature_valid && evidence.verification.principal_trusted);
    assert!(!evidence.verification.accepted && !evidence.verification.trusted_display);
    assert_eq!(evidence.operator_action, OperatorAction::Unknown);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        assert_eq!(
            std::fs::metadata(signed.directory())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for name in ["session.json", "request.json", "request.json.sig", "lock"] {
            assert_eq!(
                std::fs::metadata(signed.directory().join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let insecure = fixture.directory.path().join("insecure");
        std::fs::create_dir(&insecure).unwrap();
        std::fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(session::private_dir(&insecure).is_err());
        let mut pending = fixture.request();
        symlink(signed.signature_path(), pending.signature_path()).unwrap();
        assert_eq!(
            workflow::resume(&mut pending, &fixture.tool, &fixture.policy)
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
    }
    let mut incomplete = fixture.request();
    assert_eq!(
        workflow::export(&mut incomplete, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Interrupted
    );
}

#[test]
#[trace("FR-004-AC-2", "FR-004-AC-6")]
fn duplicate_file_requests_cannot_create_a_second_signing_operation() {
    let fixture = Fixture::new();
    let statement = fixture.statement();
    let first = workflow::begin_request(
        &fixture.root,
        &fixture.tool,
        &fixture.policy,
        statement.clone(),
        Profile::FullV1,
    )
    .unwrap();
    assert!(
        matches!(workflow::begin_request(&fixture.root,&fixture.tool,&fixture.policy,statement,Profile::FullV1),Err(error) if error.code==ErrorCode::Interrupted)
    );
    assert!(!first.signature_path().exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let payload = first.directory().join("other.json");
        session::write_new(&payload, b"message").unwrap();
        symlink(
            "/nonexistent/outside-signet",
            ix_signet::openssh::signature_path(&payload),
        )
        .unwrap();
        assert_eq!(
            fixture
                .tool
                .sign(
                    SignerMode::Software,
                    &fixture.enrollment.handle,
                    &payload,
                    "git",
                    PromptMode::BatchFixture
                )
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
    }
}
