// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
use common::Fixture;
use ix_signet::enrollment::{Enrollment, EnrollmentPlan, KeyRequest};
use ix_signet::keys::KeyType;
use ix_signet::statement::{Statement, StatementFields};
use ix_signet::{
    identity::LocalPolicy,
    keys::SignerMode,
    openssh::PromptMode,
    session::{self, OperationKind, OperatorAction, ReplayStore, Session, Stage},
    statement::Profile,
    workflow, ErrorCode,
};
use ix_trace_rs::trace;
use std::sync::{Arc, Barrier};
fn rewrite_checkpoint(
    session: Session,
    change: impl FnOnce(&mut session::SessionRecord),
) -> Session {
    let (root, id) = store_checkpoint(session, change);
    Session::open(&root, id).unwrap()
}
fn store_checkpoint(
    session: Session,
    change: impl FnOnce(&mut session::SessionRecord),
) -> (std::path::PathBuf, uuid::Uuid) {
    let id = session.record().session_id;
    let root = session.directory().parent().unwrap().to_owned();
    let path = session.directory().join("session.json");
    let mut record = session.record().clone();
    change(&mut record);
    drop(session);
    session::atomic_write(
        &path,
        &serde_json::to_vec(&record).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    (root, id)
}
#[test]
#[trace("FR-004-AC-1", "FR-004-AC-2", "FR-004-AC-5")]
fn interrupted_create_never_retries_with_or_without_artifacts() {
    let fixture = Fixture::new();
    let session =
        workflow::begin_enrollment(&fixture.root, &fixture.tool, &plan("operator")).unwrap();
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
    let existing =
        workflow::begin_enrollment(&fixture.root, &fixture.tool, &plan("operator")).unwrap();
    let existing = rewrite_checkpoint(existing, |r| r.stage = Stage::AwaitingHuman);
    assert_eq!(
        fixture
            .tool
            .generate(
                SignerMode::Software,
                KeyType::Ed25519,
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
    let session = fixture.request();
    let mut session = rewrite_checkpoint(session, |r| {
        r.stage = Stage::AwaitingHuman;
        r.operator_action = OperatorAction::CancelAttempted;
    });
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
    let signed = fixture.request();
    let mut signed = rewrite_checkpoint(signed, |r| r.stage = Stage::AwaitingHuman);
    let request = signed.record().request.as_ref().unwrap();
    fixture
        .tool
        .sign(
            fixture.enrollment.primary().public.mode,
            &fixture.enrollment.primary().handle,
            &signed.payload_path(),
            request.statement().fields().purpose.namespace(),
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
    session::atomic_write(
        &signed.payload_path(),
        b"{}",
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    assert_eq!(
        workflow::resume(&mut signed, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    let mut signed = fixture.signed();
    session::atomic_write(
        &signed.signature_path(),
        b"changed",
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    assert_eq!(
        workflow::resume(&mut signed, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    let pending = fixture.request();
    let other = Fixture::new();
    let mut pending = rewrite_checkpoint(pending, |r| {
        // The same record, naming another installation's private handle.
        r.enrollment = Some(with_handle(
            r.enrollment.as_ref().unwrap(),
            other.enrollment.primary().handle.clone(),
        ))
    });
    assert_eq!(
        workflow::sign(
            &mut pending,
            &fixture.tool,
            &fixture.policy,
            PromptMode::BatchFixture,
            OperatorAction::Unknown,
        )
        .unwrap_err()
        .code,
        ErrorCode::Identity
    );
    assert_eq!(pending.record().stage, Stage::NotStarted);
    assert!(!pending.signature_path().exists());
    let session = fixture.request();
    let id = session.record().session_id;
    let path = session.directory().join("session.json");
    let mut record = session.record().clone();
    record.version = 1;
    drop(session);
    session::atomic_write(
        &path,
        &serde_json::to_vec(&record).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    assert!(Session::open(&fixture.root, id).is_err());
    let empty = LocalPolicy::new(&fixture.directory.path().join("missing-policy"));
    assert!(matches!(workflow::begin_request(
        &fixture.root,
        &fixture.tool,
        &empty,
        fixture.statement(),
        Profile::FullV2
    ),Err(error) if error.code==ErrorCode::Policy));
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
    session::private_dir(&directory, ix_signet::ErrorLayer::Session).unwrap();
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
    let mut signed = fixture.signed();
    let poison = "DO_NOT_EXPORT_PRIVATE_HANDLE_OR_SERIAL";
    session::write_new(
        &signed.directory().join("unreviewed-attestation.bin"),
        poison.as_bytes(),
        ix_signet::ErrorLayer::Session,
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
        assert!(session::private_dir(&insecure, ix_signet::ErrorLayer::Session).is_err());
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
        Profile::FullV2,
    )
    .unwrap();
    assert!(
        matches!(workflow::begin_request(&fixture.root,&fixture.tool,&fixture.policy,statement,Profile::FullV2),Err(error) if error.code==ErrorCode::Interrupted)
    );
    assert!(!first.signature_path().exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let payload = first.directory().join("other.json");
        session::write_new(&payload, b"message", ix_signet::ErrorLayer::Session).unwrap();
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
                    &fixture.enrollment.primary().handle,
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

#[test]
#[trace("FR-004-AC-7", "FR-004-AC-9", "FR-005-AC-5", "FR-004-AC-10")]
fn transition_table_refuses_every_undeclared_kind_state_event_combination() {
    use session::{next_stage, Transition};
    use OperationKind::{Enroll, Sign};
    use Stage::*;
    use Transition::*;
    let mut allowed = Vec::new();
    for kind in [Enroll, Sign] {
        allowed.extend([
            (kind, NotStarted, Begin, AwaitingHuman),
            (kind, AwaitingHuman, ChildSuccess, ObservedSuccess),
            (kind, AwaitingHuman, ChildFailure, ObservedFailure),
            (kind, AwaitingHuman, Interrupted, UnknownInteraction),
        ]);
    }
    allowed.extend([
        (Enroll, NotStarted, IdentityAbsent, NotStarted),
        (Sign, NotStarted, SignatureAbsent, NotStarted),
        (Enroll, ReadyToPublish, BeginPublish, Publishing),
        (Enroll, Publishing, PublishIncomplete, Publishing),
        (Enroll, Publishing, PublishComplete, Published),
        (Enroll, Published, RevalidatePublished, Published),
        (Enroll, ReadyToPublish, IdentityObserved, ReadyToPublish),
        (Sign, Verified, SignatureVerified, Verified),
        (Sign, Verified, SignatureRejected, ObservedFailure),
    ]);
    for from in [
        AwaitingHuman,
        ObservedSuccess,
        ObservedFailure,
        UnknownInteraction,
    ] {
        allowed.extend([
            (Enroll, from, IdentityAbsent, UnknownInteraction),
            (Enroll, from, IdentityObserved, ReadyToPublish),
            (Sign, from, SignatureAbsent, UnknownInteraction),
            (Sign, from, SignatureVerified, Verified),
            (Sign, from, SignatureRejected, ObservedFailure),
        ]);
    }
    for kind in [Enroll, Sign] {
        for from in [
            NotStarted,
            AwaitingHuman,
            ObservedSuccess,
            ObservedFailure,
            UnknownInteraction,
            ReadyToPublish,
            Publishing,
            Published,
            Verified,
        ] {
            for event in [
                Begin,
                ChildSuccess,
                ChildFailure,
                Interrupted,
                IdentityAbsent,
                IdentityObserved,
                SignatureAbsent,
                SignatureVerified,
                SignatureRejected,
                BeginPublish,
                PublishIncomplete,
                PublishComplete,
                RevalidatePublished,
            ] {
                let expected = allowed
                    .iter()
                    .find(|(k, s, e, _)| (*k, *s, *e) == (kind, from, event))
                    .map(|(_, _, _, to)| *to);
                match expected {
                    Some(to) => assert_eq!(
                        next_stage(kind, from, event).unwrap(),
                        to,
                        "{kind:?} {from:?} {event:?}"
                    ),
                    None => assert_eq!(
                        next_stage(kind, from, event).unwrap_err().code,
                        ErrorCode::Interrupted,
                        "{kind:?} {from:?} {event:?}"
                    ),
                }
            }
        }
    }
    let fixture = Fixture::new();
    let mut signed = fixture.signed();
    let before = serde_json::to_vec(signed.record()).unwrap();
    assert_eq!(
        workflow::sign(
            &mut signed,
            &fixture.tool,
            &fixture.policy,
            PromptMode::BatchFixture,
            OperatorAction::Confirmed
        )
        .unwrap_err()
        .code,
        ErrorCode::Interrupted
    );
    assert_eq!(serde_json::to_vec(signed.record()).unwrap(), before);
    assert_eq!(
        workflow::publish_enrollment(&mut signed, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Invalid
    );
    assert_eq!(serde_json::to_vec(signed.record()).unwrap(), before);
}

#[test]
#[trace("FR-004-AC-8", "FR-004-AC-6", "FR-004-AC-9")]
fn manifest_kind_identity_tool_and_observed_artifacts_are_protected() {
    let fixture = Fixture::new();
    for change in [0, 1, 2, 3, 4] {
        let pending = fixture.request();
        let id = pending.record().session_id;
        let path = pending.directory().join("session.json");
        let mut record = pending.record().clone();
        match change {
            0 => record.artifacts.signature = Some("../outside.sig".into()),
            1 => record.stage = Stage::Published,
            2 => record.enrollment = None,
            3 => record.request_digest = Some("sha256:wrong".into()),
            4 => record.kind = OperationKind::Enroll,
            _ => unreachable!(),
        }
        drop(pending);
        session::atomic_write(
            &path,
            &serde_json::to_vec(&record).unwrap(),
            ix_signet::ErrorLayer::Session,
        )
        .unwrap();
        assert!(
            Session::open(&fixture.root, id).is_err(),
            "malformed checkpoint {change} accepted"
        );
    }
    let mut signed = fixture.signed();
    std::fs::remove_file(signed.signature_path()).unwrap();
    assert_eq!(
        workflow::resume(&mut signed, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    let mut pending = fixture.request();
    let wrong = ix_signet::openssh::OpenSsh::new(std::path::Path::new("/usr/bin/false")).unwrap();
    assert_eq!(
        workflow::resume(&mut pending, &wrong, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Identity
    );
    let public = fixture.enrollment.primary().public_key.clone();
    let original = std::fs::read(&public).unwrap();
    let mut changed = original.clone();
    changed.extend_from_slice(b" ");
    session::atomic_write(&public, &changed, ix_signet::ErrorLayer::Session).unwrap();
    assert_eq!(
        workflow::resume(&mut pending, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    session::atomic_write(&public, &original, ix_signet::ErrorLayer::Session).unwrap();
    workflow::resume(&mut pending, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(pending.record().stage, Stage::NotStarted);
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let backup = fixture.directory.path().join("public-backup");
        std::fs::rename(&public, &backup).unwrap();
        symlink(&backup, &public).unwrap();
        assert_eq!(
            workflow::resume(&mut pending, &fixture.tool, &fixture.policy)
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
        std::fs::remove_file(&public).unwrap();
        std::fs::rename(&backup, &public).unwrap();
        let outside = fixture.directory.path().join("outside-must-not-be-created");
        let lock = fixture.directory.path().join("dangling-lock");
        symlink(&outside, &lock).unwrap();
        assert_eq!(
            session::lock_file(&lock, ix_signet::ErrorLayer::Session)
                .unwrap_err()
                .code,
            ErrorCode::Artifact
        );
        let checkpoint = fixture.directory.path().join("dangling-checkpoint");
        symlink(&outside, &checkpoint).unwrap();
        assert_eq!(
            session::atomic_write(
                &checkpoint,
                b"must not write",
                ix_signet::ErrorLayer::Session
            )
            .unwrap_err()
            .code,
            ErrorCode::Artifact
        );
        assert!(!outside.exists());
    }
}

#[test]
#[trace("FR-004-AC-10", "FR-005-AC-5", "FR-004-AC-5")]
fn interrupted_publication_reconciles_exact_intent_without_implicit_writes() {
    let fixture = Fixture::new();
    let mut enrollment =
        workflow::begin_enrollment(&fixture.root, &fixture.tool, &plan("second")).unwrap();
    workflow::run_enrollment(
        &mut enrollment,
        &fixture.tool,
        PromptMode::BatchFixture,
        None,
    )
    .unwrap();
    assert_eq!(enrollment.record().stage, Stage::ReadyToPublish);
    let selected_dir = fixture.directory.path().join("selected-policy");
    let selected = LocalPolicy::new(&selected_dir);
    workflow::publish_enrollment(&mut enrollment, &fixture.tool, &selected).unwrap();
    assert_eq!(enrollment.record().stage, Stage::Published);
    let expected_metadata = std::fs::read(selected_dir.join("enrollment.json")).unwrap();
    std::fs::remove_file(selected_dir.join("enrollment.json")).unwrap();
    let mut interrupted = rewrite_checkpoint(enrollment, |r| {
        r.stage = Stage::Publishing;
    });
    workflow::resume(&mut interrupted, &fixture.tool, &selected).unwrap();
    assert_eq!(interrupted.record().stage, Stage::Publishing);
    assert!(!selected_dir.join("enrollment.json").exists());
    let wrong_dir = fixture.directory.path().join("different-policy");
    session::private_dir(&wrong_dir, ix_signet::ErrorLayer::Session).unwrap();
    assert_eq!(
        workflow::publish_enrollment(
            &mut interrupted,
            &fixture.tool,
            &LocalPolicy::new(&wrong_dir)
        )
        .unwrap_err()
        .code,
        ErrorCode::Identity
    );
    assert!(!wrong_dir.join("allowed-signers").exists());
    workflow::publish_enrollment(&mut interrupted, &fixture.tool, &selected).unwrap();
    assert_eq!(interrupted.record().stage, Stage::Published);
    assert_eq!(
        std::fs::read(selected_dir.join("enrollment.json")).unwrap(),
        expected_metadata
    );
    assert_eq!(
        interrupted.record().operator_action,
        OperatorAction::Unknown
    );
    let mut complete = rewrite_checkpoint(interrupted, |r| {
        r.stage = Stage::Publishing;
    });
    workflow::resume(&mut complete, &fixture.tool, &selected).unwrap();
    assert_eq!(complete.record().stage, Stage::Published);
    session::atomic_write(
        &selected_dir.join("allowed-signers"),
        b"wrong bytes",
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    assert_eq!(
        workflow::resume(&mut complete, &fixture.tool, &selected)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    assert_eq!(
        std::fs::read(selected_dir.join("allowed-signers")).unwrap(),
        b"wrong bytes"
    );
}

#[test]
#[trace("FR-002-AC-4")]
fn replay_pruning_never_allows_clock_rollback_or_live_nonce_eviction() {
    let fixture = Fixture::new();
    let directory = fixture.directory.path().join("high-water");
    let store = ReplayStore::new(&directory).unwrap();
    let first = fixture.request().record().request.clone().unwrap();
    store.consume(&first, "local", 150).unwrap();
    let later = windowed(&fixture, 200, 400);
    let later = ix_signet::statement::Request::new(later, Profile::FullV2).unwrap();
    store.consume(&later, "local", 250).unwrap();
    assert_eq!(
        store.consume(&first, "local", 150).unwrap_err().code,
        ErrorCode::Policy
    );
    let path = directory.join("nonces.json");
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(persisted["high_water"], 250);
    assert_eq!(persisted["entries"].as_array().unwrap().len(), 1);
    let mut malformed = persisted.clone();
    malformed["version"] = 2.into();
    session::atomic_write(
        &path,
        &serde_json::to_vec(&malformed).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    assert_eq!(
        store.consume(&later, "local", 250).unwrap_err().code,
        ErrorCode::Invalid
    );
    let entries = (0..8192).map(|i| serde_json::json!({"key":ix_signet::statement::digest(i.to_string().as_bytes()),"expires_at":400})).collect::<Vec<_>>();
    let full = serde_json::json!({"version":1,"high_water":250,"entries":entries});
    session::atomic_write(
        &path,
        &serde_json::to_vec(&full).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    let next = windowed(&fixture, 200, 400);
    let next = ix_signet::statement::Request::new(next, Profile::FullV2).unwrap();
    assert_eq!(
        store.consume(&next, "local", 250).unwrap_err().code,
        ErrorCode::Oversized
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        serde_json::to_vec(&full).unwrap()
    );
}

#[test]
#[trace("FR-005-AC-3", "FR-004-AC-8")]
fn malformed_policy_and_changed_tool_version_refuse_before_an_attempt() {
    use ix_signet::identity::IdentityPolicy;
    let fixture = Fixture::new();
    let path = fixture.policy.directory().join("enrollment.json");
    let original = std::fs::read(&path).unwrap();
    for field in ["version", "principal", "allowed_signers_digest", "extra"] {
        let mut malformed: serde_json::Value = serde_json::from_slice(&original).unwrap();
        malformed[field] = match field {
            "version" => 1.into(),
            "principal" => "invalid principal".into(),
            "allowed_signers_digest" => "wrong digest".into(),
            "extra" => true.into(),
            _ => unreachable!(),
        };
        session::atomic_write(
            &path,
            &serde_json::to_vec(&malformed).unwrap(),
            ix_signet::ErrorLayer::Session,
        )
        .unwrap();
        assert!(
            matches!(fixture.policy.snapshot(),Err(error) if error.code==ErrorCode::Policy),
            "malformed trust field {field} was not a policy refusal"
        );
    }
    session::atomic_write(&path, &original, ix_signet::ErrorLayer::Session).unwrap();
    let pending = fixture.request();
    let mut altered = rewrite_checkpoint(pending, |r| {
        r.provenance.version = "different tool version".into()
    });
    assert_eq!(
        workflow::resume(&mut altered, &fixture.tool, &fixture.policy)
            .unwrap_err()
            .code,
        ErrorCode::Identity
    );
    assert_eq!(altered.record().stage, Stage::NotStarted);
    assert!(!altered.signature_path().exists());
}

#[test]
#[trace("FR-004-AC-2", "FR-004-AC-12")]
fn a_preclaim_orphan_cannot_sign_after_another_session_claims_the_request() {
    let fixture = Fixture::new();
    let mut orphan = fixture.request();
    let request = orphan.record().request.clone().unwrap();
    let claim = fixture.root.join(format!(
        "request-{}",
        orphan
            .record()
            .request_digest
            .as_ref()
            .unwrap()
            .trim_start_matches("sha256:")
    ));
    assert_eq!(
        std::fs::read(&claim).unwrap(),
        orphan.record().session_id.to_string().as_bytes()
    );
    std::fs::remove_file(&claim).unwrap();
    let checkpoint = std::fs::read(orphan.directory().join("session.json")).unwrap();
    assert_eq!(
        workflow::sign(
            &mut orphan,
            &fixture.tool,
            &fixture.policy,
            PromptMode::BatchFixture,
            OperatorAction::Unknown
        )
        .unwrap_err()
        .code,
        ErrorCode::Interrupted
    );
    let mut owner = workflow::begin_request(
        &fixture.root,
        &fixture.tool,
        &fixture.policy,
        request.statement().clone(),
        request.binding().profile,
    )
    .unwrap();
    assert_ne!(orphan.record().session_id, owner.record().session_id);
    assert_eq!(
        workflow::sign(
            &mut orphan,
            &fixture.tool,
            &fixture.policy,
            PromptMode::BatchFixture,
            OperatorAction::Unknown
        )
        .unwrap_err()
        .code,
        ErrorCode::Interrupted
    );
    assert_eq!(
        std::fs::read(orphan.directory().join("session.json")).unwrap(),
        checkpoint
    );
    assert!(!orphan.signature_path().exists());
    workflow::sign(
        &mut owner,
        &fixture.tool,
        &fixture.policy,
        PromptMode::BatchFixture,
        OperatorAction::Unknown,
    )
    .unwrap();
    assert_eq!(owner.record().stage, Stage::Verified);
    assert_eq!(owner.record().request.as_ref(), Some(&request));
    let reserved =
        ix_signet::statement::Request::new(fixture.statement(), Profile::FullV2).unwrap();
    let digest = ix_signet::statement::digest(&reserved.signing_bytes().unwrap());
    let reserved_id = uuid::Uuid::new_v4();
    session::write_new(
        &fixture
            .root
            .join(format!("request-{}", digest.trim_start_matches("sha256:"))),
        reserved_id.to_string().as_bytes(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    assert!(
        matches!(workflow::begin_request(&fixture.root,&fixture.tool,&fixture.policy,reserved.statement().clone(),Profile::FullV2),Err(error) if error.code==ErrorCode::Interrupted)
    );
    assert!(!fixture.root.join(reserved_id.to_string()).exists());
}

#[test]
#[trace("FR-004-AC-11")]
fn completed_checkpoint_shapes_require_observations_bindings_and_existing_artifacts() {
    let fixture = Fixture::new();
    for missing in 0..5 {
        let selected = if missing == 0 {
            fixture.request()
        } else {
            fixture.signed()
        };
        if missing == 4 {
            std::fs::remove_file(selected.signature_path()).unwrap();
        }
        let (root, id) = store_checkpoint(selected, |r| {
            r.stage = Stage::Verified;
            match missing {
                0 => {}
                1 => r.signature_digest = None,
                2 => r.verification = None,
                3 => r.verification.as_mut().unwrap().principal_trusted = false,
                4 => {}
                _ => unreachable!(),
            }
        });
        assert!(
            Session::open(&root, id).is_err(),
            "incomplete verified shape {missing} opened"
        );
    }
    for missing in 0..3 {
        let mut selected =
            workflow::begin_enrollment(&fixture.root, &fixture.tool, &plan("shape")).unwrap();
        workflow::run_enrollment(&mut selected, &fixture.tool, PromptMode::BatchFixture, None)
            .unwrap();
        let target = fixture
            .directory
            .path()
            .join(format!("published-shape-{missing}"));
        workflow::publish_enrollment(&mut selected, &fixture.tool, &LocalPolicy::new(&target))
            .unwrap();
        let (root, id) = store_checkpoint(selected, |r| match missing {
            0 => r.publication.as_mut().unwrap().allowed_signers_digest = digest_of(b"other"),
            1 => r.public_key_digest = None,
            2 => {}
            _ => unreachable!(),
        });
        if missing == 2 {
            std::fs::remove_file(target.join("allowed-signers")).unwrap();
        }
        assert!(
            Session::open(&root, id).is_err(),
            "incomplete published shape {missing} opened"
        );
    }
}

#[test]
#[trace("FR-004-AC-8", "FR-004-AC-10")]
fn direct_publication_refuses_tool_path_or_version_drift_before_mutation() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture
            .tool
            .fingerprint(&fixture.enrollment.primary().public_key)
            .unwrap(),
        fixture.fingerprint()
    );
    for changed_version in [false, true] {
        let mut selected =
            workflow::begin_enrollment(&fixture.root, &fixture.tool, &plan("publish")).unwrap();
        workflow::run_enrollment(&mut selected, &fixture.tool, PromptMode::BatchFixture, None)
            .unwrap();
        selected = rewrite_checkpoint(selected, |r| {
            if changed_version {
                r.provenance.version = "different selected version".into()
            } else {
                r.provenance.keygen = fixture.directory.path().join("previous-selected-keygen");
            }
        });
        let before = std::fs::read(selected.directory().join("session.json")).unwrap();
        let memory_before = serde_json::to_vec(selected.record()).unwrap();
        let target = fixture
            .directory
            .path()
            .join(format!("must-not-publish-{changed_version}"));
        assert_eq!(
            workflow::publish_enrollment(&mut selected, &fixture.tool, &LocalPolicy::new(&target))
                .unwrap_err()
                .code,
            ErrorCode::Identity
        );
        assert_eq!(
            std::fs::read(selected.directory().join("session.json")).unwrap(),
            before
        );
        assert_eq!(
            serde_json::to_vec(selected.record()).unwrap(),
            memory_before
        );
        assert!(!target.exists());
    }
}

fn plan(principal: &str) -> EnrollmentPlan {
    EnrollmentPlan::admit(principal, [KeyRequest::primary(SignerMode::Software)]).unwrap()
}
fn with_handle(enrollment: &Enrollment, handle: std::path::PathBuf) -> Enrollment {
    let mut key = enrollment.primary().clone();
    key.handle = handle;
    Enrollment::new(enrollment.principal(), vec![key]).unwrap()
}
fn digest_of(bytes: &[u8]) -> String {
    ix_signet::statement::digest(bytes)
}
fn windowed(fixture: &Fixture, issued_at: u64, expires_at: u64) -> Statement {
    Statement::try_from(StatementFields {
        issued_at,
        expires_at: Some(expires_at),
        ..fixture.fields()
    })
    .unwrap()
}
