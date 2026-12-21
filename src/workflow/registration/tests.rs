// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::{fs, os::unix::fs::symlink};

use base64::{engine::general_purpose::STANDARD, Engine};
use ix_trace_rs::trace;

use super::*;
use crate::{
    keys::KeyType,
    registration::{ScopeBinding, WorkerPhase},
    session::{fault, private_dir, Provenance},
};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    tool: OpenSsh,
    session: Registration,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("nested/home");
    Dir::provision(&home, SESSION).unwrap();
    let home = home.canonicalize().unwrap();
    let parent = Dir::open(&home, SESSION)
        .unwrap()
        .unwrap()
        .create_child(ROOT)
        .unwrap();
    let id = Uuid::new_v4();
    let directory = parent.create_child(&session_name(id)).unwrap();
    directory.lock().unwrap();
    // Tests only exercise storage and transitions, never invoke this executable.
    let tool = OpenSsh::new(&std::env::current_exe().unwrap()).unwrap();
    let record = Record {
        version: VERSION,
        profile: Profile::IntegratedRegistration,
        id,
        principal: "fixture-user".into(),
        destination: home.join("policy"),
        tool: Provenance {
            keygen: tool.path().to_owned(),
            version: "fixture".into(),
            provider: None,
            signet_revision: "fixture".into(),
        },
        worker: "qualified-fixture".into(),
        native: None,
        steps: vec![Step {
            choice: KeyRequest {
                key_type: Some(KeyType::Ed25519),
                ..KeyRequest::primary(SignerMode::Software)
            },
            attempt: None,
            observed: None,
        }],
        publication: None,
        archived: false,
    };
    let bytes = encode(&record).unwrap();
    directory.atomic_file(RECORD, &bytes, false).unwrap();
    let path = home.join(ROOT).join(session_name(id));
    Fixture {
        _temp: temp,
        home,
        tool,
        session: Registration {
            directory,
            path,
            record,
            checkpoint_digest: digest(&bytes),
            usable: true,
        },
    }
}

fn arm(session: &mut Registration, sealed: bool) -> KeyChoice {
    let scope = Uuid::new_v4();
    let name = format!("scope-{scope}");
    session.directory.atomic_file(&name, &[], false).unwrap();
    let lease = session.directory.file(&name).unwrap().unwrap();
    let mut next = session.record.clone();
    next.steps[0].attempt = Some(Attempt {
        id: Uuid::new_v4(),
        scope,
        lease: session.directory.file_identity(&lease).unwrap(),
        bindings: if sealed {
            [WorkerPhase::Generation, WorkerPhase::Verification]
                .into_iter()
                .map(|phase| ScopeBinding {
                    scope,
                    phase,
                    process_group: i32::MAX.cast_unsigned(),
                    birth: None,
                })
                .collect()
        } else {
            Vec::new()
        },
        stopped: sealed,
        failure: None,
        allowed_namespaces_digest: Some(current_namespaces_digest()),
    });
    session.save(next).unwrap();
    *session.record.plan().unwrap().keys().primary()
}

fn seal(session: &Registration, choice: KeyChoice) -> (Seal, Vec<u8>) {
    let attempt = session.record.steps[0].attempt.as_ref().unwrap();
    let mut public = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    public.extend([42; 32]);
    let public = format!("ssh-ed25519 {}\n", STANDARD.encode(public)).into_bytes();
    (
        Seal {
            session: session.record.id,
            operation: attempt.id,
            scope: attempt.scope,
            worker: session.record.worker.clone(),
            private_digest: digest(b"encrypted fixture"),
            public_digest: digest(&public),
            public: public_facts(&session.record.principal, choice, &public).unwrap(),
        },
        public,
    )
}

fn remove_namespace_binding(session: &mut Registration) {
    let mut document = serde_json::to_value(&session.record).unwrap();
    document["steps"][0]["attempt"]
        .as_object_mut()
        .unwrap()
        .remove("allowed_namespaces_digest");
    session
        .save(serde_json::from_value(document).unwrap())
        .unwrap();
}

#[test]
#[trace("FR-004-AC-27", "FR-004-AC-28")]
fn isolated_scope_blocks_archive_until_positive_absence() {
    let mut fixture = fixture();
    let id = fixture.session.record.id;
    arm(&mut fixture.session, false);
    let attempt = fixture.session.record.steps[0].attempt.as_ref().unwrap();
    let held = fixture.session.scope_file(attempt).unwrap();
    held.try_lock().unwrap();
    assert_eq!(fixture.session.summary().unwrap().phase, Phase::Stopping);
    assert_eq!(
        fixture.session.archive().unwrap_err().code,
        ErrorCode::Interrupted
    );
    assert_eq!(
        fixture.session.reconcile(&fixture.tool).unwrap_err().code,
        ErrorCode::Interrupted
    );
    assert!(crate::session::archive(&fixture.home.join(ROOT), id).is_err());
    let relative = crate::workflow::session_root(&fixture.home, &fixture.home.join("policy"));
    assert!(crate::session::session_ids(&relative).unwrap().is_empty());

    drop(held);
    assert_eq!(
        fixture.session.reconcile(&fixture.tool).unwrap_err().code,
        ErrorCode::Artifact
    );
    assert_eq!(fixture.session.summary().unwrap().phase, Phase::Recovery);
    fixture.session.archive().unwrap();
    drop(fixture.session);
    assert!(list(&fixture.home).unwrap().is_empty());
    assert_eq!(
        Registration::open(&fixture.home, id)
            .unwrap()
            .summary()
            .unwrap()
            .phase,
        Phase::Archived
    );
}

#[test]
#[trace("FR-004-AC-27")]
fn discovery_does_not_require_private_integrated_storage_until_it_exists() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(list(temp.path()).unwrap().is_empty());
    private_dir(&temp.path().join(ROOT), SESSION).unwrap();
    assert_eq!(list(temp.path()).unwrap_err().code, ErrorCode::Artifact);
}

#[test]
#[trace("FR-004-AC-29")]
fn recovery_joins_only_complete_unmodified_seals_to_attempts() {
    let mut fixture = fixture();
    let choice = arm(&mut fixture.session, true);
    let (seal, public) = seal(&fixture.session, choice);
    let id = fixture.session.record.id;
    fixture
        .session
        .commit_seal(choice, &seal, b"encrypted fixture", &public)
        .unwrap();
    assert_eq!(fixture.session.summary().unwrap().phase, Phase::Recovery);
    drop(fixture.session);
    let mut session = Registration::open(&fixture.home, id).unwrap();
    session.reconcile(&fixture.tool).unwrap();
    assert_eq!(session.summary().unwrap().phase, Phase::ReadyToPublish);
    let directory = session.directory.child("primary").unwrap().unwrap();
    let private = session.path.join("primary/key");
    fs::rename(&private, session.path.join("primary/original")).unwrap();
    symlink("original", &private).unwrap();
    assert_eq!(session.summary().unwrap().phase, Phase::Recovery);
    fs::remove_file(private).unwrap();
    directory.new_file(KEY, b"altered fixture").unwrap();
    assert_eq!(
        session.reconcile(&fixture.tool).unwrap_err().code,
        ErrorCode::Artifact
    );
}

#[test]
#[trace("FR-015-AC-6", "FR-004-AC-29")]
fn registration_resumes_a_legacy_seal_without_expanding_its_authority() {
    let mut fixture = fixture();
    let choice = arm(&mut fixture.session, true);
    let (mut seal, public) = seal(&fixture.session, choice);
    let current = seal.public.allowed_signers_line.clone();
    let legacy = current.replace(",signet.release.v2,signet.package.v2", "");
    assert_ne!(legacy, current);
    seal.public.allowed_signers_line.clone_from(&legacy);
    remove_namespace_binding(&mut fixture.session);
    let id = fixture.session.record.id;
    fixture
        .session
        .commit_seal(choice, &seal, b"encrypted fixture", &public)
        .unwrap();
    let mut next = fixture.session.record.clone();
    next.steps[0].observed = Some(Observed::Generated {
        seal_digest: digest(&encode(&seal).unwrap()),
    });
    fixture.session.save(next).unwrap();
    drop(fixture.session);

    let mut session = Registration::open(&fixture.home, id).unwrap();
    session.reconcile(&fixture.tool).unwrap();
    assert_eq!(session.summary().unwrap().phase, Phase::ReadyToPublish);
    assert_eq!(
        session
            .enrollment()
            .unwrap()
            .primary()
            .public
            .allowed_signers_line,
        legacy
    );

    seal.public.allowed_signers_line = current;
    session
        .directory
        .child(role_name(choice.role()))
        .unwrap()
        .unwrap()
        .atomic_file(SEAL, &encode(&seal).unwrap(), true)
        .unwrap();
    assert!(matches!(session.enrollment(), Err(error) if error.code == ErrorCode::Artifact));
}

#[test]
#[trace("FR-004-AC-29", "FR-015-AC-6")]
fn registration_refuses_unbound_or_changed_namespace_authority_during_recovery() {
    for (unbound, legacy_seal) in [(true, false), (true, true), (false, true)] {
        let mut fixture = fixture();
        let choice = arm(&mut fixture.session, true);
        let (mut seal, public) = seal(&fixture.session, choice);
        if unbound {
            remove_namespace_binding(&mut fixture.session);
        }
        if legacy_seal {
            seal.public.allowed_signers_line = seal
                .public
                .allowed_signers_line
                .replace(",signet.release.v2,signet.package.v2", "");
        }
        let id = fixture.session.record.id;
        fixture
            .session
            .commit_seal(choice, &seal, b"encrypted fixture", &public)
            .unwrap();
        drop(fixture.session);

        let mut session = Registration::open(&fixture.home, id).unwrap();
        assert_eq!(
            session.reconcile(&fixture.tool).unwrap_err().code,
            ErrorCode::Artifact
        );
        assert!(session.record.steps[0].observed.is_none());
        assert_eq!(session.summary().unwrap().phase, Phase::Recovery);
    }
}

#[test]
#[trace("FR-004-AC-29")]
fn every_interrupted_role_write_preserves_the_single_commit_point() {
    for failure in 0..=8 {
        let mut fixture = fixture();
        let choice = arm(&mut fixture.session, true);
        let (seal, public) = seal(&fixture.session, choice);
        fault::fail_from(failure);
        let result = fixture
            .session
            .commit_seal(choice, &seal, b"encrypted fixture", &public);
        fault::clear();
        let observed = fixture.session.sealed_key(0, choice).unwrap();
        if result.is_ok() {
            assert!(observed.is_some());
        }
        if failure < 7 {
            assert!(result.is_err());
            assert!(
                observed.is_none(),
                "write boundary {failure} exposed an incomplete role"
            );
        }
    }
}

#[test]
#[trace("FR-004-AC-30", "FR-015-AC-6")]
fn partial_publication_is_observed_and_continued_without_replacement() {
    let mut fixture = fixture();
    let choice = arm(&mut fixture.session, true);
    let (seal, public) = seal(&fixture.session, choice);
    fixture
        .session
        .commit_seal(choice, &seal, b"encrypted fixture", &public)
        .unwrap();
    fixture.session.reconcile(&fixture.tool).unwrap();
    let enrollment = fixture.session.enrollment().unwrap();
    let path = fixture.session.record.destination.clone();
    let directory = Dir::provision(&path, ErrorLayer::Policy).unwrap();
    drop(directory.policy_lock().unwrap());
    let mut next = fixture.session.record.clone();
    next.publication = Some(Publication {
        intent: PublicationIntent {
            directory: path.clone(),
            allowed_signers_digest: enrollment.allowed_signers_digest().into(),
        },
        destination: directory.identity().unwrap(),
        enrollment_digest: digest(&encode(&enrollment).unwrap()),
        complete: false,
    });
    fixture.session.save(next).unwrap();
    let [(_, allowed), (record, _)] = LocalPolicy::enrollment_files(&enrollment).unwrap();
    directory.atomic_file(record, b"conflict", false).unwrap();
    assert_eq!(
        fixture.session.observe_policy(&enrollment).unwrap(),
        PublicationObservation {
            allowed_signers: PolicyFile::Missing,
            enrollment: PolicyFile::Conflicting,
        }
    );
    assert_eq!(
        fixture
            .session
            .publish_files(&enrollment, &directory)
            .unwrap_err()
            .code,
        ErrorCode::Artifact
    );
    assert_eq!(fs::read(path.join(record)).unwrap(), b"conflict");
    assert!(!path.join("allowed-signers").exists());

    fs::remove_file(path.join(record)).unwrap();
    directory
        .atomic_file("allowed-signers", &allowed, false)
        .unwrap();
    fixture.session.reconcile(&fixture.tool).unwrap();
    assert_eq!(fixture.session.summary().unwrap().phase, Phase::Publishing);
    assert!(!path.join(record).exists());
    fixture
        .session
        .publish_files(&enrollment, &directory)
        .unwrap();
    assert_eq!(fs::read(path.join("allowed-signers")).unwrap(), allowed);
    fixture.session.reconcile(&fixture.tool).unwrap();
    assert_eq!(fixture.session.summary().unwrap().phase, Phase::Published);
    let handle = enrollment.primary().handle.clone();
    fixture.session.archive().unwrap();
    assert_eq!(fs::read(handle).unwrap(), b"encrypted fixture");
}

#[test]
#[trace("FR-004-AC-14", "FR-004-AC-19", "FR-004-AC-30")]
fn publication_waits_for_a_durable_lock_and_continues_without_a_worker() {
    let mut fixture = fixture();
    let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
    let mut next = fixture.session.record.clone();
    next.tool = provenance(&tool, false);
    fixture.session.save(next).unwrap();
    let choice = arm(&mut fixture.session, true);
    let (seal, public) = seal(&fixture.session, choice);
    fixture
        .session
        .commit_seal(choice, &seal, b"encrypted fixture", &public)
        .unwrap();
    fixture.session.reconcile(&tool).unwrap();
    let plan = fixture.session.record.plan().unwrap();
    assert!(fixture.session.worker(&tool, &plan).is_err());
    let error = fixture.session.publish(&fixture.tool).unwrap_err();
    assert_eq!(
        (error.code, error.layer),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );

    let id = fixture.session.record.id;
    let path = fixture.session.record.destination.clone();
    Dir::provision(&path, ErrorLayer::Policy).unwrap();

    // A failed policy directory sync leaves the session checkpoint untouched.
    fault::fail_from(0);
    let result = fixture.session.publish(&tool);
    fault::clear();
    let error = result.unwrap_err();
    assert_eq!(
        (error.code, error.layer),
        (ErrorCode::Storage, ErrorLayer::Policy)
    );
    assert_eq!(
        fixture.session.summary().unwrap().phase,
        Phase::ReadyToPublish
    );
    // Model a crash losing the lock entry whose directory sync failed.
    fs::remove_file(path.join("lock")).unwrap();
    drop(fixture.session);
    let mut session = Registration::open(&fixture.home, id).unwrap();
    assert_eq!(session.summary().unwrap().phase, Phase::ReadyToPublish);

    // The next run syncs the lock, writes and syncs the intent, then
    // interrupts before writing the first policy artifact.
    fault::fail_from(3);
    let result = session.publish(&tool);
    fault::clear();
    assert_eq!(result.unwrap_err().code, ErrorCode::Storage);
    drop(session);
    let mut session = Registration::open(&fixture.home, id).unwrap();
    let summary = session.summary().unwrap();
    assert_eq!(summary.phase, Phase::Publishing);
    assert_eq!(
        summary.publication,
        Some(PublicationObservation {
            allowed_signers: PolicyFile::Missing,
            enrollment: PolicyFile::Missing,
        })
    );
    assert_eq!(session.publish(&tool).unwrap().principal(), "fixture-user");
    assert_eq!(session.summary().unwrap().phase, Phase::Published);
}
