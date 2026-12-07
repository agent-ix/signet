// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Two-key sessions through the product functions, with a real ML-DSA companion
//! and a security key of the fake provider. They need the harness image
//! (`make fido-harness`): its stand-in `ssh-keygen` is the only tool used.
use std::collections::BTreeSet;

use super::*;

const IN_IMAGE: &str = "/opt/signet-harness";
const PASSPHRASE: &str = "companion-fixture-passphrase";

/// A bench whose tool is an installation of the harness stand-in.
fn bench() -> Bench {
    let mut bench = Bench::new();
    let installation = bench.base.join("install");
    for directory in ["bin", "libexec"] {
        std::fs::create_dir_all(installation.join(directory)).unwrap();
    }
    let image = Path::new(IN_IMAGE);
    std::fs::hard_link(
        image.join("bin/ssh-keygen-stand-in"),
        installation.join("bin/ssh-keygen"),
    )
    .expect("run in the harness image: make fido-harness");
    std::os::unix::fs::symlink(image.join("openssh/bin/ssh"), installation.join("bin/ssh"))
        .unwrap();
    std::os::unix::fs::symlink(
        image.join("openssh/libexec/ssh-sk-helper"),
        installation.join("libexec/ssh-sk-helper"),
    )
    .unwrap();
    std::fs::write(
        installation.join("scenario.json"),
        br#"{"device":"present","protocol":"fido2","authenticator":"primary",
             "pin":"not_set","touch":"granted","reported_flags":null,
             "corrupt_signature":false}"#,
    )
    .unwrap();
    bench.tool = OpenSsh::new(&installation.join("bin/ssh-keygen")).unwrap();
    bench
}
fn dual_plan() -> EnrollmentPlan {
    EnrollmentPlan::admit(
        "operator",
        [
            KeyRequest {
                role: KeyRole::Companion,
                mode: SignerMode::Software,
                declared_class: default_class(SignerMode::Software),
                key_type: Some(KeyType::Mldsa44Ed25519),
            },
            KeyRequest::primary(SignerMode::YubikeyTouch),
        ],
    )
    .unwrap()
}
fn create(bench: &Bench) -> Result<Session> {
    create_enrollment(
        &bench.root,
        &bench.tool,
        &dual_plan(),
        &bench.policy,
        None,
        || Ok(()),
    )
}
/// Generate the current step's key, playing the child.
fn generate_step(bench: &Bench, session: &mut Session) -> Result<()> {
    let attempt = bench.begin(session)?;
    let passphrase = match attempt.step.role {
        KeyRole::Companion => PASSPHRASE,
        KeyRole::Primary => "",
    };
    let handle = session.key_path(attempt.step.role);
    // A repeated step starts from an empty directory.
    let output = bench
        .tool
        .generation_command(
            &attempt.capability,
            KeyUse {
                mode: attempt.step.mode,
                key_type: attempt.step.key_type,
                handle: &handle,
            },
        )?
        .args(["-N", passphrase])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    finish_generation(session, &bench.tool, exited(0, None))?
        .refusal
        .map_or(Ok(()), Err)
}
fn publish_dual(bench: &Bench, session: &mut Session) -> Result<()> {
    generate_step(bench, session)?;
    generate_step(bench, session)?;
    bench.publish(session).map(drop)
}

/// A published dual signer and its request window.
fn signer() -> Signer {
    let bench = bench();
    let mut session = create(&bench).unwrap();
    publish_dual(&bench, &mut session).unwrap();
    drop(session);
    let enrollment = bench.policy.snapshot().unwrap().enrollment;
    Signer {
        bench,
        enrollment,
        issued: now(),
    }
}
/// What the child of the current step signs, read before the attempt begins.
struct Job {
    key: EnrolledKey,
    payload: PathBuf,
    namespace: String,
}
fn job(signer: &Signer, session: &Session) -> Job {
    let work = session.record().signing().unwrap();
    let role = work.steps[work.current().unwrap()].role;
    Job {
        key: signer
            .enrollment
            .keys()
            .iter()
            .find(|key| key.public.role == role)
            .unwrap()
            .clone(),
        payload: session.payload_path(),
        namespace: work.request.statement().fields().purpose.namespace().into(),
    }
}
/// Sign, playing the child. The companion signs with a copy of its file whose
/// passphrase is removed.
fn child(signer: &Signer, job: &Job) {
    let tool = &signer.bench.tool;
    let key = &job.key;
    let mut handle = key.handle.clone();
    if key.public.role == KeyRole::Companion {
        handle = signer.bench.base.join(Uuid::new_v4().to_string());
        std::fs::copy(&key.handle, &handle).unwrap();
        let opened = std::process::Command::new(tool.path())
            .args(["-p", "-P", PASSPHRASE, "-N", "", "-f"])
            .arg(&handle)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(opened.status.success());
    }
    let capability = tool
        .signer_capability(key.public.key_type, key.public.mode)
        .unwrap();
    let output = tool
        .signing_command(
            &capability,
            KeyUse {
                mode: key.public.mode,
                key_type: key.public.key_type,
                handle: &handle,
            },
            &job.payload,
            &job.namespace,
        )
        .unwrap()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
/// Begin as the local route does: the agent route prepares one-key sets only.
fn begin<'s>(signer: &Signer, session: &'s mut Session) -> Result<WorkTicket<'s>> {
    let (tool, policy) = (&signer.bench.tool, &signer.bench.policy);
    let (selection, _) = guards::preflight(session, tool, policy, &signer.open())?;
    admit(
        session,
        tool,
        policy,
        &selection,
        OperatorAction::Unknown,
        &|| Ok(()),
        &signer.open(),
    )
}
/// One whole signing step.
fn step(signer: &Signer, session: &mut Session) -> Result<()> {
    let job = job(signer, session);
    let ticket = begin(signer, session)?;
    child(signer, &job);
    signer
        .finish(ticket, exited(0, None))?
        .refusal
        .map_or(Ok(()), Err)
}

/// A dual signing session stopped at any durable write has a way on or out, and
/// yields nothing until both signatures are verified.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-24", "FR-004-AC-17", "FR-013-AC-3", "FR-015-AC-10")]
fn dual_signing_stopped_at_any_write_is_never_stranded() {
    let signer = signer();
    let mut seen = BTreeSet::new();
    for write in 0.. {
        let statement = signer.statement();
        let known: Vec<_> = list(&signer.bench.root)
            .unwrap()
            .iter()
            .map(|entry| entry.session_id)
            .collect();
        fault::fail_from(write);
        let result = signer.import(statement.clone()).and_then(|mut session| {
            step(&signer, &mut session)?;
            step(&signer, &mut session)
        });
        fault::clear();
        let Err(error) = result else {
            break;
        };
        assert_eq!(error.code, ErrorCode::Storage, "write {write}: {error:?}");
        let created: Vec<_> = list(&signer.bench.root)
            .unwrap()
            .into_iter()
            .filter(|entry| !known.contains(&entry.session_id))
            .collect();
        let mut session = match created.as_slice() {
            [] => signer.import(statement).unwrap(),
            [entry] => {
                assert!(entry.refusal.is_none(), "write {write}: a partial session");
                Session::open(&signer.bench.root, entry.session_id).unwrap()
            }
            _ => panic!("one import made several sessions"),
        };
        for _ in 0..8 {
            if session.stage() == signing(SignStage::Verified) {
                break;
            }
            seen.insert(session.stage().as_str());
            assert_eq!(refused(response(&session)), INTERRUPTED, "write {write}");
            match session.stage() {
                Stage::Sign(SignStage::NotStarted | SignStage::PartiallySigned) => {
                    step(&signer, &mut session).unwrap();
                }
                Stage::Sign(SignStage::AwaitingHuman | SignStage::ObservedSuccess) => {
                    signer.reconcile(&mut session).unwrap();
                }
                _ => retry_at(&mut session, &signer.open()).unwrap(),
            }
        }
        assert_eq!(
            session.stage(),
            signing(SignStage::Verified),
            "write {write}"
        );
        assert_eq!(response(&session).unwrap().signatures().len(), 2);
    }
    for stage in ["not_started", "awaiting_human", "partially_signed"] {
        assert!(seen.contains(stage), "{seen:?}");
    }
}

/// The same for a dual enrollment: nothing is published until every key's
/// identity is recorded.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-25", "FR-004-AC-17", "FR-013-AC-3", "FR-015-AC-3")]
fn dual_enrollment_stopped_at_any_write_is_never_stranded() {
    let mut seen = BTreeSet::new();
    for write in 0.. {
        let bench = bench();
        fault::fail_from(write);
        let result = create(&bench).and_then(|mut session| publish_dual(&bench, &mut session));
        fault::clear();
        let Err(error) = result else {
            break;
        };
        assert_eq!(error.code, ErrorCode::Storage, "write {write}: {error:?}");
        let entries = list(&bench.root).unwrap();
        let Some(entry) = entries.first() else {
            publish_dual(&bench, &mut create(&bench).unwrap()).unwrap();
            continue;
        };
        assert!(entry.refusal.is_none(), "write {write}: a partial session");
        let id = entry.session_id;
        let mut open = Some(Session::open(&bench.root, id).unwrap());
        for _ in 0..8 {
            let Some(session) = open.as_mut() else {
                break;
            };
            let stage = session.stage();
            if stage == enrolling(EnrollStage::Published) {
                break;
            }
            seen.insert(stage.as_str());
            if !matches!(stage, Stage::Enroll(EnrollStage::Publishing)) {
                assert!(
                    matches!(bench.policy.observe(), PolicyState::Absent),
                    "write {write}"
                );
            }
            match stage {
                Stage::Enroll(EnrollStage::NotStarted | EnrollStage::PartiallyEnrolled) => {
                    generate_step(&bench, session).unwrap();
                }
                Stage::Enroll(EnrollStage::ReadyToPublish | EnrollStage::Publishing) => {
                    bench.publish(session).unwrap();
                }
                Stage::Enroll(
                    EnrollStage::AwaitingHuman
                    | EnrollStage::ObservedSuccess
                    | EnrollStage::ObservedFailure,
                ) => {
                    reconcile(session, &bench.tool, &bench.policy).unwrap();
                }
                _ => {
                    // No identity was left: the way out is archive.
                    open = None;
                    archive(&bench.root, id).unwrap();
                }
            }
        }
        if let Some(session) = open {
            assert_eq!(
                session.stage(),
                enrolling(EnrollStage::Published),
                "write {write}"
            );
        }
    }
    for stage in ["awaiting_human", "partially_enrolled", "publishing"] {
        assert!(seen.contains(stage), "{seen:?}");
    }
}

/// PM-209: a primary step whose child never started returns to
/// partially_signed under a new operation id, keeping the companion step.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-004-AC-16", "FR-004-AC-24", "FR-004-AC-20")]
fn a_later_step_that_never_started_keeps_the_earlier_one() {
    let signer = signer();
    let mut session = signer.session();
    step(&signer, &mut session).unwrap();
    // Each step keeps its own report.
    session.report_action(OperatorAction::Confirmed).unwrap();
    let operation = session.record().operation_id;
    let ticket = begin(&signer, &mut session).unwrap();
    let attempt = signer.finish(ticket, ChildOutcome::NotSpawned).unwrap();
    assert_eq!(
        kind(attempt.refusal.as_ref().unwrap()),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );
    assert_eq!(session.stage(), signing(SignStage::PartiallySigned));
    assert_ne!(session.record().operation_id, operation);
    let steps = &session.record().signing().unwrap().steps;
    assert!(steps[0].verified.is_some());
    assert_eq!(steps[0].operator_action, OperatorAction::Confirmed);
    assert_eq!(steps[1].operator_action, OperatorAction::Unknown);
}

/// PM-036 and PM-197: after the companion step, the planned native identity is
/// observed again and saved by the import step. The end-to-end success needs
/// the macOS provider and is a qualification row.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-14", "FR-005-AC-15", "FR-013-AC-2", "FR-015-AC-3")]
fn the_import_step_completes_a_dual_enrollment_after_its_checks() {
    let mut bench = bench();
    bench.tool.granted = vec![(KeyType::EcdsaSk, SignerMode::MacosNative)];
    let (handle, public) = native_files(&bench.base);
    let mut session = create_enrollment(
        &bench.root,
        &bench.tool,
        &native_plan(),
        &bench.policy,
        Some(&NativeImport {
            handle: &handle,
            public_key: &public,
            identity_reference: "native-reference",
            expected_fingerprint: NATIVE_FINGERPRINT,
        }),
        || Ok(()),
    )
    .unwrap();
    generate_step(&bench, &mut session).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::PartiallyEnrolled));
    let before = record(&session);
    let import = |session: &mut Session| {
        enroll_step(session, &bench.tool, &bench.policy, OperatorAction::Unknown)
    };

    // The policy directory is read again at the step.
    let stray = bench.policy.directory().join("enrollment.json");
    crate::session::private_dir(bench.policy.directory(), ErrorLayer::Policy).unwrap();
    crate::session::write_new(&stray, b"{}", ErrorLayer::Policy).unwrap();
    assert_eq!(
        refused(import(&mut session)),
        (ErrorCode::Policy, ErrorLayer::Policy)
    );
    std::fs::remove_file(stray).unwrap();
    // And so is the identity.
    let other = session.public_path(KeyRole::Companion);
    std::fs::copy(other, &public).unwrap();
    assert_eq!(
        refused(import(&mut session)),
        (ErrorCode::Identity, ErrorLayer::Identity)
    );
    assert_eq!(record(&session), before);

    std::fs::write(&public, NATIVE_PUBLIC).unwrap();
    let attempt = import(&mut session).unwrap();
    assert!(attempt.outcome.is_none() && attempt.refusal.is_none());
    assert_eq!(session.stage(), enrolling(EnrollStage::ReadyToPublish));
    bench.publish(&mut session).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::Published));
}
