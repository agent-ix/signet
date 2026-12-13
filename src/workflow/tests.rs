// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The machines with the test playing the child and the terminal, a settable
//! clock and write failures. Software keys only; the `PM-` numbers are rows of
//! the path matrix.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use ix_trace_rs::trace;
use uuid::Uuid;

use super::enroll::{
    begin_generation, create_enrollment, finish_generation, record_identity, Generation,
};
use super::guards;
use super::recover::reconcile_at;
use super::request::{create_request_at, import_request_at};
use super::sign::{admit, finish_step, retry_at, WorkTicket};
use super::*;
use crate::acceptance::ReceiverClock;
use crate::attempt::{Classifier, FailureClass};
#[cfg(unix)]
use crate::enrollment::EnrolledKey;
use crate::enrollment::{Enrollment, EnrollmentPlan, KeyRequest, PublicEnrollment};
use crate::identity::{IdentityPolicy, LocalPolicy, NativeImport, PolicyState};
use crate::keys::default_class;
use crate::openssh::KeyUse;
use crate::session::Checkpoint;
use crate::session::{fault, EnrollStage, Session};
use crate::statement::{Purpose, Request, Response, Statement, StatementFields, PROTOCOL_VERSION};

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> Result<u64> {
        Ok(self.0)
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn kind(error: &Error) -> (ErrorCode, ErrorLayer) {
    (error.code, error.layer)
}
const INTERRUPTED: (ErrorCode, ErrorLayer) = (ErrorCode::Interrupted, ErrorLayer::Session);
const fn signing(stage: SignStage) -> Stage {
    Stage::Sign(stage)
}
const fn enrolling(stage: EnrollStage) -> Stage {
    Stage::Enroll(stage)
}
fn exited(code: i32, class: Option<FailureClass>) -> ChildOutcome {
    ChildOutcome::Exited { code, class }
}
/// Every file below `directory` with its bytes.
fn contents(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap_or_default();
                found.insert(path, bytes);
            }
        }
    }
    found
}

/// A fresh base directory with the system OpenSSH.
struct Bench {
    _directory: tempfile::TempDir,
    base: PathBuf,
    root: PathBuf,
    tool: OpenSsh,
    policy: LocalPolicy,
}
impl Bench {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(directory.path()).unwrap();
        Self {
            root: base.join("sessions"),
            policy: LocalPolicy::new(&base.join("policy")),
            tool: OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap(),
            _directory: directory,
            base,
        }
    }
    fn plan() -> EnrollmentPlan {
        EnrollmentPlan::admit("operator", [KeyRequest::primary(SignerMode::Software)]).unwrap()
    }
    fn enrollment(&self) -> Result<Session> {
        create_enrollment(
            &self.root,
            &self.tool,
            &Self::plan(),
            &self.policy,
            None,
            || Ok(()),
        )
    }
    fn begin(&self, session: &mut Session) -> Result<Generation> {
        begin_generation(session, &self.tool, &self.policy, OperatorAction::Unknown)
    }
    /// Run the admitted generation without a passphrase.
    fn generate(&self, session: &Session, attempt: &Generation) {
        let handle = session.key_path(attempt.step.role);
        let status = self
            .tool
            .generation_command(
                &attempt.capability,
                KeyUse {
                    mode: attempt.step.mode,
                    key_type: attempt.step.key_type,
                    handle: &handle,
                },
            )
            .unwrap()
            .args(["-N", ""])
            .stdin(Stdio::null())
            .output()
            .unwrap()
            .status;
        assert!(status.success());
    }
    fn ready(&self) -> Session {
        let mut session = self.enrollment().unwrap();
        let attempt = self.begin(&mut session).unwrap();
        self.generate(&session, &attempt);
        finish_generation(&mut session, &self.tool, exited(0, None)).unwrap();
        assert_eq!(session.stage(), enrolling(EnrollStage::ReadyToPublish));
        session
    }
    fn publish(&self, session: &mut Session) -> Result<Enrollment> {
        publish_enrollment(session, &self.tool, &self.policy)
    }
    /// A configured signer policy with one software key.
    fn signer() -> (Self, Enrollment) {
        let bench = Self::new();
        let mut session = bench.ready();
        let enrollment = bench.publish(&mut session).unwrap();
        drop(session);
        (bench, enrollment)
    }
}

/// A configured signer and one request window.
struct Signer {
    bench: Bench,
    enrollment: Enrollment,
    issued: u64,
}
impl Signer {
    fn new() -> Self {
        let (bench, enrollment) = Bench::signer();
        Self {
            bench,
            enrollment,
            issued: now(),
        }
    }
    fn statement(&self) -> Statement {
        Statement::try_from(StatementFields {
            version: PROTOCOL_VERSION,
            purpose: Purpose::CliApproval {
                command: "cargo check".into(),
                working_directory: "/src".into(),
            },
            audience: "local".into(),
            subject_digest: digest(b"subject"),
            principal: "operator".into(),
            signers: self.enrollment.signers(),
            request_id: Uuid::new_v4().to_string(),
            nonce: Some(Uuid::new_v4().to_string()),
            issued_at: self.issued,
            expires_at: Some(self.issued + 600),
        })
        .unwrap()
    }
    fn open(&self) -> At {
        At(self.issued)
    }
    fn closed(&self) -> At {
        At(self.issued + 10_000)
    }
    fn import(&self, statement: Statement) -> Result<Session> {
        import_request_at(
            &self.bench.root,
            &self.bench.tool,
            &self.bench.policy,
            Request::new(statement, Profile::FullV2)?,
            &self.open(),
        )
    }
    fn session(&self) -> Session {
        self.import(self.statement()).unwrap()
    }
    fn begin_at<'s>(
        &self,
        session: &'s mut Session,
        clock: &dyn ReceiverClock,
    ) -> Result<WorkTicket<'s>> {
        let selection = prepare_sign(session, &self.bench.tool, &self.bench.policy)?;
        admit(
            session,
            &self.bench.tool,
            &self.bench.policy,
            &selection,
            OperatorAction::Unknown,
            &|| Ok(()),
            clock,
        )
    }
    fn begin<'s>(&self, session: &'s mut Session) -> Result<WorkTicket<'s>> {
        self.begin_at(session, &self.open())
    }
    /// Sign `payload` with the enrolled key, as the child would.
    fn child(&self, payload: &Path) -> Option<i32> {
        let tool = &self.bench.tool;
        let key = self.enrollment.primary();
        let capability = tool
            .signer_capability(KeyType::Ed25519, SignerMode::Software)
            .unwrap();
        tool.signing_command(
            &capability,
            KeyUse {
                mode: SignerMode::Software,
                key_type: KeyType::Ed25519,
                handle: &key.handle,
            },
            payload,
            self.statement().fields().purpose.namespace(),
        )
        .unwrap()
        .stdin(Stdio::null())
        .output()
        .unwrap()
        .status
        .code()
    }
    fn finish(&self, ticket: WorkTicket<'_>, outcome: ChildOutcome) -> Result<Attempt> {
        finish_step(
            ticket,
            &self.bench.tool,
            &self.bench.policy,
            outcome,
            &self.open(),
        )
    }
    fn sign(&self, session: &mut Session) -> Result<Attempt> {
        let payload = session.payload_path();
        let ticket = self.begin(session)?;
        let exit = self.child(&payload).unwrap_or(-1);
        self.finish(ticket, exited(exit, None))
    }
    fn reconcile_at(&self, session: &mut Session, clock: &At) -> Result<Reconciled> {
        reconcile_at(session, &self.bench.tool, &self.bench.policy, clock)
    }
    fn reconcile(&self, session: &mut Session) -> Result<Reconciled> {
        self.reconcile_at(session, &self.open())
    }
    /// Leave one attempt failed with `class`.
    fn fail(&self, session: &mut Session, class: FailureClass) -> Attempt {
        let ticket = self.begin(session).unwrap();
        self.finish(ticket, exited(1, Some(class))).unwrap()
    }
}
fn record(session: &Session) -> Vec<u8> {
    std::fs::read(session.directory().join("session.json")).unwrap()
}
fn refused<T>(result: Result<T>) -> (ErrorCode, ErrorLayer) {
    match result {
        Ok(_) => panic!("the operation was admitted"),
        Err(error) => kind(&error),
    }
}

/// PM-021, PM-022 and PM-024: every refusal before the terminal check
/// leaves no session.
#[test]
#[trace("FR-005-AC-7", "FR-005-AC-13", "FR-005-AC-2")]
fn enrollment_refuses_before_anything_is_created() {
    let bench = Bench::new();
    let create = |tool: &OpenSsh, plan: &EnrollmentPlan, policy: &LocalPolicy| {
        create_enrollment(&bench.root, tool, plan, policy, None, || {
            panic!("a refused enrollment asked for the terminal")
        })
        .map(drop)
    };
    let incapable = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    assert_eq!(
        refused(create(&incapable, &Bench::plan(), &bench.policy)).0,
        ErrorCode::Unavailable
    );
    // A tool that reports nothing cannot hold a security key either.
    let touch =
        EnrollmentPlan::admit("operator", [KeyRequest::primary(SignerMode::YubikeyTouch)]).unwrap();
    assert_eq!(
        refused(create(&incapable, &touch, &bench.policy)).0,
        ErrorCode::Unavailable
    );
    for principal in ["", "two words", "line\nbreak", "quote\""] {
        let hostile = EnrollmentPlan::admit(principal, [KeyRequest::primary(SignerMode::Software)]);
        assert_eq!(
            refused(hostile),
            (ErrorCode::Invalid, ErrorLayer::Request),
            "{principal:?}"
        );
    }
    assert!(!bench.root.exists());

    let (configured, _) = Bench::signer();
    let damaged = Bench::new();
    crate::session::private_dir(damaged.policy.directory(), ErrorLayer::Policy).unwrap();
    crate::session::write_new(
        &damaged.policy.directory().join("enrollment.json"),
        b"{}",
        ErrorLayer::Policy,
    )
    .unwrap();
    for policy in [&configured.policy, &damaged.policy] {
        assert_eq!(
            refused(create(&bench.tool, &Bench::plan(), policy)),
            (ErrorCode::Policy, ErrorLayer::Policy)
        );
    }
    assert!(!bench.root.exists());
}

/// PM-025, PM-026, PM-046, PM-047 and PM-035.
#[test]
#[trace(
    "FR-013-AC-2",
    "FR-004-AC-16",
    "FR-005-AC-16",
    "FR-004-AC-2",
    "FR-004-AC-9",
    "NFR-001-AC-3"
)]
fn a_generation_without_a_key_is_never_repeated() {
    let bench = Bench::new();
    let mut session = bench.enrollment().unwrap();
    let before = record(&session);
    let other = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let drifted = begin_generation(&mut session, &other, &bench.policy, OperatorAction::Unknown);
    assert_eq!(refused(drifted), (ErrorCode::Unavailable, ErrorLayer::Tool));
    assert_eq!(record(&session), before);

    let operation = session.record().operation_id;
    bench.begin(&mut session).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::AwaitingHuman));
    let attempt = finish_generation(&mut session, &bench.tool, ChildOutcome::NotSpawned).unwrap();
    assert_eq!(
        kind(attempt.refusal.as_ref().unwrap()),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );
    assert_eq!(session.stage(), enrolling(EnrollStage::NotStarted));
    assert_ne!(session.record().operation_id, operation);

    for (outcome, stage, expected) in [
        (
            ChildOutcome::TimedOut,
            EnrollStage::UnknownInteraction,
            (ErrorCode::Timeout, ErrorLayer::Tool),
        ),
        (
            exited(1, Some(FailureClass::DeviceNotFound)),
            EnrollStage::ObservedFailure,
            (ErrorCode::AttemptFailed, ErrorLayer::Device),
        ),
    ] {
        let mut session = bench.enrollment().unwrap();
        bench.begin(&mut session).unwrap();
        let attempt = finish_generation(&mut session, &bench.tool, outcome).unwrap();
        assert_eq!(kind(attempt.refusal.as_ref().unwrap()), expected);
        assert_eq!(session.stage(), enrolling(stage));
        // Reconciliation finds no identity; no further child is admitted.
        let reconciled = reconcile(&mut session, &bench.tool, &bench.policy).unwrap();
        assert_eq!(reconciled.refusal.as_ref().map(kind), Some(INTERRUPTED));
        assert_eq!(session.stage(), enrolling(stage));
        assert_eq!(refused(bench.begin(&mut session)), INTERRUPTED);
    }
}

/// PM-027, PM-033, PM-034 and PM-193.
#[test]
#[trace(
    "FR-004-AC-1",
    "FR-004-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-6",
    "FR-015-AC-4"
)]
fn only_the_exact_generated_identity_is_recorded() {
    let bench = Bench::new();
    // The parent saw success and died before it recorded the identity.
    let mut session = bench.enrollment().unwrap();
    let attempt = bench.begin(&mut session).unwrap();
    bench.generate(&session, &attempt);
    let ended = guards::generation_ended(&session, exited(0, None)).unwrap();
    session.commit(ended).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::ObservedSuccess));
    reconcile(&mut session, &bench.tool, &bench.policy).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::ReadyToPublish));

    // The parent died during the child.
    let mut session = bench.enrollment().unwrap();
    let attempt = bench.begin(&mut session).unwrap();
    bench.generate(&session, &attempt);
    reconcile(&mut session, &bench.tool, &bench.policy).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::ReadyToPublish));

    let identity = (ErrorCode::Identity, ErrorLayer::Identity);
    for damage in ["unreadable", "symlinked", "other type"] {
        let mut session = bench.enrollment().unwrap();
        let attempt = bench.begin(&mut session).unwrap();
        bench.generate(&session, &attempt);
        let public = session.public_path(KeyRole::Primary);
        match damage {
            "unreadable" => std::fs::write(&public, b"not a key").unwrap(),
            "symlinked" => {
                let elsewhere = bench.base.join(Uuid::new_v4().to_string());
                std::fs::rename(&public, &elsewhere).unwrap();
                link_file(&elsewhere, &public).unwrap();
            }
            _ => {
                let other = bench.base.join(Uuid::new_v4().to_string());
                let status = std::process::Command::new(bench.tool.path())
                    .args(["-q", "-t", "ecdsa", "-N", "", "-f"])
                    .arg(&other)
                    .status()
                    .unwrap();
                assert!(status.success());
                std::fs::copy(other.with_extension("pub"), &public).unwrap();
            }
        }
        let attempt = finish_generation(&mut session, &bench.tool, exited(0, None)).unwrap();
        assert_eq!(
            kind(attempt.refusal.as_ref().unwrap()),
            identity,
            "{damage}"
        );
        assert_eq!(session.stage(), enrolling(EnrollStage::ObservedSuccess));
        assert_eq!(
            refused(record_identity(&mut session, &bench.tool)),
            identity
        );
    }
}

/// PM-038, PM-039, PM-040, PM-041, PM-043 and PM-044.
#[test]
#[trace(
    "FR-004-AC-10",
    "FR-005-AC-5",
    "FR-013-AC-2",
    "FR-004-AC-19",
    "FR-005-AC-3",
    "NFR-001-AC-1"
)]
#[cfg(unix)]
fn publication_writes_only_its_own_two_files() {
    use std::os::unix::fs::PermissionsExt;
    let bench = Bench::new();
    let mut first = bench.ready();
    let mut second = bench.ready();
    let before = record(&second);
    let other = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    assert_eq!(
        refused(publish_enrollment(&mut second, &other, &bench.policy)),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );
    let shared = LocalPolicy::new(&bench.base.join("shared"));
    std::fs::create_dir(shared.directory()).unwrap();
    std::fs::set_permissions(shared.directory(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let linked = LocalPolicy::new(&bench.base.join("linked"));
    std::os::unix::fs::symlink(bench.base.join("target"), linked.directory()).unwrap();
    for policy in [&shared, &linked] {
        assert_eq!(
            refused(publish_enrollment(&mut second, &bench.tool, policy)).1,
            ErrorLayer::Policy
        );
    }
    assert_eq!(record(&second), before);

    let enrollment = bench.publish(&mut first).unwrap();
    assert_eq!(first.stage(), enrolling(EnrollStage::Published));
    assert_eq!(bench.policy.snapshot().unwrap().enrollment, enrollment);
    // The destination is filled: the second keeps its key and stays ready.
    assert_eq!(
        refused(bench.publish(&mut second)),
        (ErrorCode::Policy, ErrorLayer::Policy)
    );
    assert_eq!(second.stage(), enrolling(EnrollStage::ReadyToPublish));
    assert!(second.key_path(KeyRole::Primary).exists());
    let elsewhere = LocalPolicy::new(&bench.base.join("elsewhere"));
    publish_enrollment(&mut second, &bench.tool, &elsewhere).unwrap();

    // Later damage is observed, never repaired.
    let allowed = bench.policy.directory().join("allowed-signers");
    std::fs::write(&allowed, b"changed").unwrap();
    assert!(matches!(bench.policy.observe(), PolicyState::Damaged(_)));
    assert_eq!(refused(bench.policy.snapshot()).1, ErrorLayer::Policy);
    let reconciled = reconcile(&mut first, &bench.tool, &bench.policy).unwrap();
    assert_eq!(reconciled.session.stage, enrolling(EnrollStage::Published));
    assert_eq!(std::fs::read(&allowed).unwrap(), b"changed");
}

/// PM-061: the clock is read inside the commit that begins or creates.
#[test]
#[trace("FR-004-AC-15", "FR-013-AC-2", "FR-011-AC-1")]
fn a_window_that_closes_after_preparation_admits_nothing() {
    let signer = Signer::new();
    let mut session = signer.session();
    let before = record(&session);
    let late = signer.begin_at(&mut session, &signer.closed());
    assert_eq!(refused(late), (ErrorCode::Policy, ErrorLayer::Request));
    assert_eq!(record(&session), before);
    assert!(!session.payload_path().exists());
    let late = create_request_at(
        signer.statement(),
        Profile::FullV2,
        &signer.bench.base.join("late.json"),
        &signer.closed(),
    );
    assert_eq!(refused(late), (ErrorCode::Policy, ErrorLayer::Request));
}

/// PM-069, PM-070, PM-086, PM-087, PM-080, PM-088, PM-089 and PM-091.
#[test]
#[trace(
    "FR-004-AC-16",
    "FR-012-AC-6",
    "FR-004-AC-21",
    "FR-004-AC-2",
    "FR-004-AC-8",
    "FR-011-AC-2"
)]
fn only_an_explicit_retry_admits_another_attempt() {
    let signer = Signer::new();
    let mut session = signer.session();
    let operation = session.record().operation_id;
    let ticket = signer.begin(&mut session).unwrap();
    let attempt = signer.finish(ticket, ChildOutcome::NotSpawned).unwrap();
    assert_eq!(
        kind(attempt.refusal.as_ref().unwrap()),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );
    assert_eq!(session.stage(), signing(SignStage::NotStarted));
    assert_ne!(session.record().operation_id, operation);

    let earlier = session.payload_path();
    let attempt = signer.fail(&mut session, FailureClass::ProviderMissing);
    assert_eq!(
        kind(attempt.refusal.as_ref().unwrap()),
        (ErrorCode::AttemptFailed, ErrorLayer::Provider)
    );
    assert_eq!(session.stage(), signing(SignStage::ObservedFailure));
    // Reconciliation runs no child, keeps the class and never starts over.
    let reconciled = signer.reconcile(&mut session).unwrap();
    assert_eq!(reconciled.refusal.as_ref().map(kind), Some(INTERRUPTED));
    assert_eq!(session.stage(), signing(SignStage::ObservedFailure));
    assert_eq!(
        session.record().attempt().unwrap().failure_class,
        Some(FailureClass::ProviderMissing)
    );
    assert_eq!(refused(signer.begin(&mut session)), INTERRUPTED);

    assert_eq!(
        refused(retry_at(&mut session, &signer.closed())),
        (ErrorCode::Policy, ErrorLayer::Request)
    );
    let failed = session.record().operation_id;
    retry_at(&mut session, &signer.open()).unwrap();
    assert_eq!(session.stage(), signing(SignStage::NotStarted));
    assert_ne!(session.record().operation_id, failed);
    assert_eq!(refused(retry_at(&mut session, &signer.open())), INTERRUPTED);
    // An orphan of the earlier attempt writes at the earlier attempt's path.
    assert_ne!(session.payload_path(), earlier);
    assert_eq!(signer.child(&earlier), Some(0));
    assert!(!session.signature_path().exists());
    let attempt = signer.sign(&mut session).unwrap();
    assert!(attempt.response.is_some());
    assert_eq!(refused(retry_at(&mut session, &signer.open())), INTERRUPTED);

    // A signature found at the failed attempt's path stops a retry.
    let mut session = signer.session();
    signer.fail(&mut session, FailureClass::UnknownFailure);
    assert_eq!(signer.child(&session.payload_path()), Some(0));
    assert_eq!(
        refused(retry_at(&mut session, &signer.open())),
        (ErrorCode::Artifact, ErrorLayer::Session)
    );
    // And so does a lost claim.
    let mut session = signer.session();
    signer.fail(&mut session, FailureClass::UnknownFailure);
    let claim = signer.bench.root.join(format!(
        "request-{}",
        session
            .record()
            .signing()
            .unwrap()
            .request_digest
            .trim_start_matches("sha256:")
    ));
    std::fs::remove_file(claim).unwrap();
    assert_eq!(refused(retry_at(&mut session, &signer.open())), INTERRUPTED);

    // A lost child's attempt reconciles to unknown, and only a retry leaves it.
    let mut session = signer.session();
    drop(signer.begin(&mut session).unwrap());
    let reconciled = signer.reconcile(&mut session).unwrap();
    assert_eq!(reconciled.refusal.as_ref().map(kind), Some(INTERRUPTED));
    assert_eq!(session.stage(), signing(SignStage::UnknownInteraction));
    retry_at(&mut session, &signer.open()).unwrap();
    assert_eq!(session.stage(), signing(SignStage::NotStarted));
}

/// PM-090: a ticket of an earlier attempt completes nothing. The borrow already
/// forbids a retry while a ticket lives, so the test moves the record under it.
#[test]
#[trace("FR-011-AC-2")]
fn a_ticket_of_a_retried_attempt_completes_nothing() {
    let signer = Signer::new();
    let mut session = signer.session();
    let mut ticket = signer.begin(&mut session).unwrap();
    let under = ticket.session_under_test();
    let abandoned = guards::abandoned(under).unwrap();
    under.commit(abandoned).unwrap();
    retry_at(under, &signer.open()).unwrap();
    let before = record(under);
    assert_eq!(refused(signer.finish(ticket, exited(0, None))), INTERRUPTED);
    assert_eq!(record(&session), before);
}

/// PM-070, PM-074 and PM-094: one whole class line selects a class; it names
/// the failing layer and selects no state.
#[test]
#[trace("FR-012-AC-6")]
fn a_class_needs_one_distinct_whole_line() {
    let class = |text: &[u8]| {
        let mut classifier = Classifier::default();
        // A pipe delivers bytes in any pieces.
        for piece in text.chunks(3) {
            classifier.push(piece);
        }
        classifier.class()
    };
    let missing = b"No FIDO SecurityKeyProvider specified";
    assert_eq!(class(missing), FailureClass::ProviderMissing);
    assert_eq!(
        class(b"hello\r\nNo FIDO SecurityKeyProvider specified\r\nbye\n"),
        FailureClass::ProviderMissing
    );
    assert_eq!(
        class(b"Load key \"/k\xc3\xa9y\": incorrect passphrase supplied to decrypt private key"),
        FailureClass::KeyFileRefused
    );
    for text in [
        b"error: No FIDO SecurityKeyProvider specified".as_slice(),
        b"No FIDO SecurityKeyProvider specified and more",
        b"No FIDO SecurityKeyProvider specified\ninternal security key support not enabled\n",
        b"",
    ] {
        assert_eq!(class(text), FailureClass::UnknownFailure);
    }

    let signer = Signer::new();
    for class in [
        FailureClass::ProviderMissing,
        FailureClass::ProviderUnsupported,
        FailureClass::DeviceNotFound,
        FailureClass::PinOrActionRefused,
        FailureClass::KeyFileRefused,
        FailureClass::UnsupportedFeature,
        FailureClass::UnknownFailure,
    ] {
        let mut session = signer.session();
        let attempt = signer.fail(&mut session, class);
        assert_eq!(
            kind(attempt.refusal.as_ref().unwrap()),
            (ErrorCode::AttemptFailed, class.layer())
        );
        assert_eq!(session.stage(), signing(SignStage::ObservedFailure));
    }
}

/// PM-081: a signature that does not hold is kept and refused.
#[test]
#[trace("FR-003-AC-1", "FR-003-AC-2", "FR-004-AC-9")]
fn a_rejected_signature_is_kept_and_refused() {
    let signer = Signer::new();
    let (stranger, _) = Bench::signer();
    for damage in ["truncated", "other payload", "foreign key"] {
        let mut session = signer.session();
        let payload = session.payload_path();
        let signature = session.signature_path();
        let ticket = signer.begin(&mut session).unwrap();
        match damage {
            "truncated" => {
                assert_eq!(signer.child(&payload), Some(0));
                let bytes = std::fs::read(&signature).unwrap();
                std::fs::write(&signature, &bytes[..bytes.len() / 2]).unwrap();
            }
            "other payload" => {
                let other = signer.bench.base.join(Uuid::new_v4().to_string());
                crate::session::write_new(&other, b"other", ErrorLayer::Session).unwrap();
                assert_eq!(signer.child(&other), Some(0));
                std::fs::rename(crate::openssh::signature_path(&other), &signature).unwrap();
            }
            _ => {
                let key = stranger.policy.snapshot().unwrap().enrollment;
                let statement = signer.statement();
                let status = std::process::Command::new(signer.bench.tool.path())
                    .args([
                        "-Y",
                        "sign",
                        "-n",
                        statement.fields().purpose.namespace(),
                        "-f",
                    ])
                    .arg(&key.primary().handle)
                    .arg(&payload)
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();
                assert!(status.success());
            }
        }
        let attempt = signer.finish(ticket, exited(0, None)).unwrap();
        let (code, _) = kind(attempt.refusal.as_ref().expect(damage));
        assert!(
            matches!(code, ErrorCode::Signature | ErrorCode::Identity),
            "{damage}: {code:?}"
        );
        assert_eq!(
            session.stage(),
            signing(SignStage::ObservedFailure),
            "{damage}"
        );
        assert!(signature.exists());
        assert!(attempt.response.is_none());
        assert_eq!(refused(response(&session)), INTERRUPTED);
    }
}

/// PM-245: a last signature found after the window closed is never recorded as
/// verified.
#[test]
#[trace("FR-004-AC-26")]
fn a_late_signature_is_not_recorded_after_the_window_closed() {
    let signer = Signer::new();
    let mut session = signer.session();
    let payload = session.payload_path();
    drop(signer.begin(&mut session).unwrap());
    assert_eq!(signer.child(&payload), Some(0));
    assert_eq!(
        refused(signer.reconcile_at(&mut session, &signer.closed())),
        (ErrorCode::Policy, ErrorLayer::Request)
    );
    assert_eq!(session.stage(), signing(SignStage::UnknownInteraction));
    assert!(session.signature_path().exists());
    assert_eq!(refused(response(&session)), INTERRUPTED);
}

/// PM-101, PM-102, PM-103, PM-104, PM-106 and PM-114.
#[test]
#[trace(
    "FR-004-AC-9",
    "FR-013-AC-6",
    "FR-004-AC-19",
    "FR-004-AC-5",
    "FR-004-AC-20",
    "FR-008-AC-2",
    "FR-004-AC-8"
)]
fn observations_reports_and_outputs_follow_the_saved_state() {
    let signer = Signer::new();
    let mut session = signer.session();
    assert_eq!(
        refused(session.report_action(OperatorAction::Confirmed)),
        (ErrorCode::Invalid, ErrorLayer::Request)
    );
    assert_eq!(refused(response(&session)), INTERRUPTED);
    signer.sign(&mut session).unwrap();
    session.report_action(OperatorAction::Confirmed).unwrap();
    assert_eq!(
        session.record().operator_action(),
        OperatorAction::Confirmed
    );

    // The signer policy is replaced: the signature stays verified.
    let saved = record(&session);
    let (other, _) = Bench::signer();
    let reconciled = reconcile(&mut session, &signer.bench.tool, &other.policy).unwrap();
    assert_eq!(
        reconciled.refusal.as_ref().map(kind),
        Some((ErrorCode::Identity, ErrorLayer::Policy))
    );
    assert_eq!(reconciled.session.stage, signing(SignStage::Verified));
    assert_eq!(record(&session), saved);
    assert_eq!(response(&session).unwrap(), response(&session).unwrap());

    let step = session.record().signing().unwrap().steps[0]
        .verified
        .clone()
        .unwrap();
    let signature = session.step_signature_path(step.operation_id);
    std::fs::write(&signature, b"changed").unwrap();
    assert_eq!(
        refused(response(&session)),
        (ErrorCode::Artifact, ErrorLayer::Session)
    );

    let bench = Bench::new();
    let enrollment = bench.ready();
    assert_eq!(refused(response(&enrollment)), INTERRUPTED);
}

/// PM-116 and PM-247: an enrollment stuck in publication is archived and its policy left
/// as it is; one whose policy signs with its keys is not.
#[test]
#[trace("FR-004-AC-22", "FR-004-AC-17")]
fn archive_leaves_policy_files_and_keys_in_use() {
    let bench = Bench::new();
    let mut session = bench.ready();
    // Fail at each write until publication is left unfinished.
    for write in 0.. {
        fault::fail_from(write);
        let result = bench.publish(&mut session);
        fault::clear();
        assert!(result.is_err(), "publication never stopped halfway");
        if session.stage() == enrolling(EnrollStage::Publishing)
            && matches!(bench.policy.observe(), PolicyState::Incomplete)
        {
            break;
        }
    }
    let id = session.record().session_id;
    drop(session);
    let policy = contents(bench.policy.directory());
    archive(&bench.root, id).unwrap();
    assert_eq!(contents(bench.policy.directory()), policy);

    let (bench, _) = Bench::signer();
    let id = list(&bench.root).unwrap()[0].session_id;
    assert_eq!(
        refused(archive(&bench.root, id)),
        (ErrorCode::Policy, ErrorLayer::Policy)
    );
}

/// PM-042 and PM-045: publication stopped at any write is finished by
/// publishing again to the same place.
#[test]
#[trace("FR-004-AC-10", "FR-004-AC-17", "FR-013-AC-3")]
fn publication_stopped_at_any_write_is_continued() {
    let mut incomplete = 0;
    for write in 0.. {
        let bench = Bench::new();
        let mut session = bench.ready();
        fault::fail_from(write);
        let result = bench.publish(&mut session);
        fault::clear();
        let Err(error) = result else {
            break;
        };
        assert_eq!(error.code, ErrorCode::Storage, "write {write}");
        incomplete += u32::from(matches!(bench.policy.observe(), PolicyState::Incomplete));
        for path in contents(bench.policy.directory()).keys() {
            let name = path.file_name().unwrap().to_string_lossy();
            assert!(
                ["lock", "allowed-signers", "enrollment.json"].contains(&name.as_ref()),
                "partial file {name} after write {write}"
            );
        }
        reconcile(&mut session, &bench.tool, &bench.policy).unwrap();
        if session.stage() != enrolling(EnrollStage::Published) {
            bench.publish(&mut session).unwrap();
        }
        assert!(bench.policy.snapshot().is_ok(), "write {write}");
    }
    assert!(incomplete > 0, "no failure fell between the two files");
}

/// PM-049: the request file is whole or absent.
#[test]
#[trace("FR-004-AC-17", "FR-013-AC-5")]
fn a_failed_request_write_leaves_no_file() {
    let signer = Signer::new();
    let output = signer.bench.base.join("request.json");
    fault::fail_from(0);
    let result = create_request(signer.statement(), Profile::FullV2, &output);
    fault::clear();
    assert_eq!(refused(result), (ErrorCode::Storage, ErrorLayer::Output));
    assert!(!output.exists());
    create_request(signer.statement(), Profile::FullV2, &output).unwrap();
}

/// PM-108: a response or export is written whole or not at all, and a file
/// that appeared after the path was checked is never replaced.
#[test]
#[trace("FR-006-AC-9", "FR-006-AC-8", "FR-004-AC-17")]
fn a_failed_output_write_leaves_no_partial_response_or_export() {
    let signer = Signer::new();
    let mut session = signer.session();
    signer.sign(&mut session).unwrap();
    let signed = response(&session).unwrap();
    let failed = (ErrorCode::Storage, ErrorLayer::Output);

    let path = signer.bench.base.join("response.json");
    let output = FreshOutput::reserve(&path).unwrap();
    assert!(!path.exists(), "a reservation leaves nothing at the path");
    fault::fail_from(0);
    let result = output.write(&signed);
    fault::clear();
    assert_eq!(refused(result), failed);
    assert!(!path.exists());

    std::fs::write(&path, b"somebody else's file").unwrap();
    assert_eq!(refused(output.write(&signed)), failed);
    assert_eq!(std::fs::read(&path).unwrap(), b"somebody else's file");
    // The signature is kept: the same Response is written elsewhere.
    let other = signer.bench.base.join("again.json");
    FreshOutput::reserve(&other)
        .unwrap()
        .write(&response(&session).unwrap())
        .unwrap();
    assert_eq!(
        Response::decode(&std::fs::read(&other).unwrap()).unwrap(),
        signed
    );
}

/// The file an approver would hand over for this bench's published signer, and
/// the receiver's expectation of it.
fn handed_over(bench: &Bench) -> (PathBuf, String) {
    let file = bench.base.join("public.json");
    export_trust(&bench.policy, &file).unwrap();
    let fingerprint = bench
        .policy
        .snapshot()
        .unwrap()
        .enrollment
        .primary()
        .public
        .fingerprint
        .clone();
    (file, fingerprint)
}
fn expecting(fingerprint: &str) -> Expectation<'_> {
    Expectation {
        fingerprint,
        mode: SignerMode::Software,
        declared_class: default_class(SignerMode::Software),
        companion_fingerprint: None,
    }
}

/// PM-185: an import stopped at any durable write is completed by repeating it.
#[test]
#[trace("FR-014-AC-4", "FR-004-AC-17", "FR-013-AC-3")]
fn trust_import_stopped_at_any_write_is_completed_by_repeating_it() {
    let (approver, _) = Bench::signer();
    let (file, fingerprint) = handed_over(&approver);
    let mut incomplete = 0;
    for write in 0.. {
        let receiver = LocalPolicy::new(&approver.base.join(format!("receiver-{write}")));
        let previewed = crate::statement::digest(&std::fs::read(&file).unwrap());
        let import = || {
            let expected = expecting(&fingerprint);
            import_trust(&receiver, &approver.tool, &file, &expected, &previewed)
        };
        fault::fail_from(write);
        let result = import();
        fault::clear();
        let Err(error) = result else {
            break;
        };
        assert_eq!(kind(&error), (ErrorCode::Storage, ErrorLayer::Policy));
        match receiver.observe() {
            PolicyState::Absent => {}
            PolicyState::Incomplete => incomplete += 1,
            state => panic!("write {write} left {state:?}"),
        }
        import().unwrap();
        assert!(
            matches!(receiver.observe(), PolicyState::Verifier(_)),
            "write {write}"
        );
    }
    assert!(incomplete > 0, "no failure fell between the two files");
}

/// An interrupted publication whose directory a trust import then finished as a
/// verifier is not completed into a directory that is both.
#[test]
#[trace("FR-014-AC-3", "FR-004-AC-10")]
fn publication_never_completes_a_directory_that_became_a_verifier() {
    let (approver, _) = Bench::signer();
    let (file, _) = handed_over(&approver);
    let public = PublicEnrollment::decode(&std::fs::read(&file).unwrap()).unwrap();
    let bench = Bench::new();
    let mut session = bench.ready();
    for write in 0.. {
        fault::fail_from(write);
        let result = bench.publish(&mut session);
        fault::clear();
        assert!(result.is_err(), "publication never stopped halfway");
        if matches!(bench.policy.observe(), PolicyState::Incomplete) {
            break;
        }
    }
    // A verifier record beside the unfinished allowed signers, as an import of
    // the same public keys would leave.
    let enrollment = session.record().enrolling().unwrap().enrollment();
    let own = PublicEnrollment::new(
        "operator",
        enrollment
            .unwrap()
            .unwrap()
            .keys()
            .iter()
            .map(|key| key.public.clone())
            .collect(),
    )
    .unwrap();
    assert_ne!(own, public);
    crate::session::write_new(
        &bench.policy.directory().join("trusted-signer.json"),
        &serde_json::to_vec_pretty(&own).unwrap(),
        ErrorLayer::Policy,
    )
    .unwrap();
    assert!(matches!(bench.policy.observe(), PolicyState::Verifier(_)));
    let before = contents(bench.policy.directory());
    assert_eq!(
        refused(bench.publish(&mut session)),
        (ErrorCode::Policy, ErrorLayer::Policy)
    );
    assert_eq!(contents(bench.policy.directory()), before);
}

/// PM-055, PM-057, PM-068, PM-078 and PM-079: a signing session stopped at any
/// durable write has a way on or out.
#[test]
#[trace(
    "FR-004-AC-17",
    "FR-013-AC-3",
    "FR-012-AC-5",
    "FR-011-AC-1",
    "FR-011-AC-2"
)]
fn signing_stopped_at_any_write_is_never_stranded() {
    let signer = Signer::new();
    let mut seen = std::collections::BTreeSet::new();
    for write in 0.. {
        let statement = signer.statement();
        let known: Vec<_> = list(&signer.bench.root)
            .unwrap()
            .iter()
            .map(|entry| entry.session_id)
            .collect();
        fault::fail_from(write);
        let result = signer.import(statement.clone()).and_then(|mut session| {
            let attempt = signer.sign(&mut session)?;
            attempt.refusal.map_or(Ok(()), Err)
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
            // A claim without a session is replaced by the next import.
            [] => signer.import(statement).unwrap(),
            [entry] => {
                assert!(entry.refusal.is_none(), "write {write}: a partial session");
                Session::open(&signer.bench.root, entry.session_id).unwrap()
            }
            _ => panic!("one import made several sessions"),
        };
        seen.insert(session.stage().as_str());
        if session.stage() == signing(SignStage::AwaitingHuman) {
            signer.reconcile(&mut session).unwrap();
        }
        if matches!(session.stage(), Stage::Sign(SignStage::ObservedSuccess)) {
            signer.reconcile(&mut session).unwrap();
        }
        if matches!(
            session.stage(),
            Stage::Sign(SignStage::ObservedFailure | SignStage::UnknownInteraction)
        ) {
            retry_at(&mut session, &signer.open()).unwrap();
        }
        if session.stage() == signing(SignStage::NotStarted) {
            signer.sign(&mut session).unwrap();
        }
        assert_eq!(
            session.stage(),
            signing(SignStage::Verified),
            "write {write}"
        );
    }
    // The sweep reached a failed begin and a failed completion.
    assert!(seen.contains("not_started"), "{seen:?}");
    assert!(seen.contains("awaiting_human"), "{seen:?}");
}

/// The same for an enrollment, up to its published policy.
#[test]
#[trace("FR-004-AC-17", "FR-013-AC-3", "FR-012-AC-5")]
fn enrollment_stopped_at_any_write_is_never_stranded() {
    for write in 0.. {
        let bench = Bench::new();
        fault::fail_from(write);
        let result = bench.enrollment().and_then(|mut session| {
            let attempt = bench.begin(&mut session)?;
            bench.generate(&session, &attempt);
            let attempt = finish_generation(&mut session, &bench.tool, exited(0, None))?;
            if let Some(refusal) = attempt.refusal {
                return Err(refusal);
            }
            bench.publish(&mut session).map(drop)
        });
        fault::clear();
        let Err(error) = result else {
            break;
        };
        assert_eq!(error.code, ErrorCode::Storage, "write {write}: {error:?}");
        let entries = list(&bench.root).unwrap();
        let Some(entry) = entries.first() else {
            bench.ready();
            continue;
        };
        assert!(entry.refusal.is_none(), "write {write}: a partial session");
        let mut session = Session::open(&bench.root, entry.session_id).unwrap();
        if session.stage() != enrolling(EnrollStage::NotStarted) {
            reconcile(&mut session, &bench.tool, &bench.policy).unwrap();
        }
        match session.stage() {
            Stage::Enroll(EnrollStage::ReadyToPublish | EnrollStage::Publishing) => {
                bench.publish(&mut session).unwrap();
            }
            Stage::Enroll(EnrollStage::Published) => {}
            _ => {
                let id = entry.session_id;
                drop(session);
                archive(&bench.root, id).unwrap();
            }
        }
    }
}

/// PM-111: an interrupted archive leaves the session live and whole.
#[test]
#[trace("FR-004-AC-17", "FR-004-AC-22")]
fn an_interrupted_archive_leaves_the_session_live() {
    let signer = Signer::new();
    let session = signer.session();
    let id = session.record().session_id;
    let directory = session.directory().to_owned();
    drop(session);
    let before = contents(&directory);
    for write in 0.. {
        fault::fail_from(write);
        let result = archive(&signer.bench.root, id);
        fault::clear();
        let Err(error) = result else {
            break;
        };
        assert_eq!(kind(&error), (ErrorCode::Storage, ErrorLayer::Session));
        assert_eq!(contents(&directory), before);
    }
    assert!(!directory.exists());
}

/// PM-245, for a work ticket: Signet did not run or clamp its child, so the
/// completion records nothing verified once the window has closed.
#[test]
#[trace("FR-004-AC-26", "FR-004-AC-15", "FR-011-AC-2")]
fn a_work_ticket_completion_after_the_window_records_nothing_verified() {
    let signer = Signer::new();
    for guarded in [false, true] {
        let mut session = signer.session();
        let payload = session.payload_path();
        let signature = session.signature_path();
        let ticket = signer.begin(&mut session).unwrap();
        assert_eq!(signer.child(&payload), Some(0));
        let evidence = CompletionEvidence::observed(Some(0));
        let (tool, policy) = (&signer.bench.tool, &signer.bench.policy);
        let completed = if guarded {
            ticket.complete_guarded_at(tool, policy, evidence, &|| Ok(()), &signer.closed())
        } else {
            ticket.complete_at(tool, policy, evidence, &signer.closed())
        };
        assert_eq!(
            refused(completed),
            (ErrorCode::Policy, ErrorLayer::Request),
            "guarded {guarded}"
        );
        assert_eq!(session.stage(), signing(SignStage::ObservedSuccess));
        assert!(session.record().signing().unwrap().steps[0]
            .verified
            .is_none());
        assert!(signature.exists());
        assert_eq!(refused(response(&session)), INTERRUPTED);
    }
}

const NATIVE_FINGERPRINT: &str = "SHA256:/7pqKZiMC9mkXN3abor+4e2zWbpSkGi1xUmosuyIrm8";
const NATIVE_PUBLIC: &[u8] = include_bytes!("../../tests/fixtures/native-p256-sk.pub");

fn native_plan() -> EnrollmentPlan {
    EnrollmentPlan::admit(
        "operator",
        [
            KeyRequest {
                role: KeyRole::Companion,
                mode: SignerMode::Software,
                declared_class: default_class(SignerMode::Software),
                key_type: Some(KeyType::Mldsa44Ed25519),
            },
            KeyRequest::primary(SignerMode::MacosNative),
        ],
    )
    .unwrap()
}
/// A handle no key stands behind and the public fixture beside it.
fn native_files(base: &Path) -> (PathBuf, PathBuf) {
    let handle = base.join("handle");
    let public = base.join("handle.pub");
    std::fs::write(&handle, b"not a key").unwrap();
    std::fs::write(&public, NATIVE_PUBLIC).unwrap();
    (handle, public)
}

/// PM-037: a native identity that is not exactly the selected one leaves no
/// session.
#[test]
#[trace("FR-005-AC-15", "FR-005-AC-13")]
fn a_native_import_that_does_not_match_creates_no_session() {
    let mut bench = Bench::new();
    bench.tool.granted = vec![
        (KeyType::Mldsa44Ed25519, SignerMode::Software),
        (KeyType::EcdsaSk, SignerMode::MacosNative),
    ];
    let (handle, public) = native_files(&bench.base);
    let create = |fingerprint: &str| {
        create_enrollment(
            &bench.root,
            &bench.tool,
            &native_plan(),
            &bench.policy,
            Some(&NativeImport {
                handle: &handle,
                public_key: &public,
                identity_reference: "native-reference",
                expected_fingerprint: fingerprint,
            }),
            || Ok(()),
        )
    };
    let identity = (ErrorCode::Identity, ErrorLayer::Identity);
    let none = |result: Result<Session>| {
        assert_eq!(refused(result), identity);
        assert!(list(&bench.root).unwrap().is_empty());
    };
    none(create("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    std::fs::write(
        &public,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBd4cZWKfQ3q1j1lZfqkDhPUVQpU0V0S7cHjzYk3a7pQ\n",
    )
    .unwrap();
    none(create(NATIVE_FINGERPRINT));
    std::fs::write(&public, NATIVE_PUBLIC).unwrap();
    std::fs::remove_file(&handle).unwrap();
    link_file(&public, &handle).unwrap();
    none(create(NATIVE_FINGERPRINT));

    std::fs::remove_file(&handle).unwrap();
    std::fs::write(&handle, b"not a key").unwrap();
    let session = create(NATIVE_FINGERPRINT).unwrap();
    assert_eq!(session.stage(), enrolling(EnrollStage::NotStarted));
}

#[cfg(unix)]
use std::os::unix::fs::symlink as link_file;
#[cfg(windows)]
use std::os::windows::fs::symlink_file as link_file;

#[cfg(unix)]
mod image;

/// What a child left that cannot be read is the artifact's or identity's
/// fault, never a storage fault.
#[test]
#[trace("FR-004-AC-6", "FR-012-AC-6")]
fn an_unreadable_child_artifact_is_not_a_storage_fault() {
    let signer = Signer::new();
    for blocked in ["directory", "symlink"] {
        let mut session = signer.session();
        let signature = session.signature_path();
        let ticket = signer.begin(&mut session).unwrap();
        if blocked == "directory" {
            std::fs::create_dir(&signature).unwrap();
        } else {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&signer.bench.base, &signature).unwrap();
            #[cfg(windows)]
            std::os::windows::fs::symlink_dir(&signer.bench.base, &signature).unwrap();
        }
        let refusal = match signer.finish(ticket, exited(0, None)) {
            Ok(attempt) => attempt.refusal.expect(blocked),
            Err(error) => error,
        };
        assert_eq!(
            kind(&refusal),
            (ErrorCode::Artifact, ErrorLayer::Session),
            "{blocked}"
        );
    }
    for path in [Checkpoint::key_path, Checkpoint::public_path] {
        let bench = Bench::new();
        let mut session = bench.enrollment().unwrap();
        let attempt = bench.begin(&mut session).unwrap();
        bench.generate(&session, &attempt);
        let artifact = path(&session, KeyRole::Primary);
        std::fs::remove_file(&artifact).unwrap();
        std::fs::create_dir(&artifact).unwrap();
        let attempt = finish_generation(&mut session, &bench.tool, exited(0, None)).unwrap();
        assert_ne!(attempt.refusal.unwrap().code, ErrorCode::Storage);
    }
}

/// A window that closes between the saved begin and the start of the child is
/// the request's refusal.
#[test]
#[trace("FR-004-AC-15", "FR-004-AC-16")]
fn a_window_that_closes_before_the_child_starts_is_a_request_refusal() {
    let signer = Signer::new();
    let mut session = signer.session();
    let ticket = signer.begin(&mut session).unwrap();
    let attempt = finish_step(
        ticket,
        &signer.bench.tool,
        &signer.bench.policy,
        ChildOutcome::NotSpawned,
        &signer.closed(),
    )
    .unwrap();
    assert_eq!(
        kind(&attempt.refusal.unwrap()),
        (ErrorCode::Policy, ErrorLayer::Request)
    );
    assert_eq!(session.stage(), signing(SignStage::NotStarted));
}
