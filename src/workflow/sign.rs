// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Signing one step at a time: preflight, durable admission, one child, and
//! verification of exactly that step's signature.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ix_trace_rs::implements;
use uuid::Uuid;

use super::{same_tool, Attempt};
use crate::acceptance::{presence_refusal, window_open, ReceiverClock, SystemClock};
use crate::attempt::{self, ChildOutcome, FailureClass};
use crate::capability::SignerCapability;
use crate::enrollment::{EnrolledKey, Enrollment};
use crate::grading::{RoleEvidence, RoleInput, RunOutput, SignatureObservation};
use crate::identity::{check_identity, IdentityPolicy, IdentitySnapshot, ReceiverEnrollment};
use crate::keys::{KeyRole, KeyType, SignerMode};
use crate::openssh::{KeyUse, OpenSsh, Verification};
use crate::session::{
    lifecycle, read_artifact, Operation, OperatorAction, Provenance, Session, SignStage, Stage,
};
use crate::statement::{digest, SignerKey, Statement, MAX_SIGNATURE};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Validated immutable selection of one step; preparation alone never permits
/// key use.
#[derive(Debug, Eq, PartialEq)]
pub struct SignSelection {
    session_id: Uuid,
    operation_id: Uuid,
    request_digest: String,
    bytes: Vec<u8>,
    public_key: Vec<u8>,
    namespace: String,
    expires_at: Option<u64>,
    key: EnrolledKey,
    enrollment: Enrollment,
    provenance: Provenance,
}
impl SignSelection {
    /// Exact common canonical Request bytes.
    #[implements("FR-011-AC-1", "FR-011-AC-3")]
    pub fn signing_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Selected public OpenSSH record; this is not a private key handle.
    #[implements("FR-011-AC-3")]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    /// Exact independently enrolled fingerprint of this step's key.
    #[implements("FR-011-AC-3")]
    pub fn fingerprint(&self) -> &str {
        &self.key.public.fingerprint
    }
    /// Common namespace selected by the request purpose.
    #[implements("FR-011-AC-3")]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    /// Enrolled key type of this step's key.
    pub fn key_type(&self) -> KeyType {
        self.key.public.key_type
    }
    /// Declared route, independent of native trust or key possession.
    #[implements("FR-011-AC-6")]
    pub fn mode(&self) -> SignerMode {
        self.key.public.mode
    }
    /// The part this step's key plays.
    pub fn role(&self) -> KeyRole {
        self.key.public.role
    }
    /// End of the request window, in Unix seconds, when it has one.
    #[implements("FR-004-AC-15")]
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }
}

#[implements("FR-004-AC-15")]
pub(super) fn require_open(statement: &Statement, clock: &dyn ReceiverClock) -> Result<()> {
    if window_open(statement, clock.now()?) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Policy,
        ErrorLayer::Request,
        "the request window is closed; create a new request",
    ))
}

/// Refuse a signature already at the current attempt's path.
#[implements("FR-004-AC-18")]
pub(super) fn require_no_signature(session: &Session) -> Result<()> {
    let path = session.signature_path();
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::new(
            ErrorCode::Artifact,
            ErrorLayer::Session,
            format!(
                "a signature already exists at {}; archive this session",
                path.display()
            ),
        )),
    }
}

/// Every check of the current step before the begin transition, ending with the
/// signer capability begin and signing require. Writes nothing.
#[implements(
    "FR-004-AC-3",
    "FR-004-AC-8",
    "FR-004-AC-12",
    "FR-004-AC-13",
    "FR-004-AC-15",
    "FR-005-AC-12",
    "FR-011-AC-1",
    "FR-012-AC-4",
    "FR-013-AC-2",
    "FR-015-AC-7"
)]
fn preflight(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    clock: &dyn ReceiverClock,
) -> Result<(SignSelection, SignerCapability)> {
    let record = session.record();
    let work = record.signing()?;
    lifecycle::require(record.stage(), Operation::Sign)?;
    session.check_request_claim()?;
    let identity = |message| Error::new(ErrorCode::Identity, ErrorLayer::Identity, message);
    if !same_tool(&record.provenance, tool) {
        return Err(identity("selected tool differs from session provenance"));
    }
    require_open(work.request.statement(), clock)?;
    session.check_artifacts()?;
    require_no_signature(session)?;
    let statement = work.request.statement().fields();
    if statement.signers != work.enrollment.signers()
        || statement.principal != work.enrollment.principal()
    {
        return Err(identity(
            "request does not select the enrolled principal and signers",
        ));
    }
    let key = work
        .current()
        .and_then(|index| work.enrollment.keys().iter().nth(index))
        .ok_or_else(|| identity("no key remains to sign"))?;
    let capability = tool.signer_capability(key.public.key_type, key.public.mode)?;
    check_identity(&work.enrollment, tool)?;
    if policy.snapshot()?.enrollment != work.enrollment {
        return Err(identity(
            "current policy differs from the selected signing identity",
        ));
    }
    let bytes = work.request.signing_bytes()?;
    let public_key = crate::session::read_bounded(&key.public_key, ErrorLayer::Identity)
        .map_err(|_| identity("public identity cannot be read"))?;
    let selection = SignSelection {
        session_id: record.session_id,
        operation_id: record.operation_id,
        request_digest: work.request_digest.clone(),
        namespace: statement.purpose.namespace().to_owned(),
        expires_at: statement.expires_at,
        bytes,
        public_key,
        key: key.clone(),
        enrollment: work.enrollment.clone(),
        provenance: record.provenance.clone(),
    };
    Ok((selection, capability))
}

/// The agent route signs one-key sets only: a companion has its own step at the
/// local terminal.
#[implements("FR-011-AC-6")]
fn require_one_key(selection: &SignSelection) -> Result<()> {
    if selection.enrollment.keys().companion().is_some() {
        return Err(Error::new(
            ErrorCode::Unavailable,
            ErrorLayer::Session,
            "the agent route signs one-key requests only",
        ));
    }
    Ok(())
}

/// Run the shared preflight without beginning an attempted operation.
#[implements("FR-011-AC-1", "FR-011-AC-2")]
pub fn prepare_sign(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<SignSelection> {
    let (selection, _) = preflight(session, tool, policy, &SystemClock)?;
    require_one_key(&selection)?;
    Ok(selection)
}

/// Exclusive, nonserializable authority for one already checkpointed attempt.
///
/// Dropping this value does not perform I/O or undo the durable Begin. Resume
/// may inspect an artifact, but cannot issue another ticket for that attempt.
#[must_use]
pub struct WorkTicket<'s> {
    session: &'s mut Session,
    selection: SignSelection,
    capability: SignerCapability,
}

/// Repeat preflight and durably record Begin before returning any work authority.
#[implements("FR-011-AC-1", "FR-011-AC-2", "FR-004-AC-1", "FR-004-AC-7")]
pub fn begin_sign_work<'s>(
    session: &'s mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
) -> Result<WorkTicket<'s>> {
    begin_sign_work_guarded(session, tool, policy, selection, action, &|| Ok(()))
}

/// Admit work with an embedding consumer's nonblocking cancellation/deadline check.
/// The final check after preflight is the admission linearization point. A
/// caller must recheck before using authority and complete unknown on refusal,
/// retaining any independently observed child exit during cleanup.
#[implements(
    "FR-011-AC-1",
    "FR-011-AC-2",
    "FR-011-AC-5",
    "FR-004-AC-1",
    "FR-004-AC-7"
)]
pub fn begin_sign_work_guarded<'s>(
    session: &'s mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
    check: &dyn Fn() -> Result<()>,
) -> Result<WorkTicket<'s>> {
    require_one_key(selection)?;
    admit(
        session,
        tool,
        policy,
        selection,
        action,
        check,
        &SystemClock,
    )
}

/// The one begin commit of a signing step.
#[implements("FR-004-AC-15", "FR-004-AC-16", "FR-013-AC-2")]
pub(super) fn admit<'s>(
    session: &'s mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
    check: &dyn Fn() -> Result<()>,
    clock: &dyn ReceiverClock,
) -> Result<WorkTicket<'s>> {
    let (actual, capability) = preflight(session, tool, policy, clock)?;
    if actual != *selection {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Session,
            "prepared selection differs from this operation",
        ));
    }
    check()?;
    session.write_attempt_request()?;
    session.commit(|record| record.begin(action))?;
    Ok(WorkTicket {
        session,
        selection: actual,
        capability,
    })
}

#[implements("FR-011-AC-2", "FR-011-AC-5", "FR-004-AC-5")]
fn guarded_failure(mut evidence: CompletionEvidence, error: Error) -> CompletionEvidence {
    let cancelled = error.code == ErrorCode::Cancelled;
    evidence.failure = Some(error);
    if cancelled {
        evidence.with_operator_action(OperatorAction::CancelAttempted)
    } else {
        evidence
    }
}

/// Child observation and attempt certainty, with one independently stored exit.
pub struct CompletionEvidence {
    command_exit: Option<i32>,
    class: Option<FailureClass>,
    failure: Option<Error>,
    operator_action: Option<OperatorAction>,
}
impl CompletionEvidence {
    /// Observe a completed child; verification remains a separate decision.
    #[implements("FR-011-AC-2")]
    pub fn observed(command_exit: Option<i32>) -> Self {
        Self {
            command_exit,
            class: None,
            failure: None,
            operator_action: None,
        }
    }
    /// Preserve an uncertain attempt and its original safe failure.
    #[implements("FR-011-AC-2", "FR-011-AC-5")]
    pub fn unknown(command_exit: Option<i32>, failure: Error) -> Self {
        Self {
            failure: Some(failure),
            ..Self::observed(command_exit)
        }
    }
    /// Record an actual operator report independently of native/child outcomes.
    #[implements("FR-011-AC-2", "FR-004-AC-5")]
    pub fn with_operator_action(mut self, action: OperatorAction) -> Self {
        self.operator_action = Some(action);
        self
    }
    /// What the local runner saw of its own child.
    pub(super) fn of_child(outcome: ChildOutcome) -> Self {
        match outcome {
            ChildOutcome::Exited { code, class } => Self {
                class,
                ..Self::observed(Some(code))
            },
            ChildOutcome::NotSpawned
            | ChildOutcome::Signalled { .. }
            | ChildOutcome::TimedOut
            | ChildOutcome::Lost => Self::unknown(None, outcome.refusal()),
        }
    }
}

impl WorkTicket<'_> {
    /// The signer capability this attempt was admitted with.
    pub fn capability(&self) -> &SignerCapability {
        &self.capability
    }

    /// Reconcile an observed completion only if cancellation/deadline still allows
    /// commit after all blocking inspection. Unknown completion never reconciles.
    /// The post-inspection check linearizes success; persistence is nonpreemptible.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-5",
        "FR-004-AC-9"
    )]
    pub fn complete_guarded(
        mut self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        if evidence.failure.is_some() {
            return self.complete(tool, policy, evidence);
        }
        if let Err(error) = check() {
            return self.complete(tool, policy, guarded_failure(evidence, error));
        }
        let inspected = inspect(self.session, tool, policy);
        if let Err(error) = check() {
            return self.complete(tool, policy, guarded_failure(evidence, error));
        }
        let inspected = match inspected {
            Ok(inspected) => inspected,
            Err(error) => return self.complete(tool, policy, guarded_failure(evidence, error)),
        };
        self.persist(evidence)?;
        apply(self.session, inspected, true, &SystemClock)?.refusal()
    }

    /// Consume one completion. Unknown outcomes never automatically reconcile.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-2",
        "FR-004-AC-5",
        "FR-004-AC-9"
    )]
    pub fn complete(
        mut self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
    ) -> Result<()> {
        self.persist(evidence)?;
        settle(self.session, tool, policy, true, &SystemClock)?.refusal()
    }

    #[cfg(test)]
    pub(super) fn session_under_test(&mut self) -> &mut Session {
        self.session
    }

    /// Save how the child ended; an uncertain end then returns its failure.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-5",
        "FR-004-AC-9"
    )]
    pub(super) fn persist(&mut self, evidence: CompletionEvidence) -> Result<()> {
        let session = &mut *self.session;
        let record = session.record();
        if record.stage() != Stage::Sign(SignStage::AwaitingHuman)
            || record.session_id != self.selection.session_id
            || record.operation_id != self.selection.operation_id
            || record.signing()?.request_digest != self.selection.request_digest
        {
            return Err(Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "work ticket is no longer current",
            ));
        }
        let known = evidence.failure.is_none();
        let saved = session.commit(|record| {
            if let Some(action) = evidence.operator_action {
                record.report(action)?;
            }
            record.child_ended(evidence.command_exit, evidence.class, known)
        });
        if let Some(original) = evidence.failure {
            if let Err(mut storage) = saved {
                storage
                    .context
                    .insert("operation_failure".into(), original.code.as_str().into());
                return Err(storage);
            }
            return Err(original);
        }
        saved
    }
}

/// What the inspection of the current attempt's signature found.
pub(super) enum Inspected {
    Absent,
    Signature {
        signature_digest: String,
        verification: Box<Verification>,
        refusal: Option<Error>,
    },
}

/// What applying an inspection did.
pub(super) enum Settled {
    Absent,
    Verified,
    Rejected(Error),
}
impl Settled {
    fn refusal(self) -> Result<()> {
        match self {
            Self::Absent | Self::Verified => Ok(()),
            Self::Rejected(error) => Err(error),
        }
    }
}

/// Why one step's signature does not count, from the observed facts of its role.
/// Strength is the receiver's rule and refuses nothing here.
#[implements("FR-003-AC-2", "FR-003-AC-14", "FR-013-AC-7", "FR-015-AC-9")]
pub(super) fn step_refusal(
    observed: &SignatureObservation,
    signers: &[SignerKey],
    mode: SignerMode,
) -> Option<Error> {
    let refused = |code, message| Some(Error::new(code, ErrorLayer::Identity, message));
    if !observed.signature_valid {
        refused(ErrorCode::Signature, "the signature does not verify")
    } else if signers.iter().any(|signer| {
        signer.role != observed.role && Some(&signer.fingerprint) == observed.fingerprint.as_ref()
    }) {
        refused(
            ErrorCode::Identity,
            "the signature was made by the other enrolled key",
        )
    } else if !observed.key_type_matches {
        refused(
            ErrorCode::Identity,
            "the signature's key type is not the enrolled one",
        )
    } else if !observed.principal_trusted {
        refused(
            ErrorCode::Signature,
            "the signature is not by the enrolled key",
        )
    } else if !observed.required_flags_met {
        Some(presence_refusal(mode, observed.flags))
    } else {
        None
    }
}

/// Verify the bytes of one step's signature with the selected tool.
#[implements("FR-003-AC-1", "FR-003-AC-6", "FR-004-AC-19", "FR-015-AC-9")]
pub(super) fn verify_step(
    tool: &OpenSsh,
    snapshot: &IdentitySnapshot,
    payload: &[u8],
    namespace: &str,
    index: usize,
    signature: &[u8],
) -> Result<(Verification, Option<Error>)> {
    let receiver = ReceiverEnrollment::of_signer(snapshot)?;
    let enrolled = receiver.roles().iter().nth(index).ok_or_else(|| {
        Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "no enrolled key for this step",
        )
    })?;
    if signature.len() > MAX_SIGNATURE || !signature.is_ascii() {
        return Err(Error::new(
            ErrorCode::Artifact,
            ErrorLayer::Session,
            "signature must be bounded ASCII OpenSSH text",
        ));
    }
    tool.recognize(enrolled.key_type)?;
    let principal = receiver.principal();
    let mut raw = tool.observe_raw(
        payload,
        signature,
        namespace,
        principal,
        receiver.allowed_signers(),
    )?;
    let observed = SignatureObservation::of_step(&RoleInput {
        enrolled: enrolled.clone(),
        evidence: RoleEvidence::observed(
            RunOutput {
                exit: raw.check_exit,
                stdout: raw.check_stdout.as_bytes(),
                stderr: raw.check_stderr.as_bytes(),
            },
            RunOutput {
                exit: raw.verify_exit,
                stdout: raw.verify_stdout.as_bytes(),
                stderr: raw.verify_stderr.as_bytes(),
            },
            namespace,
            principal,
        ),
    });
    raw.principal_trusted = observed.principal_trusted;
    let refusal = step_refusal(
        &observed,
        &snapshot.enrollment.signers(),
        receiver.primary_mode(),
    );
    Ok((raw, refusal))
}

/// Inspect the current attempt's signature. Writes nothing.
#[implements("FR-004-AC-3", "FR-004-AC-8", "FR-011-AC-2", "FR-012-AC-6")]
fn inspect(session: &Session, tool: &OpenSsh, policy: &dyn IdentityPolicy) -> Result<Inspected> {
    let path = session.signature_path();
    session.seal(std::slice::from_ref(&path))?;
    session.check_artifacts()?;
    let work = session.record().signing()?;
    let snapshot = policy.snapshot()?;
    if snapshot.enrollment != work.enrollment {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Policy,
            "current policy differs from immutable session identity",
        ));
    }
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Inspected::Absent),
        _ => {}
    }
    let signature = read_artifact(&path)?;
    let index = work.current().ok_or_else(|| {
        Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "no step is awaiting a signature",
        )
    })?;
    let (verification, refusal) = verify_step(
        tool,
        &snapshot,
        &work.request.signing_bytes()?,
        work.request.statement().fields().purpose.namespace(),
        index,
        &signature,
    )?;
    Ok(Inspected::Signature {
        signature_digest: digest(&signature),
        verification: Box::new(verification),
        refusal,
    })
}

/// Save what an inspection found. Without this invocation's own child, the last
/// step is recorded only while the window is open: a signature found later may
/// have been made after expiry.
#[implements("FR-004-AC-9", "FR-004-AC-24", "FR-004-AC-26", "FR-015-AC-8")]
fn apply(
    session: &mut Session,
    inspected: Inspected,
    own_child: bool,
    clock: &dyn ReceiverClock,
) -> Result<Settled> {
    match inspected {
        Inspected::Absent => {
            session.commit(crate::session::SessionRecord::artifact_absent)?;
            Ok(Settled::Absent)
        }
        Inspected::Signature {
            signature_digest,
            verification,
            refusal: Some(refusal),
        } => {
            session.commit(|record| record.signature_rejected(signature_digest, *verification))?;
            Ok(Settled::Rejected(refusal))
        }
        Inspected::Signature {
            signature_digest,
            verification,
            refusal: None,
        } => {
            let work = session.record().signing()?;
            let last = work.current().is_some_and(|i| i + 1 == work.steps.len());
            if last && !own_child {
                require_open(work.request.statement(), clock)?;
            }
            session.commit(|record| record.step_verified(signature_digest, *verification))?;
            Ok(Settled::Verified)
        }
    }
}

/// Inspect and save the current attempt's signature.
pub(super) fn settle(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    own_child: bool,
    clock: &dyn ReceiverClock,
) -> Result<Settled> {
    let inspected = inspect(session, tool, policy)?;
    apply(session, inspected, own_child, clock)
}

/// How long until the window ends, when it has an end.
fn window_left(expires_at: Option<u64>) -> Option<Duration> {
    expires_at.map(|end| {
        (UNIX_EPOCH + Duration::from_secs(end))
            .duration_since(SystemTime::now())
            .unwrap_or_default()
    })
}

/// Sign the current step once at the local terminal. The terminal is handed to
/// OpenSSH; its failure comes back as a typed result with the saved state.
///
/// A refusal decided before the child leaves the session unchanged and is the
/// returned error.
#[implements(
    "FR-004-AC-1",
    "FR-004-AC-2",
    "FR-004-AC-16",
    "FR-011-AC-1",
    "FR-012-AC-6",
    "NFR-001-AC-2",
    "NFR-001-AC-3",
    "FR-015-AC-8"
)]
pub fn sign_step(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    action: OperatorAction,
) -> Result<Attempt> {
    let clock = SystemClock;
    let (selection, _) = preflight(session, tool, policy, &clock)?;
    attempt::require_local_terminal()?;
    // A zero wait limit refuses before anything is saved.
    tool.attempt_deadline(None)?;
    let payload = session.payload_path();
    let ticket = admit(
        session,
        tool,
        policy,
        &selection,
        action,
        &|| Ok(()),
        &clock,
    )?;
    let command = tool.signing_command(
        ticket.capability(),
        KeyUse {
            mode: selection.mode(),
            key_type: selection.key_type(),
            handle: &selection.key.handle,
        },
        &payload,
        selection.namespace(),
    );
    let outcome = match command {
        Ok(command) => {
            let deadline = tool.attempt_deadline(window_left(selection.expires_at))?;
            attempt::run(command, deadline, std::io::stderr())
        }
        Err(_) => ChildOutcome::NotSpawned,
    };
    finish_step(ticket, tool, policy, outcome, &clock)
}

/// Record the end of this invocation's own child.
#[implements("FR-004-AC-16", "FR-012-AC-6")]
pub(super) fn finish_step(
    mut ticket: WorkTicket<'_>,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    outcome: ChildOutcome,
    clock: &dyn ReceiverClock,
) -> Result<Attempt> {
    let described = |mut error: Error| {
        error
            .context
            .insert("child_outcome".into(), format!("{outcome:?}"));
        error
    };
    if outcome == ChildOutcome::NotSpawned {
        let open = window_open(
            ticket.session.record().signing()?.request.statement(),
            clock.now()?,
        ) && window_left(ticket.selection.expires_at) != Some(Duration::ZERO);
        let session = &mut *ticket.session;
        session
            .commit(crate::session::SessionRecord::not_spawned)
            .map_err(described)?;
        let refusal = if open {
            outcome.refusal()
        } else {
            Error::new(
                ErrorCode::Policy,
                ErrorLayer::Request,
                "the request window closed before the child started",
            )
        };
        return Attempt::of(session, Some(outcome), Some(refusal));
    }
    let evidence = CompletionEvidence::of_child(outcome);
    let unknown = evidence.failure.is_some();
    match ticket.persist(evidence) {
        Ok(()) => {}
        Err(error) if unknown && error.code != ErrorCode::Storage => {}
        Err(error) => return Err(described(error)),
    }
    let session = &mut *ticket.session;
    let refusal = if unknown {
        // No automatic reconciliation of an uncertain attempt.
        Some(outcome.refusal())
    } else {
        match settle(session, tool, policy, true, clock) {
            Ok(Settled::Verified) => None,
            Ok(Settled::Absent) => Some(outcome.refusal()),
            Ok(Settled::Rejected(refusal)) => Some(refusal),
            Err(error) if error.code == ErrorCode::Storage => return Err(described(error)),
            Err(error) => Some(error),
        }
    };
    Attempt::of(session, Some(outcome), refusal)
}

/// Return a failed or unknown attempt that left no signature, by an explicit
/// human request. Nothing else in Signet calls this.
#[implements("FR-004-AC-15", "FR-004-AC-21", "FR-012-AC-4")]
pub fn retry(session: &mut Session) -> Result<()> {
    retry_at(session, &SystemClock)
}
#[implements("FR-004-AC-21", "FR-013-AC-2")]
pub(super) fn retry_at(session: &mut Session, clock: &dyn ReceiverClock) -> Result<()> {
    let work = session.record().signing()?;
    lifecycle::require(session.stage(), Operation::Retry)?;
    session.check_request_claim()?;
    require_open(work.request.statement(), clock)?;
    require_no_signature(session)?;
    session.check_artifacts()?;
    session.commit(crate::session::SessionRecord::retry)
}
