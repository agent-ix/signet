// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The guards of both machines. Each reads its facts again and, when they hold,
//! builds the value that moves a saved record. Those values have private fields
//! and are neither copied nor decoded, so no other code can record a transition.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use uuid::Uuid;

use super::same_tool;
use crate::acceptance::{presence_refusal, window_open, ReceiverClock};
use crate::attempt::{ChildOutcome, FailureClass};
use crate::capability::SignerCapability;
use crate::enrollment::{EnrolledKey, Enrollment, PublicKey};
use crate::grading::{RoleEvidence, RoleInput, RunOutput, SignatureObservation};
use crate::identity::{
    check_identity, signer_line, IdentityPolicy, IdentitySnapshot, ImportedIdentity, KeyReferences,
    LocalPolicy, NativeImport, PolicyState, ReceiverEnrollment,
};
use crate::keys::{KeyRole, KeyType, SignerMode};
use crate::openssh::{OpenSsh, Verification};
use crate::session::{
    lifecycle, read_artifact, read_bounded, EnrollStage, EnrollStep, Operation, OperatorAction,
    Provenance, PublicationIntent, Session, SignStage, Stage, StepKey,
};
use crate::statement::{digest, SignerKey, Statement, MAX_SIGNATURE};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Declare one evidence value: private fields, one read of all of them.
macro_rules! evidence {
    ($(#[$doc:meta])* $name:ident { $($field:ident: $kind:ty),* }) => {
        $(#[$doc])*
        #[must_use]
        pub(crate) struct $name {
            operation_id: Uuid,
            $($field: $kind,)*
        }
        impl $name {
            /// The attempt this evidence belongs to, and what it records.
            pub(crate) fn into_parts(self) -> (Uuid, ($($kind,)*)) {
                (self.operation_id, ($(self.$field,)*))
            }
        }
    };
}

evidence!(
    /// An attempt admitted by every begin check.
    Begun {
        action: OperatorAction
    }
);
evidence!(
    /// The operating system did not start this invocation's child.
    NotSpawned {}
);
evidence!(
    /// How an attempt's child ended, or that nobody will ever know.
    ChildEnded {
        command_exit: Option<i32>,
        class: Option<FailureClass>,
        known: bool,
        action: Option<OperatorAction>
    }
);
evidence!(
    /// The attempt left no artifact.
    ArtifactAbsent {}
);
evidence!(
    /// A signature that does not count.
    Rejected {
        signature_digest: String,
        verification: Box<Verification>
    }
);
evidence!(
    /// A verified signature with later steps still to sign.
    StepVerified {
        signature_digest: String,
        verification: Box<Verification>
    }
);
evidence!(
    /// The verified signature that completes the set.
    SetVerified {
        signature_digest: String,
        verification: Box<Verification>
    }
);
evidence!(
    /// An explicit retry of a step that left no signature.
    RetryAdmitted {}
);
evidence!(
    /// A generated identity with later keys still to enroll.
    StepIdentity { found: Box<StepKey> }
);
evidence!(
    /// The generated identity that completes the enrollment.
    Identity { found: Box<StepKey> }
);
evidence!(
    /// An exact existing native identity, observed again at its step.
    Imported { found: Box<StepKey> }
);
evidence!(
    /// A new publication into a fresh directory.
    PublishAdmitted {
        intent: PublicationIntent
    }
);
evidence!(
    /// Whether every intended policy file exists.
    Published { complete: bool }
);

fn interrupted(message: &'static str) -> Error {
    Error::new(ErrorCode::Interrupted, ErrorLayer::Session, message)
}
fn identity_refusal(message: &'static str) -> Error {
    Error::new(ErrorCode::Identity, ErrorLayer::Identity, message)
}
fn require_awaiting(session: &Session) -> Result<()> {
    match session.stage() {
        Stage::Sign(SignStage::AwaitingHuman) | Stage::Enroll(EnrollStage::AwaitingHuman) => Ok(()),
        _ => Err(interrupted("no attempt is awaiting a result")),
    }
}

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
    /// The local handle of this step's key; never part of the public API.
    pub(crate) fn handle(&self) -> &Path {
        &self.key.handle
    }
    pub(super) fn has_companion(&self) -> bool {
        self.enrollment.keys().companion().is_some()
    }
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
pub(super) fn preflight(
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

/// What the inspection of the current attempt's signature found.
pub(super) struct Inspected {
    operation_id: Uuid,
    signature: Option<Signed>,
}
struct Signed {
    signature_digest: String,
    verification: Box<Verification>,
    refusal: Option<Error>,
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
#[implements(
    "FR-003-AC-1",
    "FR-003-AC-6",
    "FR-004-AC-19",
    "FR-015-AC-9",
    "FR-018-AC-10"
)]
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
    crate::native::check(
        receiver.primary_mode(),
        enrolled.role,
        payload,
        namespace,
        signature,
    )?;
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
pub(super) fn inspect(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<Inspected> {
    let operation_id = session.record().operation_id;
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
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Inspected {
                operation_id,
                signature: None,
            })
        }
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
    Ok(Inspected {
        operation_id,
        signature: Some(Signed {
            signature_digest: digest(&signature),
            verification: Box::new(verification),
            refusal,
        }),
    })
}

/// A policy directory that may receive a new signer enrollment.
#[implements("FR-005-AC-5", "FR-005-AC-13")]
pub(super) fn require_fresh(policy: &LocalPolicy) -> Result<()> {
    if matches!(policy.observe(), PolicyState::Absent) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Policy,
        ErrorLayer::Policy,
        "the policy directory is already in use; select a fresh one",
    ))
}

pub(super) fn current_step(session: &Session) -> Result<EnrollStep> {
    let work = session.record().enrolling()?;
    work.current()
        .and_then(|index| work.steps.get(index))
        .cloned()
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "every planned key is already recorded",
            )
        })
}

/// The facts every enrollment step reads again before it acts.
#[implements("FR-004-AC-19", "FR-005-AC-12", "FR-013-AC-2")]
pub(super) fn step_guard(
    session: &Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> Result<(EnrollStep, SignerCapability)> {
    session.record().enrolling()?;
    lifecycle::require(session.stage(), Operation::GenerateOrImport)?;
    if !same_tool(&session.record().provenance, tool) {
        return Err(Error::new(
            ErrorCode::Unavailable,
            ErrorLayer::Tool,
            "selected tool differs from session provenance",
        ));
    }
    let step = current_step(session)?;
    let capability = tool.signer_capability(step.key_type, step.mode)?;
    session.check_artifacts()?;
    require_fresh(policy)?;
    Ok((step, capability))
}

/// Check one key as the enrolled key of a step.
#[implements(
    "FR-013-AC-1",
    "FR-015-AC-4",
    "FR-015-AC-5",
    "FR-005-AC-3",
    "FR-012-AC-6",
    "FR-018-AC-6"
)]
pub(super) fn observe_key(
    tool: &OpenSsh,
    principal: &str,
    step: &EnrollStep,
    references: KeyReferences,
) -> Result<StepKey> {
    let bytes = read_bounded(&references.public_key, ErrorLayer::Identity)
        .map_err(|_| identity_refusal("public identity cannot be read"))?;
    let (key_type, fingerprint) = tool.observe_public_key(&references.public_key)?;
    if *key_type.get() != step.key_type {
        return Err(identity_refusal(
            "public key type differs from the planned key type",
        ));
    }
    let passphrase_protected = match references.native_identity {
        None if step.mode.platform_key() => {
            crate::native::reference(&references.handle, step.mode, principal, &bytes)?;
            false
        }
        // A native handle is never opened.
        Some(_) => false,
        None => tool.passphrase_protected(&references.handle)?,
    };
    if step.role == KeyRole::Companion && !passphrase_protected {
        return Err(identity_refusal(
            "the companion key opens without a passphrase; archive and enroll again",
        ));
    }
    Ok(StepKey {
        public_key_digest: digest(&bytes),
        key: EnrolledKey {
            public: PublicKey {
                role: step.role,
                mode: step.mode,
                key_type: step.key_type,
                declared_class: step.declared_class,
                fingerprint: fingerprint.get().clone(),
                allowed_signers_line: signer_line(principal, &references.public_key)?,
            },
            handle: references.handle,
            public_key: references.public_key,
            native_identity: references.native_identity,
            passphrase_protected,
        },
    })
}

/// Every begin check of a signing step, against the prepared selection.
#[implements("FR-004-AC-15", "FR-004-AC-16", "FR-013-AC-2")]
pub(super) fn begin_sign(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
    check: &dyn Fn() -> Result<()>,
    clock: &dyn ReceiverClock,
) -> Result<(Begun, SignSelection, SignerCapability)> {
    let (actual, capability) = preflight(session, tool, policy, clock)?;
    if actual != *selection {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Session,
            "prepared selection differs from this operation",
        ));
    }
    check()?;
    let begun = Begun {
        operation_id: actual.operation_id,
        action,
    };
    Ok((begun, actual, capability))
}

/// A completion counts only for the attempt its ticket was admitted for.
#[implements("FR-011-AC-2")]
pub(super) fn ticket_ended(
    session: &Session,
    selection: &SignSelection,
    command_exit: Option<i32>,
    class: Option<FailureClass>,
    known: bool,
    action: Option<OperatorAction>,
) -> Result<ChildEnded> {
    let record = session.record();
    if record.stage() != Stage::Sign(SignStage::AwaitingHuman)
        || record.session_id != selection.session_id
        || record.operation_id != selection.operation_id
        || record.signing()?.request_digest != selection.request_digest
    {
        return Err(interrupted("work ticket is no longer current"));
    }
    Ok(ChildEnded {
        operation_id: record.operation_id,
        command_exit,
        class,
        known,
        action,
    })
}

/// The runner reported that it started no child.
#[implements("FR-004-AC-16")]
pub(super) fn child_not_spawned(session: &Session, outcome: ChildOutcome) -> Result<NotSpawned> {
    require_awaiting(session)?;
    if outcome != ChildOutcome::NotSpawned {
        return Err(interrupted("a child was started"));
    }
    Ok(NotSpawned {
        operation_id: session.record().operation_id,
    })
}

/// How this invocation's own generation child ended.
#[implements("FR-005-AC-16")]
pub(super) fn generation_ended(session: &Session, outcome: ChildOutcome) -> Result<ChildEnded> {
    require_awaiting(session)?;
    session.record().enrolling()?;
    let (command_exit, class, known) = match outcome {
        ChildOutcome::Exited { code, class } => (Some(code), class, true),
        ChildOutcome::Signalled { .. } | ChildOutcome::TimedOut | ChildOutcome::Lost => {
            (None, None, false)
        }
        ChildOutcome::NotSpawned => return Err(interrupted("no child was started")),
    };
    Ok(ChildEnded {
        operation_id: session.record().operation_id,
        command_exit,
        class,
        known,
        action: None,
    })
}

/// An attempt still awaiting the human has no live owner once this process
/// holds the session lock.
#[implements("FR-004-AC-9")]
pub(super) fn abandoned(session: &Session) -> Result<ChildEnded> {
    require_awaiting(session)?;
    Ok(ChildEnded {
        operation_id: session.record().operation_id,
        command_exit: None,
        class: None,
        known: false,
        action: None,
    })
}

/// What an inspected attempt allows to be recorded.
pub(super) enum Finding {
    Absent(ArtifactAbsent),
    Rejected(Rejected, Error),
    Step(StepVerified),
    Set(SetVerified),
}

/// Decide what to record. The last signature completes the set only while the
/// window is open, unless this invocation ran the child itself with a wait that
/// ends at the window.
#[implements("FR-004-AC-9", "FR-004-AC-24", "FR-004-AC-26", "FR-015-AC-8")]
pub(super) fn judge(
    session: &Session,
    inspected: Inspected,
    own_child: bool,
    clock: &dyn ReceiverClock,
) -> Result<Finding> {
    let operation_id = inspected.operation_id;
    let Some(signed) = inspected.signature else {
        return Ok(Finding::Absent(ArtifactAbsent { operation_id }));
    };
    let Signed {
        signature_digest,
        verification,
        refusal,
    } = signed;
    if let Some(refusal) = refusal {
        let rejected = Rejected {
            operation_id,
            signature_digest,
            verification,
        };
        return Ok(Finding::Rejected(rejected, refusal));
    }
    let work = session.record().signing()?;
    if work.current().is_some_and(|i| i + 1 < work.steps.len()) {
        return Ok(Finding::Step(StepVerified {
            operation_id,
            signature_digest,
            verification,
        }));
    }
    if !own_child {
        require_open(work.request.statement(), clock)?;
    }
    Ok(Finding::Set(SetVerified {
        operation_id,
        signature_digest,
        verification,
    }))
}

/// Admit a retry: a failed or unknown attempt that left no signature, its
/// claim and artifacts intact and its window open.
#[implements("FR-004-AC-15", "FR-004-AC-21", "FR-013-AC-2")]
pub(super) fn retry_admitted(
    session: &Session,
    clock: &dyn ReceiverClock,
) -> Result<RetryAdmitted> {
    let work = session.record().signing()?;
    lifecycle::require(session.stage(), Operation::Retry)?;
    session.check_request_claim()?;
    require_open(work.request.statement(), clock)?;
    require_no_signature(session)?;
    session.check_artifacts()?;
    Ok(RetryAdmitted {
        operation_id: session.record().operation_id,
    })
}

/// One generation attempt of the current step, with nothing to overwrite.
#[implements("FR-004-AC-7", "FR-005-AC-4", "FR-005-AC-16")]
pub(super) fn generation_admitted(
    session: &Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
    action: OperatorAction,
) -> Result<(Begun, EnrollStep, SignerCapability)> {
    let (step, capability) = step_guard(session, tool, policy)?;
    for path in [session.key_path(step.role), session.public_path(step.role)] {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "key artifacts already exist; generation will not overwrite",
            ));
        }
    }
    let begun = Begun {
        operation_id: session.record().operation_id,
        action,
    };
    Ok((begun, step, capability))
}

/// The identity of a step; the whole list must form an enrollment once
/// complete. Returns whether this step is the last.
fn completes(session: &Session, found: &StepKey) -> Result<bool> {
    let work = session.record().enrolling()?;
    let mut keys: Vec<_> = work
        .steps
        .iter()
        .filter_map(|step| step.identity.as_ref().map(|found| found.key.clone()))
        .collect();
    keys.push(found.key.clone());
    let last = keys.len() == work.steps.len();
    if last {
        Enrollment::new(&work.principal, keys).map_err(|error| error.at(ErrorLayer::Identity))?;
    }
    Ok(last)
}

/// What a generation left to record.
pub(super) enum Generated {
    Absent(ArtifactAbsent),
    Step(StepIdentity),
    Last(Identity),
}

/// Observe the current step's generated key.
#[implements("FR-004-AC-2", "FR-004-AC-8", "FR-004-AC-9", "NFR-001-AC-1")]
pub(super) fn generated_identity(session: &Session, tool: &OpenSsh) -> Result<Generated> {
    let step = current_step(session)?;
    let operation_id = session.record().operation_id;
    let paths = [session.key_path(step.role), session.public_path(step.role)];
    session.check_artifacts()?;
    if paths.iter().any(|path| {
        matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }) {
        return Ok(Generated::Absent(ArtifactAbsent { operation_id }));
    }
    let unusable = || identity_refusal("generated key files are changed, unreadable or symlinked");
    session.seal(&paths).map_err(|_| unusable())?;
    let [handle, public_key] =
        paths.map(|path| std::fs::canonicalize(path).map_err(|_| unusable()));
    let principal = &session.record().enrolling()?.principal;
    let found = observe_key(
        tool,
        principal,
        &step,
        KeyReferences {
            handle: handle?,
            public_key: public_key?,
            native_identity: None,
        },
    )?;
    let last = completes(session, &found)?;
    let found = Box::new(found);
    Ok(if last {
        Generated::Last(Identity {
            operation_id,
            found,
        })
    } else {
        Generated::Step(StepIdentity {
            operation_id,
            found,
        })
    })
}

/// Observe the planned native identity again at its step.
#[implements("FR-005-AC-14", "FR-005-AC-15", "FR-013-AC-2")]
pub(super) fn imported_identity(
    session: &Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> Result<Imported> {
    let (step, _) = step_guard(session, tool, policy)?;
    let reference = step
        .import
        .clone()
        .ok_or_else(|| identity_refusal("this step generates its key"))?;
    let observed = ImportedIdentity::observe(
        tool,
        &NativeImport {
            handle: &reference.handle,
            public_key: &reference.public_key,
            identity_reference: &reference.identity_reference,
            expected_fingerprint: &reference.fingerprint,
        },
    )?;
    let principal = &session.record().enrolling()?.principal;
    let found = observe_key(tool, principal, &step, observed.into_parts())?;
    if !completes(session, &found)? {
        return Err(identity_refusal("a native key is the last key enrolled"));
    }
    Ok(Imported {
        operation_id: session.record().operation_id,
        found: Box::new(found),
    })
}

/// A new publication needs a fresh directory; a continued one, the same
/// directory. The caller holds the directory's lock.
#[implements("FR-004-AC-10", "FR-005-AC-5", "FR-013-AC-2")]
pub(super) fn publish_admitted(
    session: &Session,
    policy: &LocalPolicy,
    directory: PathBuf,
    enrollment: &Enrollment,
) -> Result<Option<PublishAdmitted>> {
    match &session.record().enrolling()?.publication {
        Some(intent) if intent.directory != directory => Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Policy,
            "publication target cannot change",
        )),
        Some(_) => Ok(None),
        None => {
            require_fresh(policy)?;
            Ok(Some(PublishAdmitted {
                operation_id: session.record().operation_id,
                intent: PublicationIntent {
                    directory,
                    allowed_signers_digest: enrollment.allowed_signers_digest().to_owned(),
                },
            }))
        }
    }
}

/// Compare the intended policy files with the directory, writing the absent
/// ones when `write` is set.
#[implements("FR-004-AC-10", "FR-004-AC-17")]
pub(super) fn published(
    session: &Session,
    policy: &LocalPolicy,
    enrollment: &Enrollment,
    write: bool,
) -> Result<Published> {
    let complete = policy.intended_files(enrollment, write)?;
    Ok(Published {
        operation_id: session.record().operation_id,
        complete,
    })
}
