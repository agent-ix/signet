// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Version 2 of the session record: one shape per operation kind, an ordered
//! step list, and the only functions that move a record between states. Those
//! functions are private: a saved record moves only by an [`Evidence`] value a
//! guard built.
use std::path::PathBuf;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::lifecycle::{
    enroll_next, sign_next, AttemptOutcome, EnrollEvent, EnrollStage, OperationKind, SignEvent,
    SignStage, Stage,
};
use crate::attempt::FailureClass;
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::{EnrolledKey, Enrollment};
use crate::keys::{KeyRole, KeyType, SignerMode};
use crate::openssh::Verification;
use crate::statement::{digest, is_digest, validate_atom, Request};
use crate::workflow::guards::{
    ArtifactAbsent, Begun, ChildEnded, Identity, Imported, NotSpawned, PublishAdmitted, Published,
    Rejected, RetryAdmitted, SetVerified, StepIdentity, StepVerified,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Version of the session record; no other version is read.
pub const SESSION_VERSION: u32 = 2;

/// Operator report, separate from a command's result; no free-form secret field.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum OperatorAction {
    /// No interaction has been established.
    #[default]
    Unknown,
    /// Operator reports completing the requested interaction.
    Confirmed,
    /// Operator reports attempting cancellation; not proof that signing stopped.
    CancelAttempted,
}
/// Tool/provider provenance for a durable operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Resolved executable path, private in exports.
    pub keygen: PathBuf,
    /// Exact sibling ssh version, or explicit unknown.
    pub version: String,
    /// Native provider path, if selected.
    pub provider: Option<PathBuf>,
    /// Signet source revision.
    pub signet_revision: String,
}
/// Immutable selected policy target and exact expected public trust content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationIntent {
    /// Canonical receiver-owned local policy directory.
    pub directory: PathBuf,
    /// Expected digest bound into the published enrollment metadata.
    pub allowed_signers_digest: String,
}
/// What was observed of the current step's one attempt.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    /// OpenSSH process exit; none on a signal, a timeout or no observation.
    pub command_exit: Option<i32>,
    /// Class of a nonzero exit.
    pub failure_class: Option<FailureClass>,
    /// Digest of a refused signature.
    pub signature_digest: Option<String>,
    /// Private verification of a refused signature.
    pub verification: Option<Verification>,
}
/// The saved result of a verified signing step.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedStep {
    /// The attempt whose signature verified the step.
    pub operation_id: Uuid,
    /// Child exit of that attempt, when observed.
    pub command_exit: Option<i32>,
    /// Digest of the exact signature bytes.
    pub signature_digest: String,
    /// Private verification output.
    pub verification: Verification,
}
/// One signing step, fixed at import for one statement signer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignStep {
    /// Part the key plays.
    pub role: KeyRole,
    /// Enrolled key type.
    pub key_type: KeyType,
    /// Enrolled fingerprint.
    pub fingerprint: String,
    /// The operator's report about this step.
    pub operator_action: OperatorAction,
    /// Present once the step's signature verified.
    pub verified: Option<VerifiedStep>,
}
/// An existing native identity selected for an import step.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReference {
    /// Canonical handle path; its bytes are never read.
    pub handle: PathBuf,
    /// Canonical public key path.
    pub public_key: PathBuf,
    /// Exact native identity reference.
    pub identity_reference: String,
    /// Fingerprint the operator expected.
    pub fingerprint: String,
}
/// The saved identity of a completed enrollment step.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepKey {
    /// The enrolled key.
    pub key: EnrolledKey,
    /// Digest of the public key file's bytes when observed.
    pub public_key_digest: String,
}
/// One enrollment step, fixed at creation for one planned key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollStep {
    /// Part the key plays.
    pub role: KeyRole,
    /// Declared route.
    pub mode: SignerMode,
    /// Planned key type.
    pub key_type: KeyType,
    /// Declared class.
    pub declared_class: AuthenticatorClass,
    /// The identity to import; none for a generated key.
    pub import: Option<NativeReference>,
    /// The operator's report about this step.
    pub operator_action: OperatorAction,
    /// Present once the step's identity was observed.
    pub identity: Option<StepKey>,
}
/// The signing half of a record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignWork {
    /// Saved state.
    pub stage: SignStage,
    /// The exact imported request.
    pub request: Request,
    /// Digest of its signing bytes.
    pub request_digest: String,
    /// The enrollment the request names.
    pub enrollment: Enrollment,
    /// One step per statement signer, in signer order.
    pub steps: Vec<SignStep>,
    /// The current step's attempt, from begin until the step ends.
    pub attempt: Option<AttemptRecord>,
}
/// The enrollment half of a record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollWork {
    /// Saved state.
    pub stage: EnrollStage,
    /// Principal every key signs for.
    pub principal: String,
    /// One step per planned key, companion first.
    pub steps: Vec<EnrollStep>,
    /// The current step's attempt, from begin until the step ends.
    pub attempt: Option<AttemptRecord>,
    /// Present from `publishing` on.
    pub publication: Option<PublicationIntent>,
}
/// The kind-specific half of a record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Work {
    /// A signing session.
    Sign(Box<SignWork>),
    /// An enrollment session.
    Enroll(Box<EnrollWork>),
}
/// Versioned checkpoint. Private paths and raw verifier output never export.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    /// Exactly [`SESSION_VERSION`].
    pub version: u32,
    /// Random session identifier, also the directory name.
    pub session_id: Uuid,
    /// Identifier of the current step's attempt.
    pub operation_id: Uuid,
    /// Exact tool/provider provenance.
    pub provenance: Provenance,
    /// Fixed session-relative artifacts this record reads.
    pub artifacts: Vec<String>,
    /// Kind, state and steps.
    pub work: Work,
}

mod sealed {
    pub trait Sealed {}
}
/// One change a saved record admits. Implemented here only.
pub(crate) trait Evidence: sealed::Sealed {
    /// Move the record as this evidence allows.
    fn record(self, record: &mut SessionRecord) -> Result<()>;
}
/// An operator's report: bounded, and no part of any transition.
pub(crate) struct Report(pub(crate) OperatorAction);
impl sealed::Sealed for Report {}
impl Evidence for Report {
    fn record(self, record: &mut SessionRecord) -> Result<()> {
        record.report(self.0)
    }
}
/// Each guard value records only against the attempt it was built for.
macro_rules! evidence {
    ($name:ident, |$record:ident, $parts:pat_param| $change:expr) => {
        impl sealed::Sealed for $name {}
        impl Evidence for $name {
            fn record(self, $record: &mut SessionRecord) -> Result<()> {
                let (operation_id, $parts) = self.into_parts();
                if $record.operation_id != operation_id {
                    return Err(stale("this evidence belongs to another attempt"));
                }
                $change
            }
        }
    };
}
evidence!(Begun, |record, (action,)| record.begin(action));
evidence!(NotSpawned, |record, ()| record.not_spawned());
evidence!(ChildEnded, |record, (exit, class, known, action)| {
    if let Some(action) = action {
        record.report(action)?;
    }
    record.child_ended(exit, class, known)
});
evidence!(ArtifactAbsent, |record, ()| record.artifact_absent());
evidence!(Rejected, |record, (digest, verification)| record
    .signature_rejected(digest, *verification));
evidence!(StepVerified, |record, (digest, verification)| record
    .step_verified(digest, *verification));
evidence!(SetVerified, |record, (digest, verification)| record
    .step_verified(digest, *verification));
evidence!(RetryAdmitted, |record, ()| record.retry());
evidence!(StepIdentity, |record, (found,)| record
    .identity(*found, false));
evidence!(Identity, |record, (found,)| record.identity(*found, false));
evidence!(Imported, |record, (found,)| record.identity(*found, true));
evidence!(PublishAdmitted, |record, (intent,)| record
    .begin_publish(intent));
evidence!(Published, |record, (complete,)| record.published(complete));

/// Session-relative path of one attempt's request copy.
pub(crate) fn attempt_request(operation_id: Uuid) -> String {
    format!("attempts/{operation_id}/request.json")
}
/// Session-relative path of one attempt's signature.
pub(crate) fn attempt_signature(operation_id: Uuid) -> String {
    format!("{}.sig", attempt_request(operation_id))
}
/// Session-relative path of one role's generated key.
pub(crate) fn key_artifact(role: KeyRole) -> String {
    format!("keys/{}/key", role_directory(role))
}
const fn role_directory(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Primary => "primary",
        KeyRole::Companion => "companion",
    }
}

impl SignWork {
    /// Index of the first step without a verified signature.
    pub fn current(&self) -> Option<usize> {
        self.steps.iter().position(|step| step.verified.is_none())
    }
}
impl EnrollWork {
    /// Index of the first step without a recorded identity.
    pub fn current(&self) -> Option<usize> {
        self.steps.iter().position(|step| step.identity.is_none())
    }
    /// The enrollment, once every step has its identity.
    pub fn enrollment(&self) -> Result<Option<Enrollment>> {
        let keys: Option<Vec<_>> = self
            .steps
            .iter()
            .map(|step| step.identity.as_ref().map(|found| found.key.clone()))
            .collect();
        keys.map(|keys| {
            Enrollment::new(&self.principal, keys).map_err(|error| error.at(ErrorLayer::Identity))
        })
        .transpose()
    }
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Session, message)
}
fn stale(message: &'static str) -> Error {
    Error::new(ErrorCode::Interrupted, ErrorLayer::Session, message)
}

impl SessionRecord {
    /// The saved state.
    pub fn stage(&self) -> Stage {
        match &self.work {
            Work::Sign(work) => Stage::Sign(work.stage),
            Work::Enroll(work) => Stage::Enroll(work.stage),
        }
    }
    /// The operation kind.
    pub fn kind(&self) -> OperationKind {
        self.stage().kind()
    }
    /// The signing half, or the refusal of a signing operation.
    pub fn signing(&self) -> Result<&SignWork> {
        match &self.work {
            Work::Sign(work) => Ok(work),
            Work::Enroll(_) => Err(stale("session is an enrollment, not a signing session")),
        }
    }
    /// The enrollment half, or the refusal of an enrollment operation.
    pub fn enrolling(&self) -> Result<&EnrollWork> {
        match &self.work {
            Work::Enroll(work) => Ok(work),
            Work::Sign(_) => Err(stale("session is a signing session, not an enrollment")),
        }
    }
    fn signing_mut(&mut self) -> Result<&mut SignWork> {
        match &mut self.work {
            Work::Sign(work) => Ok(work),
            Work::Enroll(_) => Err(stale("session is an enrollment, not a signing session")),
        }
    }
    fn enrolling_mut(&mut self) -> Result<&mut EnrollWork> {
        match &mut self.work {
            Work::Enroll(work) => Ok(work),
            Work::Sign(_) => Err(stale("session is a signing session, not an enrollment")),
        }
    }
    /// The current step's attempt, from begin until the step ends.
    pub fn attempt(&self) -> Option<&AttemptRecord> {
        match &self.work {
            Work::Sign(work) => work.attempt.as_ref(),
            Work::Enroll(work) => work.attempt.as_ref(),
        }
    }
    /// The report a `report` would address: the current step's begun attempt,
    /// else the last completed step. None when nothing has begun.
    #[implements("FR-004-AC-20")]
    pub fn reported_step(&self) -> Option<usize> {
        match &self.work {
            Work::Sign(work) => match (&work.attempt, work.current()) {
                (Some(_), current) => current,
                (None, Some(current)) => current.checked_sub(1),
                (None, None) => work.steps.len().checked_sub(1),
            },
            Work::Enroll(work) => match (&work.attempt, work.current()) {
                (Some(_), current) => current,
                (None, Some(current)) => current.checked_sub(1),
                (None, None) => work.steps.len().checked_sub(1),
            },
        }
    }
    /// The report of the step a `report` addresses, or unknown.
    pub fn operator_action(&self) -> OperatorAction {
        let Some(index) = self.reported_step() else {
            return OperatorAction::Unknown;
        };
        match &self.work {
            Work::Sign(work) => work.steps.get(index).map(|step| step.operator_action),
            Work::Enroll(work) => work.steps.get(index).map(|step| step.operator_action),
        }
        .unwrap_or_default()
    }
    /// Record a bounded operator report without changing observed evidence.
    #[implements("FR-004-AC-5", "FR-004-AC-20")]
    fn report(&mut self, action: OperatorAction) -> Result<()> {
        let refused = || {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "a report is recorded only for an attempt that has begun",
            )
        };
        let index = self.reported_step().ok_or_else(refused)?;
        let slot = match &mut self.work {
            Work::Sign(work) => work
                .steps
                .get_mut(index)
                .map(|step| &mut step.operator_action),
            Work::Enroll(work) => work
                .steps
                .get_mut(index)
                .map(|step| &mut step.operator_action),
        };
        *slot.ok_or_else(refused)? = action;
        Ok(())
    }
    fn set_current_action(&mut self, action: OperatorAction) {
        match &mut self.work {
            Work::Sign(work) => {
                if let Some(step) = work.current().and_then(|i| work.steps.get_mut(i)) {
                    step.operator_action = action;
                }
            }
            Work::Enroll(work) => {
                if let Some(step) = work.current().and_then(|i| work.steps.get_mut(i)) {
                    step.operator_action = action;
                }
            }
        }
    }
    fn sign_event(&mut self, event: SignEvent) -> Result<()> {
        let work = self.signing_mut()?;
        work.stage = sign_next(work.stage, event)?;
        Ok(())
    }
    fn enroll_event(&mut self, event: EnrollEvent) -> Result<()> {
        let work = self.enrolling_mut()?;
        work.stage = enroll_next(work.stage, event)?;
        Ok(())
    }
    /// Checkpoint one attempt. The caller's guard has already passed.
    fn begin(&mut self, action: OperatorAction) -> Result<()> {
        match &self.work {
            Work::Sign(_) => self.sign_event(SignEvent::Begin)?,
            Work::Enroll(_) => self.enroll_event(EnrollEvent::Begin)?,
        }
        match &mut self.work {
            Work::Sign(work) => work.attempt = Some(AttemptRecord::default()),
            Work::Enroll(work) => work.attempt = Some(AttemptRecord::default()),
        }
        self.set_current_action(action);
        self.refresh_artifacts();
        Ok(())
    }
    /// The step returns without an attempt, under a new operation id.
    fn forget_attempt(&mut self) {
        self.set_current_action(OperatorAction::Unknown);
        match &mut self.work {
            Work::Sign(work) => work.attempt = None,
            Work::Enroll(work) => work.attempt = None,
        }
        self.operation_id = Uuid::new_v4();
        self.refresh_artifacts();
    }
    fn first_step(&self) -> bool {
        match &self.work {
            Work::Sign(work) => work.current() == Some(0),
            Work::Enroll(work) => work.current() == Some(0),
        }
    }
    /// The operating system did not start the child.
    #[implements("FR-004-AC-16")]
    fn not_spawned(&mut self) -> Result<()> {
        let first = self.first_step();
        match &self.work {
            Work::Sign(_) => self.sign_event(SignEvent::ChildNotSpawned { first })?,
            Work::Enroll(_) => self.enroll_event(EnrollEvent::ChildNotSpawned { first })?,
        }
        self.forget_attempt();
        Ok(())
    }
    /// An explicit human retry of a signing step.
    #[implements("FR-004-AC-21")]
    fn retry(&mut self) -> Result<()> {
        let first = self.first_step();
        self.sign_event(SignEvent::Retry { first })?;
        self.forget_attempt();
        Ok(())
    }
    /// Record how the child ended: an exit, or an unknown outcome.
    #[implements("FR-004-AC-1", "FR-011-AC-2")]
    fn child_ended(
        &mut self,
        command_exit: Option<i32>,
        class: Option<FailureClass>,
        known: bool,
    ) -> Result<()> {
        let outcome = if known {
            AttemptOutcome::Completed(command_exit)
        } else {
            AttemptOutcome::OutcomeUnknown
        };
        let ended = || stale("this outcome ends no attempt");
        match &self.work {
            Work::Sign(_) => self.sign_event(outcome.sign_event().ok_or_else(ended)?)?,
            Work::Enroll(_) => self.enroll_event(outcome.enroll_event().ok_or_else(ended)?)?,
        }
        let attempt = match &mut self.work {
            Work::Sign(work) => work.attempt.as_mut(),
            Work::Enroll(work) => work.attempt.as_mut(),
        };
        let attempt = attempt.ok_or_else(|| stale("no attempt is awaiting a result"))?;
        attempt.command_exit = command_exit;
        attempt.failure_class = class;
        Ok(())
    }
    /// The attempt left no artifact to record.
    fn artifact_absent(&mut self) -> Result<()> {
        match &self.work {
            Work::Sign(_) => self.sign_event(SignEvent::SignatureAbsent),
            Work::Enroll(_) => self.enroll_event(EnrollEvent::IdentityAbsent),
        }
    }
    /// Keep a refused signature's evidence.
    fn signature_rejected(
        &mut self,
        signature_digest: String,
        verification: Verification,
    ) -> Result<()> {
        self.sign_event(SignEvent::SignatureRejected)?;
        let attempt = self
            .signing_mut()?
            .attempt
            .as_mut()
            .ok_or_else(|| stale("no attempt owns this signature"))?;
        attempt.signature_digest = Some(signature_digest);
        attempt.verification = Some(verification);
        Ok(())
    }
    /// Save the current step's verified signature; the last one completes the
    /// session.
    #[implements("FR-004-AC-24", "FR-015-AC-8")]
    fn step_verified(
        &mut self,
        signature_digest: String,
        verification: Verification,
    ) -> Result<()> {
        let operation_id = self.operation_id;
        let work = self.signing()?;
        let index = work.current().ok_or_else(|| stale("no step to verify"))?;
        let last = index + 1 == work.steps.len();
        let command_exit = work.attempt.as_ref().and_then(|a| a.command_exit);
        self.sign_event(if last {
            SignEvent::SignatureVerified
        } else {
            SignEvent::StepVerified
        })?;
        let work = self.signing_mut()?;
        let step = work
            .steps
            .get_mut(index)
            .ok_or_else(|| stale("no step to verify"))?;
        step.verified = Some(VerifiedStep {
            operation_id,
            command_exit,
            signature_digest,
            verification,
        });
        work.attempt = None;
        if !last {
            self.operation_id = Uuid::new_v4();
        }
        self.refresh_artifacts();
        Ok(())
    }
    /// Record the current enrollment step's identity.
    #[implements("FR-004-AC-25", "FR-015-AC-3", "FR-005-AC-14")]
    fn identity(&mut self, found: StepKey, imported: bool) -> Result<()> {
        let work = self.enrolling()?;
        let index = work.current().ok_or_else(|| stale("no key to record"))?;
        let last = index + 1 == work.steps.len();
        self.enroll_event(match (imported, last) {
            (true, _) => EnrollEvent::IdentityImported,
            (false, true) => EnrollEvent::IdentityObserved,
            (false, false) => EnrollEvent::StepIdentityObserved,
        })?;
        let work = self.enrolling_mut()?;
        let step = work
            .steps
            .get_mut(index)
            .ok_or_else(|| stale("no key to record"))?;
        step.identity = Some(found);
        work.attempt = None;
        if !last {
            self.operation_id = Uuid::new_v4();
        }
        self.refresh_artifacts();
        Ok(())
    }
    /// Save the publication intent.
    fn begin_publish(&mut self, intent: PublicationIntent) -> Result<()> {
        self.enroll_event(EnrollEvent::BeginPublish)?;
        self.enrolling_mut()?.publication = Some(intent);
        Ok(())
    }
    /// Every intended policy file exists, or not yet.
    fn published(&mut self, complete: bool) -> Result<()> {
        self.enroll_event(if complete {
            EnrollEvent::PublishComplete
        } else {
            EnrollEvent::PublishIncomplete
        })
    }

    /// The fixed artifacts this record's steps and attempt name.
    #[implements("FR-004-AC-8")]
    fn manifest(&self) -> Vec<String> {
        let mut names = Vec::new();
        match &self.work {
            Work::Sign(work) => {
                for verified in work.steps.iter().filter_map(|step| step.verified.as_ref()) {
                    names.push(attempt_request(verified.operation_id));
                    names.push(attempt_signature(verified.operation_id));
                }
                if work.attempt.is_some() {
                    names.push(attempt_request(self.operation_id));
                    names.push(attempt_signature(self.operation_id));
                }
            }
            Work::Enroll(work) => {
                for step in work.steps.iter().filter(|step| step.import.is_none()) {
                    let key = key_artifact(step.role);
                    names.push(format!("{key}.pub"));
                    names.push(key);
                }
            }
        }
        names
    }
    /// A new session has begun nothing and recorded nothing.
    #[implements("FR-004-AC-1")]
    pub(crate) fn require_initial(&self) -> Result<()> {
        let untouched = match &self.work {
            Work::Sign(work) => {
                work.stage == SignStage::NotStarted
                    && work.attempt.is_none()
                    && work.steps.iter().all(|step| step.verified.is_none())
            }
            Work::Enroll(work) => {
                work.stage == EnrollStage::NotStarted
                    && work.attempt.is_none()
                    && work.publication.is_none()
                    && work.steps.iter().all(|step| step.identity.is_none())
            }
        };
        if untouched {
            Ok(())
        } else {
            Err(invalid(
                "a session is created only before its first attempt",
            ))
        }
    }
    pub(crate) fn refresh_artifacts(&mut self) {
        self.artifacts = self.manifest();
    }

    /// Refuse a record whose kind, state and step contents cannot occur.
    #[implements("FR-004-AC-6", "FR-004-AC-8", "FR-004-AC-11")]
    pub(crate) fn validate(&self) -> Result<()> {
        if self.version != SESSION_VERSION
            || self.session_id.is_nil()
            || self.operation_id.is_nil()
            || !self.provenance.keygen.is_absolute()
            || self
                .provenance
                .provider
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || self.artifacts != self.manifest()
        {
            return Err(invalid(
                "session identity, provenance or artifact manifest invalid",
            ));
        }
        match &self.work {
            Work::Sign(work) => validate_signing(work),
            Work::Enroll(work) => validate_enrolling(work),
        }
    }

    /// Refuse a change to anything selected or observed earlier.
    #[implements("FR-004-AC-8", "FR-015-AC-3")]
    pub(crate) fn check_successor(&self, new: &Self) -> Result<()> {
        let changed = || {
            Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "selected session references or observed artifacts changed",
            )
        };
        if self.version != new.version
            || self.session_id != new.session_id
            || self.provenance != new.provenance
        {
            return Err(changed());
        }
        let kept = match (&self.work, &new.work) {
            (Work::Sign(old), Work::Sign(new)) => {
                old.request == new.request
                    && old.request_digest == new.request_digest
                    && old.enrollment == new.enrollment
                    && old.steps.len() == new.steps.len()
                    && old.steps.iter().zip(&new.steps).all(|(a, b)| {
                        a.role == b.role
                            && a.key_type == b.key_type
                            && a.fingerprint == b.fingerprint
                            && (a.verified.is_none() || a.verified == b.verified)
                    })
                    && old
                        .attempt
                        .as_ref()
                        .and_then(|attempt| attempt.signature_digest.as_ref())
                        .is_none_or(|seen| {
                            new.attempt
                                .as_ref()
                                .and_then(|attempt| attempt.signature_digest.as_ref())
                                == Some(seen)
                                || new.steps.iter().any(|step| {
                                    step.verified
                                        .as_ref()
                                        .is_some_and(|v| &v.signature_digest == seen)
                                })
                        })
            }
            (Work::Enroll(old), Work::Enroll(new)) => {
                old.principal == new.principal
                    && old.steps.len() == new.steps.len()
                    && old.steps.iter().zip(&new.steps).all(|(a, b)| {
                        a.role == b.role
                            && a.mode == b.mode
                            && a.key_type == b.key_type
                            && a.declared_class == b.declared_class
                            && a.import == b.import
                            && (a.identity.is_none() || a.identity == b.identity)
                    })
                    && (old.publication.is_none() || old.publication == new.publication)
            }
            _ => false,
        };
        if kept {
            Ok(())
        } else {
            Err(changed())
        }
    }
}

/// Steps with a result must be a prefix of the list.
fn completed<T>(steps: &[T], done: impl Fn(&T) -> bool) -> Result<usize> {
    let count = steps.iter().take_while(|step| done(step)).count();
    if steps.iter().skip(count).any(done) {
        return Err(invalid("a later step is complete before an earlier one"));
    }
    Ok(count)
}

#[implements("FR-004-AC-6", "FR-004-AC-11", "FR-015-AC-7")]
fn validate_signing(work: &SignWork) -> Result<()> {
    let bytes = work
        .request
        .signing_bytes()
        .map_err(|error| error.at(ErrorLayer::Session))?;
    let statement = work.request.statement().fields();
    let signers = work.enrollment.signers();
    if work.request_digest != digest(&bytes)
        || statement.signers != signers
        || statement.principal != work.enrollment.principal()
        || work.steps.len() != signers.len()
        || !work.steps.iter().zip(&signers).all(|(step, signer)| {
            step.role == signer.role
                && step.key_type == signer.key_type
                && step.fingerprint == signer.fingerprint
        })
    {
        return Err(invalid("signing request, enrollment and steps disagree"));
    }
    for step in &work.steps {
        if let Some(verified) = &step.verified {
            let evidence = &verified.verification;
            if !is_digest(&verified.signature_digest)
                || verified.operation_id.is_nil()
                || !evidence.signature_valid
                || !evidence.principal_trusted
                || evidence.fingerprint.as_ref() != Some(&step.fingerprint)
            {
                return Err(invalid(
                    "a verified step lacks exact successful verification evidence",
                ));
            }
        }
    }
    let count = completed(&work.steps, |step| step.verified.is_some())?;
    let remaining = work.steps.len() - count;
    let attempted = work.attempt.is_some();
    let shape = match work.stage {
        SignStage::NotStarted => count == 0 && !attempted,
        SignStage::PartiallySigned => count > 0 && remaining > 0 && !attempted,
        SignStage::AwaitingHuman
        | SignStage::ObservedSuccess
        | SignStage::ObservedFailure
        | SignStage::UnknownInteraction => remaining > 0 && attempted,
        SignStage::Verified => remaining == 0 && !attempted,
    };
    if !shape {
        return Err(invalid("signing state and steps disagree"));
    }
    Ok(())
}

#[implements("FR-004-AC-6", "FR-004-AC-11", "FR-015-AC-3")]
fn validate_enrolling(work: &EnrollWork) -> Result<()> {
    validate_atom(&work.principal).map_err(|error| error.at(ErrorLayer::Session))?;
    for step in &work.steps {
        if let Some(found) = &step.identity {
            let public = &found.key.public;
            if public.role != step.role
                || public.mode != step.mode
                || public.key_type != step.key_type
                || public.declared_class != step.declared_class
                || !is_digest(&found.public_key_digest)
            {
                return Err(invalid("a recorded identity differs from its planned key"));
            }
        }
    }
    if work.steps.is_empty() || work.steps.len() > 2 {
        return Err(invalid("an enrollment plans one or two keys"));
    }
    let count = completed(&work.steps, |step| step.identity.is_some())?;
    let remaining = work.steps.len() - count;
    let attempted = work.attempt.is_some();
    let published = work.publication.is_some();
    let shape = match work.stage {
        EnrollStage::NotStarted => count == 0 && !attempted && !published,
        EnrollStage::PartiallyEnrolled => count > 0 && remaining > 0 && !attempted && !published,
        EnrollStage::AwaitingHuman
        | EnrollStage::ObservedSuccess
        | EnrollStage::ObservedFailure
        | EnrollStage::UnknownInteraction => remaining > 0 && attempted && !published,
        EnrollStage::ReadyToPublish => remaining == 0 && !attempted && !published,
        EnrollStage::Publishing | EnrollStage::Published => {
            remaining == 0 && !attempted && published
        }
    };
    if !shape {
        return Err(invalid("enrollment state and steps disagree"));
    }
    if let Some(intent) = &work.publication {
        let bound = work.enrollment()?.is_some_and(|enrollment| {
            enrollment.allowed_signers_digest() == intent.allowed_signers_digest
        });
        if !intent.directory.is_absolute() || !bound {
            return Err(invalid("publication intent does not bind this enrollment"));
        }
    }
    Ok(())
}
