// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Reconciliation: inspect fixed artifacts, never sign or generate.
use ix_trace_rs::implements;
use serde::Serialize;

use super::{
    enroll::record_identity,
    sign::{require_no_signature, settle, verify_step, Settled},
    Refusal, SessionSummary,
};
use crate::acceptance::{ReceiverClock, SystemClock};
use crate::identity::{check_identity, IdentityPolicy, LocalPolicy};
use crate::openssh::OpenSsh;
use crate::session::{
    lifecycle, read_artifact, EnrollStage, Operation, Session, SessionRecord, SignStage, Stage,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

fn described<S: serde::Serializer>(
    refusal: &Option<Error>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    refusal.as_ref().map(Refusal::from).serialize(serializer)
}

/// What a reconciliation left and observed.
#[derive(Debug, Serialize)]
pub struct Reconciled {
    /// The saved state.
    #[serde(flatten)]
    pub session: SessionSummary,
    /// The tool that made this observation.
    pub tool_version: String,
    /// What the observation refuses; the saved state says what is offered.
    #[serde(serialize_with = "described")]
    pub refusal: Option<Error>,
}

fn interrupted(message: &'static str) -> Error {
    Error::new(ErrorCode::Interrupted, ErrorLayer::Session, message)
}

/// Reconcile existing artifacts with the currently selected tool. It holds the
/// session lock, so an attempt still awaiting the human has no live owner: it is
/// saved as interrupted first, and any later refusal leaves a state that offers
/// archive.
#[implements(
    "FR-004-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-5",
    "FR-004-AC-7",
    "FR-004-AC-9",
    "FR-004-AC-19",
    "FR-012-AC-5",
    "FR-013-AC-6"
)]
pub fn reconcile(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<Reconciled> {
    reconcile_at(session, tool, policy, &SystemClock)
}

pub(super) fn reconcile_at(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    clock: &dyn ReceiverClock,
) -> Result<Reconciled> {
    lifecycle::require(session.stage(), Operation::Reconcile)?;
    if matches!(
        session.stage(),
        Stage::Sign(SignStage::AwaitingHuman) | Stage::Enroll(EnrollStage::AwaitingHuman)
    ) {
        session.commit(|record: &mut SessionRecord| record.child_ended(None, None, false))?;
    }
    let refusal = match session.stage() {
        Stage::Sign(stage) => signing(session, stage, tool, policy, clock)?,
        Stage::Enroll(stage) => enrolling(session, stage, tool)?,
    };
    Ok(Reconciled {
        session: SessionSummary::of(session.record()),
        tool_version: tool.version().unwrap_or_else(|_| "unknown".into()),
        refusal,
    })
}

#[implements("FR-004-AC-9", "FR-004-AC-18", "FR-004-AC-26", "FR-013-AC-6")]
fn signing(
    session: &mut Session,
    stage: SignStage,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    clock: &dyn ReceiverClock,
) -> Result<Option<Error>> {
    match stage {
        SignStage::NotStarted | SignStage::PartiallySigned => {
            require_no_signature(session)?;
            session.check_artifacts()?;
            Ok(None)
        }
        SignStage::Verified => Ok(reverify(session, tool, policy).err()),
        SignStage::AwaitingHuman
        | SignStage::ObservedSuccess
        | SignStage::ObservedFailure
        | SignStage::UnknownInteraction => Ok(match settle(session, tool, policy, false, clock)? {
            Settled::Verified => None,
            Settled::Absent => Some(interrupted("the attempt left no signature")),
            Settled::Rejected(refusal) => Some(refusal),
        }),
    }
}

/// Verify every step of a verified session again. Writes nothing.
#[implements("FR-004-AC-9", "FR-004-AC-19", "FR-013-AC-6")]
fn reverify(session: &Session, tool: &OpenSsh, policy: &dyn IdentityPolicy) -> Result<()> {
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
    let payload = work.request.signing_bytes()?;
    let namespace = work.request.statement().fields().purpose.namespace();
    for (index, step) in work.steps.iter().enumerate() {
        let Some(verified) = &step.verified else {
            return Err(interrupted("a step is not verified"));
        };
        let signature = read_artifact(&session.step_signature_path(verified.operation_id))?;
        let (_, refusal) = verify_step(tool, &snapshot, &payload, namespace, index, &signature)?;
        refusal.map_or(Ok(()), Err)?;
    }
    Ok(())
}

#[implements(
    "FR-004-AC-2",
    "FR-004-AC-9",
    "FR-004-AC-10",
    "FR-005-AC-16",
    "FR-013-AC-6"
)]
fn enrolling(session: &mut Session, stage: EnrollStage, tool: &OpenSsh) -> Result<Option<Error>> {
    match stage {
        EnrollStage::NotStarted | EnrollStage::PartiallyEnrolled => {
            session.check_artifacts()?;
            Ok(None)
        }
        EnrollStage::AwaitingHuman
        | EnrollStage::ObservedSuccess
        | EnrollStage::ObservedFailure
        | EnrollStage::UnknownInteraction => Ok((!record_identity(session, tool)?)
            .then(|| interrupted("the attempt left no exact identity"))),
        EnrollStage::ReadyToPublish | EnrollStage::Publishing | EnrollStage::Published => {
            session.check_artifacts()?;
            let work = session.record().enrolling()?;
            let enrollment = work
                .enrollment()?
                .ok_or_else(|| interrupted("not every planned key is recorded"))?;
            let intent = work.publication.clone();
            if stage == EnrollStage::Publishing {
                // Never writes policy bytes; an explicit publish does.
                if let Some(intent) = intent {
                    let complete =
                        LocalPolicy::new(&intent.directory).intended_files(&enrollment, false)?;
                    session.commit(|record: &mut SessionRecord| record.published(complete))?;
                }
                return Ok(None);
            }
            Ok(check_identity(&enrollment, tool).err())
        }
    }
}
