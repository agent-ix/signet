// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What may be done next, answered once for every driver: from the selected
//! policy directory for operations that need no session, and from a saved
//! session for the rest. A driver reads no state to decide.
use ix_trace_rs::implements;

use crate::attempt;
use crate::enrollment::Enrollment;
use crate::identity::{LocalPolicy, PolicyState};
use crate::session::{
    offered_home, Checkpoint, EnrollStage, HomeOperation, SignStage, Stage, Work,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Who would answer OpenSSH's secret and touch prompts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Prompts {
    /// A person at the local terminal.
    Interactive,
    /// A program reading machine output; it is never prompted.
    Automation,
}
/// Refuse a route that would prompt where nobody can answer, before anything
/// is claimed or created.
#[implements("FR-006-AC-2", "NFR-001-AC-2")]
pub fn admit_prompts(prompts: Prompts) -> Result<()> {
    match prompts {
        Prompts::Interactive => attempt::require_local_terminal(),
        Prompts::Automation => Err(Error::new(
            ErrorCode::Terminal,
            ErrorLayer::Terminal,
            "secret prompts require a local terminal",
        )),
    }
}

const fn state_name(state: &PolicyState) -> &'static str {
    match state {
        PolicyState::Absent => "absent",
        PolicyState::Incomplete => "incomplete",
        PolicyState::Configured(_) => "configured",
        PolicyState::Verifier(_) => "verifier",
        PolicyState::Certified(_) => "certified",
        PolicyState::Damaged(_) => "damaged",
    }
}
fn admission(state: &PolicyState, operation: HomeOperation) -> Result<()> {
    if offered_home(state).contains(&operation) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Policy,
        ErrorLayer::Policy,
        format!(
            "{} is not offered: the policy directory is {}",
            operation.as_str(),
            state_name(state)
        ),
    ))
}
/// Each operation that needs no session, with admission or the typed refusal,
/// by the state of the policy directory. Reads only; takes no lock.
#[implements("FR-012-AC-1", "FR-007-AC-10")]
pub fn home_offers(policy: &LocalPolicy) -> Vec<(HomeOperation, Result<()>)> {
    let state = policy.observe();
    HomeOperation::ALL
        .iter()
        .map(|&operation| (operation, admission(&state, operation)))
        .collect()
}
/// Admit one operation that needs no session.
#[implements("FR-012-AC-1", "FR-012-AC-4")]
pub fn require_home(policy: &LocalPolicy, operation: HomeOperation) -> Result<()> {
    admission(&policy.observe(), operation)
}

/// What a policy directory is to the person looking at it.
#[derive(Debug)]
pub enum PolicyOverview {
    /// Nothing is configured.
    Unconfigured,
    /// A signer policy for this principal.
    Signer(String),
    /// A verifier policy trusting this principal.
    Verifier(String),
    /// A partial or damaged directory.
    Attention(Error),
}
/// Advisory description of a policy directory: no lock, tool or key access.
/// Authorizing operations take their own locked snapshot.
#[implements("FR-007-AC-9")]
pub fn policy_overview(policy: &LocalPolicy) -> PolicyOverview {
    match policy.observe() {
        PolicyState::Absent => PolicyOverview::Unconfigured,
        PolicyState::Configured(snapshot) => {
            PolicyOverview::Signer(snapshot.enrollment.principal().to_owned())
        }
        PolicyState::Verifier(snapshot) => {
            PolicyOverview::Verifier(snapshot.enrollment.principal().to_owned())
        }
        PolicyState::Certified(record) => {
            PolicyOverview::Verifier(record.keys().enrollment().principal().to_owned())
        }
        PolicyState::Incomplete => PolicyOverview::Attention(Error::new(
            ErrorCode::Policy,
            ErrorLayer::Policy,
            "local trust policy is incomplete",
        )),
        PolicyState::Damaged(error) => PolicyOverview::Attention(error),
    }
}

/// The one thing that moves a saved session towards its goal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextStep {
    /// Inspect what an earlier attempt left.
    Reconcile,
    /// Generate or import the next key.
    Enroll,
    /// Sign the next step.
    Sign,
    /// Publish the enrolled identity.
    Publish,
    /// Nothing is left to do.
    Done,
}
/// The next step of a saved session, by its kind and stage.
#[implements("FR-012-AC-2", "FR-012-AC-3", "FR-012-AC-5")]
pub fn next_step(session: &Checkpoint) -> NextStep {
    match session.stage() {
        Stage::Sign(stage) => match stage {
            SignStage::NotStarted | SignStage::PartiallySigned => NextStep::Sign,
            SignStage::AwaitingHuman
            | SignStage::ObservedSuccess
            | SignStage::ObservedFailure
            | SignStage::UnknownInteraction => NextStep::Reconcile,
            SignStage::Verified => NextStep::Done,
        },
        Stage::Enroll(stage) => match stage {
            EnrollStage::NotStarted | EnrollStage::PartiallyEnrolled => NextStep::Enroll,
            EnrollStage::AwaitingHuman
            | EnrollStage::ObservedSuccess
            | EnrollStage::ObservedFailure
            | EnrollStage::UnknownInteraction => NextStep::Reconcile,
            EnrollStage::ReadyToPublish | EnrollStage::Publishing => NextStep::Publish,
            EnrollStage::Published => NextStep::Done,
        },
    }
}
/// The enrollment a published session made; none before publication.
#[implements("FR-012-AC-2")]
pub fn published_enrollment(session: &Checkpoint) -> Result<Option<Enrollment>> {
    match &session.record().work {
        Work::Enroll(work) if work.stage == EnrollStage::Published => work.enrollment(),
        Work::Enroll(_) | Work::Sign(_) => Ok(None),
    }
}
