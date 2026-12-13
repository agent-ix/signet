// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Signing one step at a time: preflight, durable admission, one child, and
//! verification of exactly that step's signature.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ix_trace_rs::implements;

pub use super::guards::SignSelection;
use super::guards::{self, Finding};
use super::Attempt;
use crate::acceptance::{window_open, ReceiverClock, SystemClock};
use crate::attempt::{self, ChildOutcome, FailureClass};
use crate::capability::SignerCapability;
use crate::identity::IdentityPolicy;
use crate::openssh::{KeyUse, OpenSsh};
use crate::session::{OperatorAction, Session};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// The agent route signs one-key sets only: a companion has its own step at the
/// local terminal.
#[implements("FR-011-AC-6")]
fn require_one_key(selection: &SignSelection) -> Result<()> {
    if selection.has_companion() {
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
    let (selection, _) = guards::preflight(session, tool, policy, &SystemClock)?;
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
#[implements("FR-004-AC-1", "FR-004-AC-16")]
pub(super) fn admit<'s>(
    session: &'s mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
    check: &dyn Fn() -> Result<()>,
    clock: &dyn ReceiverClock,
) -> Result<WorkTicket<'s>> {
    let (begun, actual, capability) =
        guards::begin_sign(session, tool, policy, selection, action, check, clock)?;
    session.write_attempt_request()?;
    session.commit(begun)?;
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
    /// Signet did not run this child, so the last signature is recorded only
    /// while the request window is open.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-5",
        "FR-004-AC-9",
        "FR-004-AC-26"
    )]
    pub fn complete_guarded(
        self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        self.complete_guarded_at(tool, policy, evidence, check, &SystemClock)
    }

    pub(super) fn complete_guarded_at(
        mut self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
        check: &dyn Fn() -> Result<()>,
        clock: &dyn ReceiverClock,
    ) -> Result<()> {
        if evidence.failure.is_some() {
            return self.complete_at(tool, policy, evidence, clock);
        }
        if let Err(error) = check() {
            return self.complete_at(tool, policy, guarded_failure(evidence, error), clock);
        }
        let inspected = guards::inspect(self.session, tool, policy);
        if let Err(error) = check() {
            return self.complete_at(tool, policy, guarded_failure(evidence, error), clock);
        }
        let inspected = match inspected {
            Ok(inspected) => inspected,
            Err(error) => {
                return self.complete_at(tool, policy, guarded_failure(evidence, error), clock)
            }
        };
        self.persist(evidence)?;
        apply(self.session, inspected, false, clock)?.refusal()
    }

    /// Consume one completion. Unknown outcomes never automatically reconcile.
    /// Signet did not run this child, so the last signature is recorded only
    /// while the request window is open.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-2",
        "FR-004-AC-5",
        "FR-004-AC-9",
        "FR-004-AC-26"
    )]
    pub fn complete(
        self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
    ) -> Result<()> {
        self.complete_at(tool, policy, evidence, &SystemClock)
    }

    pub(super) fn complete_at(
        mut self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
        clock: &dyn ReceiverClock,
    ) -> Result<()> {
        self.persist(evidence)?;
        settle(self.session, tool, policy, false, clock)?.refusal()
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
        let ended = guards::ticket_ended(
            session,
            &self.selection,
            evidence.command_exit,
            evidence.class,
            evidence.failure.is_none(),
            evidence.operator_action,
        )?;
        let saved = session.commit(ended);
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

/// Save what an inspection found, as the guard allows.
#[implements("FR-004-AC-9", "FR-004-AC-24", "FR-004-AC-26", "FR-015-AC-8")]
fn apply(
    session: &mut Session,
    inspected: guards::Inspected,
    own_child: bool,
    clock: &dyn ReceiverClock,
) -> Result<Settled> {
    Ok(match guards::judge(session, inspected, own_child, clock)? {
        Finding::Absent(absent) => {
            session.commit(absent)?;
            Settled::Absent
        }
        Finding::Rejected(rejected, refusal) => {
            session.commit(rejected)?;
            Settled::Rejected(refusal)
        }
        Finding::Step(verified) => {
            session.commit(verified)?;
            Settled::Verified
        }
        Finding::Set(verified) => {
            session.commit(verified)?;
            Settled::Verified
        }
    })
}

/// Inspect and save the current attempt's signature.
pub(super) fn settle(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    own_child: bool,
    clock: &dyn ReceiverClock,
) -> Result<Settled> {
    let inspected = guards::inspect(session, tool, policy)?;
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
    "FR-015-AC-8",
    "FR-018-AC-7"
)]
pub fn sign_step(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    action: OperatorAction,
) -> Result<Attempt> {
    let clock = SystemClock;
    let (selection, _) = guards::preflight(session, tool, policy, &clock)?;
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
    if selection.mode().platform_key() {
        let result = tool
            .attempt_deadline(window_left(selection.expires_at()))
            .and_then(|deadline| crate::native::sign(&ticket.selection, &payload, deadline));
        let mut attempt = finish_step(
            ticket,
            tool,
            policy,
            crate::native::outcome(&result),
            &clock,
        )?;
        if let Err(error) = result {
            attempt.refusal = Some(error);
        }
        return Ok(attempt);
    }
    let command = tool.signing_command(
        ticket.capability(),
        KeyUse {
            mode: selection.mode(),
            key_type: selection.key_type(),
            handle: selection.handle(),
        },
        &payload,
        selection.namespace(),
    );
    let outcome = match command {
        Ok(command) => {
            let deadline = tool.attempt_deadline(window_left(selection.expires_at()))?;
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
        ) && window_left(ticket.selection.expires_at()) != Some(Duration::ZERO);
        let session = &mut *ticket.session;
        let evidence = guards::child_not_spawned(session, outcome)?;
        session.commit(evidence).map_err(described)?;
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
#[implements("FR-004-AC-21")]
pub(super) fn retry_at(session: &mut Session, clock: &dyn ReceiverClock) -> Result<()> {
    let admitted = guards::retry_admitted(session, clock)?;
    session.commit(admitted)
}
