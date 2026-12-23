// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The transition tables of both operation kinds, the operations each saved
//! state and each policy state offer, and the next action shown for them. Pure:
//! no file, process or clock access.
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::identity::PolicyState;
use crate::{Error, ErrorCode, ErrorLayer, Machine, UndeclaredTransition};

/// A durable operation's kind.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// One generation or import step per planned key.
    Enroll,
    /// One signature step per statement signer.
    Sign,
}

macro_rules! states {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        pub enum $name {
            $($(#[$doc])* #[serde(rename = $text)] $variant,)+
        }
        impl $name {
            /// Every value, in table order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];
            /// Stable name.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }
        }
    };
}

states!(
    /// States of a signing session.
    SignStage {
        /// No step has a recorded attempt or signature.
        NotStarted => "not_started",
        /// Earlier steps are verified; the current step has no attempt.
        PartiallySigned => "partially_signed",
        /// Checkpoint saved before one child attempt.
        AwaitingHuman => "awaiting_human",
        /// The child exited zero; its signature is not yet verified.
        ObservedSuccess => "observed_success",
        /// The child exited nonzero, or the signature was refused.
        ObservedFailure => "observed_failure",
        /// Interrupted, timed out or without a signature.
        UnknownInteraction => "unknown_interaction",
        /// Every step is verified.
        Verified => "verified",
    }
);
states!(
    /// States of an enrollment session.
    EnrollStage {
        /// No generation or import attempt.
        NotStarted => "not_started",
        /// Earlier keys are recorded; the current step has not begun.
        PartiallyEnrolled => "partially_enrolled",
        /// Checkpoint saved before one generation attempt.
        AwaitingHuman => "awaiting_human",
        /// The child exited zero; the identity is not yet recorded.
        ObservedSuccess => "observed_success",
        /// The child exited nonzero.
        ObservedFailure => "observed_failure",
        /// Interrupted, timed out or without an exact identity.
        UnknownInteraction => "unknown_interaction",
        /// Every identity is recorded; no policy bytes written.
        ReadyToPublish => "ready_to_publish",
        /// The publication intent is saved.
        Publishing => "publishing",
        /// The policy holds every key.
        Published => "published",
    }
);

/// The saved state of a session of either kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// A signing session's state.
    Sign(SignStage),
    /// An enrollment session's state.
    Enroll(EnrollStage),
}
impl Stage {
    /// The operation kind.
    pub const fn kind(self) -> OperationKind {
        match self {
            Self::Sign(_) => OperationKind::Sign,
            Self::Enroll(_) => OperationKind::Enroll,
        }
    }
    /// Stable state name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sign(stage) => stage.as_str(),
            Self::Enroll(stage) => stage.as_str(),
        }
    }
}
impl Serialize for Stage {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Events of the signing table. `first` says whether the current step is the
/// first one, which decides where a step returns to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignEvent {
    /// Checkpoint one attempt.
    Begin,
    /// The operating system did not start the child.
    ChildNotSpawned {
        /// The current step is the first.
        first: bool,
    },
    /// The child exited zero.
    ChildSuccess,
    /// The child exited nonzero.
    ChildFailure,
    /// The outcome cannot be established.
    Interrupted,
    /// The attempt has no signature.
    SignatureAbsent,
    /// A step that is not the last verified.
    StepVerified,
    /// The last step verified.
    SignatureVerified,
    /// The attempt's signature was refused.
    SignatureRejected,
    /// An explicit human retry.
    Retry {
        /// The current step is the first.
        first: bool,
    },
}
impl SignEvent {
    const fn name(self) -> &'static str {
        match self {
            Self::Begin => "begin",
            Self::ChildNotSpawned { .. } => "child_not_spawned",
            Self::ChildSuccess => "child_success",
            Self::ChildFailure => "child_failure",
            Self::Interrupted => "interrupted",
            Self::SignatureAbsent => "signature_absent",
            Self::StepVerified => "step_verified",
            Self::SignatureVerified => "signature_verified",
            Self::SignatureRejected => "signature_rejected",
            Self::Retry { .. } => "retry",
        }
    }
}

/// Events of the enrollment table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollEvent {
    /// Checkpoint one generation attempt.
    Begin,
    /// The current native identity was imported.
    IdentityImported,
    /// The operating system did not start the child.
    ChildNotSpawned {
        /// The current step is the first.
        first: bool,
    },
    /// The child exited zero.
    ChildSuccess,
    /// The child exited nonzero.
    ChildFailure,
    /// The outcome cannot be established.
    Interrupted,
    /// The attempt left no exact identity.
    IdentityAbsent,
    /// The identity of a step that is not the last was recorded.
    StepIdentityObserved,
    /// The identity of the last step was recorded.
    IdentityObserved,
    /// Save the publication intent.
    BeginPublish,
    /// Not every intended policy file exists.
    PublishIncomplete,
    /// Every intended policy file exists.
    PublishComplete,
}
impl EnrollEvent {
    const fn name(self) -> &'static str {
        match self {
            Self::Begin => "begin",
            Self::IdentityImported => "identity_imported",
            Self::ChildNotSpawned { .. } => "child_not_spawned",
            Self::ChildSuccess => "child_success",
            Self::ChildFailure => "child_failure",
            Self::Interrupted => "interrupted",
            Self::IdentityAbsent => "identity_absent",
            Self::StepIdentityObserved => "step_identity_observed",
            Self::IdentityObserved => "identity_observed",
            Self::BeginPublish => "begin_publish",
            Self::PublishIncomplete => "publish_incomplete",
            Self::PublishComplete => "publish_complete",
        }
    }
}

/// What is known about a native or device operation after it was asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptOutcome {
    /// No native or device operation started.
    NotStarted,
    /// Work started but its result cannot be confirmed; never retry implicitly.
    OutcomeUnknown,
    /// A command completed with an observed exit.
    Completed(Option<i32>),
}
impl AttemptOutcome {
    /// The signing event of this outcome; no start has no child-result event.
    #[implements("FR-003-AC-10", "FR-011-AC-2")]
    pub const fn sign_event(self) -> Option<SignEvent> {
        match self {
            Self::NotStarted => None,
            Self::OutcomeUnknown => Some(SignEvent::Interrupted),
            Self::Completed(Some(0)) => Some(SignEvent::ChildSuccess),
            Self::Completed(_) => Some(SignEvent::ChildFailure),
        }
    }
    /// The enrollment event of this outcome.
    #[implements("FR-003-AC-10")]
    pub const fn enroll_event(self) -> Option<EnrollEvent> {
        match self {
            Self::NotStarted => None,
            Self::OutcomeUnknown => Some(EnrollEvent::Interrupted),
            Self::Completed(Some(0)) => Some(EnrollEvent::ChildSuccess),
            Self::Completed(_) => Some(EnrollEvent::ChildFailure),
        }
    }
}

/// The one transition function of the signing machine.
#[implements("FR-004-AC-7", "FR-004-AC-21", "FR-004-AC-24", "FR-013-AC-5")]
pub fn sign_next(from: SignStage, event: SignEvent) -> Result<SignStage, UndeclaredTransition> {
    use SignEvent as E;
    use SignStage as S;
    let undeclared = Err(UndeclaredTransition {
        machine: Machine::Signing,
        state: from.as_str(),
        event: event.name(),
    });
    let returned = |first| {
        if first {
            S::NotStarted
        } else {
            S::PartiallySigned
        }
    };
    match from {
        S::NotStarted | S::PartiallySigned => match event {
            E::Begin => Ok(S::AwaitingHuman),
            E::ChildNotSpawned { .. }
            | E::ChildSuccess
            | E::ChildFailure
            | E::Interrupted
            | E::SignatureAbsent
            | E::StepVerified
            | E::SignatureVerified
            | E::SignatureRejected
            | E::Retry { .. } => undeclared,
        },
        S::AwaitingHuman => match event {
            E::ChildNotSpawned { first } => Ok(returned(first)),
            E::ChildSuccess => Ok(S::ObservedSuccess),
            E::ChildFailure => Ok(S::ObservedFailure),
            E::Interrupted | E::SignatureAbsent => Ok(S::UnknownInteraction),
            E::StepVerified => Ok(S::PartiallySigned),
            E::SignatureVerified => Ok(S::Verified),
            E::SignatureRejected => Ok(S::ObservedFailure),
            E::Begin | E::Retry { .. } => undeclared,
        },
        S::ObservedSuccess => match event {
            E::SignatureAbsent => Ok(S::UnknownInteraction),
            E::StepVerified => Ok(S::PartiallySigned),
            E::SignatureVerified => Ok(S::Verified),
            E::SignatureRejected => Ok(S::ObservedFailure),
            E::Begin
            | E::ChildNotSpawned { .. }
            | E::ChildSuccess
            | E::ChildFailure
            | E::Interrupted
            | E::Retry { .. } => undeclared,
        },
        S::ObservedFailure | S::UnknownInteraction => match event {
            E::SignatureAbsent => Ok(from),
            E::StepVerified => Ok(S::PartiallySigned),
            E::SignatureVerified => Ok(S::Verified),
            E::SignatureRejected => Ok(S::ObservedFailure),
            E::Retry { first } => Ok(returned(first)),
            E::Begin
            | E::ChildNotSpawned { .. }
            | E::ChildSuccess
            | E::ChildFailure
            | E::Interrupted => undeclared,
        },
        S::Verified => undeclared,
    }
}

/// The one transition function of the enrollment machine.
#[implements("FR-004-AC-7", "FR-004-AC-25", "FR-005-AC-16", "FR-013-AC-5")]
pub fn enroll_next(
    from: EnrollStage,
    event: EnrollEvent,
) -> Result<EnrollStage, UndeclaredTransition> {
    use EnrollEvent as E;
    use EnrollStage as S;
    let undeclared = Err(UndeclaredTransition {
        machine: Machine::Enrollment,
        state: from.as_str(),
        event: event.name(),
    });
    match from {
        S::NotStarted => match event {
            E::Begin => Ok(S::AwaitingHuman),
            _ => undeclared,
        },
        S::PartiallyEnrolled => match event {
            E::Begin => Ok(S::AwaitingHuman),
            E::IdentityImported => Ok(S::ReadyToPublish),
            _ => undeclared,
        },
        S::AwaitingHuman => match event {
            E::ChildNotSpawned { first: true } => Ok(S::NotStarted),
            E::ChildNotSpawned { first: false } => Ok(S::PartiallyEnrolled),
            E::ChildSuccess => Ok(S::ObservedSuccess),
            E::ChildFailure => Ok(S::ObservedFailure),
            E::Interrupted | E::IdentityAbsent => Ok(S::UnknownInteraction),
            E::StepIdentityObserved => Ok(S::PartiallyEnrolled),
            E::IdentityObserved => Ok(S::ReadyToPublish),
            _ => undeclared,
        },
        S::ObservedSuccess | S::ObservedFailure | S::UnknownInteraction => match event {
            E::IdentityAbsent if from == S::ObservedFailure => Ok(S::ObservedFailure),
            E::IdentityAbsent => Ok(S::UnknownInteraction),
            E::StepIdentityObserved => Ok(S::PartiallyEnrolled),
            E::IdentityObserved => Ok(S::ReadyToPublish),
            _ => undeclared,
        },
        S::ReadyToPublish => match event {
            E::BeginPublish => Ok(S::Publishing),
            _ => undeclared,
        },
        S::Publishing => match event {
            E::PublishIncomplete => Ok(S::Publishing),
            E::PublishComplete => Ok(S::Published),
            _ => undeclared,
        },
        S::Published => undeclared,
    }
}

states!(
    /// Operations on a saved session.
    Operation {
        /// Sign the current step.
        Sign => "sign",
        /// Generate or import the current key.
        GenerateOrImport => "generate_or_import",
        /// Inspect artifacts; never signs or generates.
        Reconcile => "reconcile",
        /// Publish the enrollment into a policy.
        Publish => "publish",
        /// Record the operator's report.
        Report => "report",
        /// Write the Response.
        Response => "response",
        /// Export public evidence.
        Evidence => "evidence",
        /// Return a failed attempt for another one.
        Retry => "retry",
        /// Move the session out of the listing.
        Archive => "archive",
    }
);
states!(
    /// Operations that need no session.
    HomeOperation {
        /// Report prerequisites.
        Setup => "setup",
        /// Start an enrollment.
        Enroll => "enroll",
        /// Write a request file.
        CreateRequest => "create_request",
        /// Create a signing session from a request.
        ImportRequest => "import_request",
        /// Accept a response.
        Verify => "verify",
        /// Grade a response without consuming it.
        Reevaluate => "reevaluate",
        /// Write the public form of a signer policy.
        TrustExport => "trust_export",
        /// Create a verifier policy.
        TrustImport => "trust_import",
    }
);

/// The operations a saved session offers. An unreadable session offers archive
/// only, which is `None`.
#[implements("FR-012-AC-1", "FR-004-AC-22")]
pub const fn offered(stage: Option<Stage>) -> &'static [Operation] {
    use Operation::{
        Archive, Evidence, GenerateOrImport, Publish, Reconcile, Report, Response, Retry, Sign,
    };
    let Some(stage) = stage else {
        return &[Archive];
    };
    match stage {
        Stage::Sign(stage) => match stage {
            SignStage::NotStarted => &[Sign, Reconcile, Archive],
            SignStage::PartiallySigned => &[Sign, Reconcile, Report, Archive],
            SignStage::AwaitingHuman => &[Reconcile, Report],
            SignStage::ObservedSuccess => &[Reconcile, Report, Archive],
            SignStage::ObservedFailure | SignStage::UnknownInteraction => {
                &[Reconcile, Report, Retry, Archive]
            }
            SignStage::Verified => &[Reconcile, Report, Response, Evidence, Archive],
        },
        Stage::Enroll(stage) => match stage {
            EnrollStage::NotStarted => &[GenerateOrImport, Archive],
            EnrollStage::PartiallyEnrolled => &[GenerateOrImport, Reconcile, Report, Archive],
            EnrollStage::AwaitingHuman => &[Reconcile, Report],
            EnrollStage::ObservedSuccess
            | EnrollStage::ObservedFailure
            | EnrollStage::UnknownInteraction => &[Reconcile, Report, Archive],
            EnrollStage::ReadyToPublish | EnrollStage::Publishing => &[Reconcile, Publish, Archive],
            EnrollStage::Published => &[Reconcile, Archive],
        },
    }
}

/// The operations that need no session, by the selected policy's state.
#[implements("FR-012-AC-1")]
pub const fn offered_home(policy: &PolicyState) -> &'static [HomeOperation] {
    use HomeOperation::{
        CreateRequest, Enroll, ImportRequest, Reevaluate, Setup, TrustExport, TrustImport, Verify,
    };
    match policy {
        PolicyState::Absent => &[Setup, Enroll, CreateRequest, TrustImport],
        PolicyState::Incomplete => &[Setup, CreateRequest, TrustImport],
        PolicyState::Configured(_) => &[
            Setup,
            CreateRequest,
            ImportRequest,
            Verify,
            Reevaluate,
            TrustExport,
        ],
        PolicyState::Verifier(_) | PolicyState::Certified(_) => {
            &[Setup, CreateRequest, Verify, Reevaluate, TrustImport]
        }
        PolicyState::Damaged(_) => &[Setup, CreateRequest],
    }
}

/// The refusal of an operation a state does not offer.
#[implements("FR-012-AC-4", "FR-013-AC-5")]
pub(crate) fn require(stage: Stage, operation: Operation) -> crate::Result<()> {
    if offered(Some(stage)).contains(&operation) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Interrupted,
        ErrorLayer::Session,
        format!(
            "{} is not offered in {}: {}",
            operation.as_str(),
            stage.as_str(),
            next_action(Some(stage))
        ),
    ))
}

/// The next action shown for a session.
#[implements("FR-012-AC-3")]
pub const fn next_action(stage: Option<Stage>) -> &'static str {
    let Some(stage) = stage else {
        return "The session cannot be read; archive it";
    };
    match stage {
        Stage::Sign(stage) => match stage {
            SignStage::NotStarted => "Sign, or archive",
            SignStage::PartiallySigned => "Sign the next key, or archive and create a new request",
            SignStage::AwaitingHuman => "Resume to reconcile; an earlier prompt may still be open",
            SignStage::ObservedSuccess => "Resume to verify the signature, or archive",
            SignStage::ObservedFailure | SignStage::UnknownInteraction => {
                "Resume to inspect; retry by hand if no signature exists, or archive"
            }
            SignStage::Verified => "Return the response or export evidence",
        },
        Stage::Enroll(stage) => match stage {
            EnrollStage::NotStarted => "Generate the first key, or archive",
            EnrollStage::PartiallyEnrolled => "Generate or import the next key, or archive",
            EnrollStage::AwaitingHuman => {
                "Resume to reconcile; an earlier prompt may still be open"
            }
            EnrollStage::ObservedSuccess
            | EnrollStage::ObservedFailure
            | EnrollStage::UnknownInteraction => {
                "Resume to inspect, or archive and enroll again; a key is never recreated"
            }
            EnrollStage::ReadyToPublish => "Publish into a fresh policy directory",
            EnrollStage::Publishing => "Publish again into the same policy directory",
            EnrollStage::Published => "Create a request for this signer",
        },
    }
}
