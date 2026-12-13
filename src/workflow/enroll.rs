// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Enrolling one planned key per step: generation of a new key, or import of an
//! exact existing native identity.
use std::path::Path;

use ix_trace_rs::implements;
use uuid::Uuid;

use super::guards::{self, current_step, require_fresh, Generated};
use super::{provenance, Attempt};
use crate::attempt::{self, ChildOutcome};
use crate::capability::SignerCapability;
use crate::enrollment::EnrollmentPlan;
use crate::identity::{ImportedIdentity, LocalPolicy, NativeImport};
use crate::keys::SignerMode;
use crate::openssh::{KeyUse, OpenSsh};
use crate::session::{
    lifecycle, EnrollStage, EnrollStep, EnrollWork, NativeReference, Operation, OperatorAction,
    Session, SessionRecord, Work, SESSION_VERSION,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Create an enrollment session for an admitted plan. Every refusal that needs
/// no child is decided first and leaves no session.
#[implements(
    "FR-004-AC-1",
    "FR-005-AC-2",
    "FR-005-AC-7",
    "FR-005-AC-13",
    "FR-005-AC-15",
    "FR-012-AC-4",
    "FR-015-AC-3",
    "FR-018-AC-19"
)]
pub fn begin_enrollment(
    root: &Path,
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
    policy: &LocalPolicy,
    native: Option<&NativeImport<'_>>,
) -> Result<Session> {
    crate::session::require_private_storage(ErrorLayer::Session)?;
    create_enrollment(
        root,
        tool,
        plan,
        policy,
        native,
        attempt::require_local_terminal,
    )
}

/// `terminal` is the last preflight fact: a person must be there for the keys.
pub(super) fn create_enrollment(
    root: &Path,
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
    policy: &LocalPolicy,
    native: Option<&NativeImport<'_>>,
    terminal: impl FnOnce() -> Result<()>,
) -> Result<Session> {
    for choice in plan.keys().iter() {
        tool.signer_capability(choice.key_type(), choice.mode())?;
    }
    require_fresh(policy)?;
    let imports = plan
        .keys()
        .iter()
        .any(|choice| choice.mode() == SignerMode::MacosNative);
    if imports != native.is_some() {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "exactly a native key is imported, from a handle, public file, identity and fingerprint",
        ));
    }
    let reference = native
        .map(|import| {
            let parts = ImportedIdentity::observe(tool, import)?.into_parts();
            Ok::<_, Error>(NativeReference {
                handle: parts.handle,
                public_key: parts.public_key,
                identity_reference: import.identity_reference.to_owned(),
                fingerprint: import.expected_fingerprint.to_owned(),
            })
        })
        .transpose()?;
    terminal()?;
    let steps = plan
        .keys()
        .iter()
        .map(|choice| EnrollStep {
            role: choice.role(),
            mode: choice.mode(),
            key_type: choice.key_type(),
            declared_class: choice.declared_class(),
            import: reference
                .clone()
                .filter(|_| choice.mode() == SignerMode::MacosNative),
            operator_action: OperatorAction::Unknown,
            identity: None,
        })
        .collect();
    Session::create(
        root,
        SessionRecord {
            version: SESSION_VERSION,
            session_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            provenance: provenance(tool, imports),
            artifacts: Vec::new(),
            work: Work::Enroll(Box::new(EnrollWork {
                stage: EnrollStage::NotStarted,
                principal: plan.principal().to_owned(),
                steps,
                attempt: None,
                publication: None,
            })),
        },
    )
}

/// One admitted generation attempt.
pub(super) struct Generation {
    pub(super) step: EnrollStep,
    pub(super) capability: SignerCapability,
}

/// Checkpoint one generation attempt for the current step.
#[implements("FR-004-AC-2", "FR-004-AC-7", "FR-005-AC-16")]
pub(super) fn begin_generation(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
    action: OperatorAction,
) -> Result<Generation> {
    let (begun, step, capability) = guards::generation_admitted(session, tool, policy, action)?;
    session.make_key_directory(step.role)?;
    session.commit(begun)?;
    Ok(Generation { step, capability })
}

/// Record the end of this invocation's own generation child.
#[implements("FR-004-AC-16", "FR-012-AC-6", "FR-005-AC-16")]
pub(super) fn finish_generation(
    session: &mut Session,
    tool: &OpenSsh,
    outcome: ChildOutcome,
) -> Result<Attempt> {
    let described = |mut error: Error| {
        error
            .context
            .insert("child_outcome".into(), format!("{outcome:?}"));
        error
    };
    if outcome == ChildOutcome::NotSpawned {
        let evidence = guards::child_not_spawned(session, outcome)?;
        session.commit(evidence).map_err(described)?;
        return Attempt::of(session, Some(outcome), Some(outcome.refusal()));
    }
    let ended = guards::generation_ended(session, outcome)?;
    session.commit(ended).map_err(described)?;
    let known = matches!(outcome, ChildOutcome::Exited { .. });
    let refusal = if known {
        match record_identity(session, tool) {
            Ok(true) => None,
            Ok(false) => Some(outcome.refusal()),
            Err(error) if error.code == ErrorCode::Storage => return Err(described(error)),
            Err(error) => Some(error),
        }
    } else {
        Some(outcome.refusal())
    };
    Attempt::of(session, Some(outcome), refusal)
}

/// Record the current step's generated key when both its files exist.
/// `Ok(false)` records the absence of an identity.
#[implements("FR-004-AC-2", "FR-004-AC-9", "FR-004-AC-25")]
pub(super) fn record_identity(session: &mut Session, tool: &OpenSsh) -> Result<bool> {
    Ok(match guards::generated_identity(session, tool)? {
        Generated::Absent(absent) => {
            session.commit(absent)?;
            false
        }
        Generated::Step(found) => {
            session.commit(found)?;
            true
        }
        Generated::Last(found) => {
            session.commit(found)?;
            true
        }
    })
}

/// Import the planned native identity: one save, no child and no prompt.
#[implements("FR-005-AC-14")]
fn import_step(session: &mut Session, tool: &OpenSsh, policy: &LocalPolicy) -> Result<()> {
    let imported = guards::imported_identity(session, tool, policy)?;
    session.commit(imported)
}

/// Enroll the current step's key: generate it once at the local terminal, or
/// import the planned native identity.
///
/// A refusal decided before the child leaves the session unchanged and is the
/// returned error. A generation is never repeated.
#[implements(
    "FR-004-AC-1",
    "FR-004-AC-2",
    "FR-004-AC-25",
    "FR-005-AC-16",
    "FR-012-AC-6",
    "FR-015-AC-3",
    "NFR-001-AC-2",
    "NFR-001-AC-3",
    "FR-018-AC-6"
)]
pub fn enroll_step(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
    action: OperatorAction,
) -> Result<Attempt> {
    session.record().enrolling()?;
    lifecycle::require(session.stage(), Operation::GenerateOrImport)?;
    if current_step(session)?.import.is_some() {
        import_step(session, tool, policy)?;
        return Attempt::of(session, None, None);
    }
    attempt::require_local_terminal()?;
    // A zero wait limit refuses before anything is saved.
    let deadline = tool.attempt_deadline(None)?;
    let Generation { step, capability } = begin_generation(session, tool, policy, action)?;
    if step.mode.platform_key() {
        let result = crate::native::enroll(session, step.mode, deadline);
        let mut attempt = finish_generation(session, tool, crate::native::outcome(&result))?;
        if let Err(error) = result {
            attempt.refusal = Some(error);
        }
        return Ok(attempt);
    }
    let handle = session.key_path(step.role);
    let outcome = match tool.generation_command(
        &capability,
        KeyUse {
            mode: step.mode,
            key_type: step.key_type,
            handle: &handle,
        },
    ) {
        Ok(command) => attempt::run(command, deadline, std::io::stderr()),
        Err(_) => ChildOutcome::NotSpawned,
    };
    finish_generation(session, tool, outcome)
}
