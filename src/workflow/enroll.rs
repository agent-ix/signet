// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Enrolling one planned key per step: generation of a new key, or import of an
//! exact existing native identity.
use std::path::Path;

use ix_trace_rs::implements;
use uuid::Uuid;

use super::{provenance, same_tool, Attempt};
use crate::attempt::{self, ChildOutcome};
use crate::capability::SignerCapability;
use crate::enrollment::{EnrolledKey, Enrollment, EnrollmentPlan, PublicKey};
use crate::identity::{
    signer_line, ImportedIdentity, KeyReferences, LocalPolicy, NativeImport, PolicyState,
};
use crate::keys::{KeyRole, SignerMode};
use crate::openssh::{KeyUse, OpenSsh};
use crate::session::{
    lifecycle, read_bounded, EnrollStage, EnrollStep, EnrollWork, NativeReference, Operation,
    OperatorAction, Session, SessionRecord, StepKey, Work, SESSION_VERSION,
};
use crate::statement::digest;
use crate::{Error, ErrorCode, ErrorLayer, Result};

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

fn identity_refusal(message: &'static str) -> Error {
    Error::new(ErrorCode::Identity, ErrorLayer::Identity, message)
}

/// Create an enrollment session for an admitted plan. Every refusal that needs
/// no child is decided first and leaves no session.
#[implements(
    "FR-004-AC-1",
    "FR-005-AC-2",
    "FR-005-AC-7",
    "FR-005-AC-13",
    "FR-005-AC-15",
    "FR-012-AC-4",
    "FR-015-AC-3"
)]
pub fn begin_enrollment(
    root: &Path,
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
    policy: &LocalPolicy,
    native: Option<&NativeImport<'_>>,
) -> Result<Session> {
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

fn current_step(session: &Session) -> Result<EnrollStep> {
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
fn step_guard(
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

/// One admitted generation attempt.
pub(super) struct Generation {
    pub(super) step: EnrollStep,
    pub(super) capability: SignerCapability,
}

/// Checkpoint one generation attempt for the current step.
#[implements("FR-004-AC-2", "FR-004-AC-7", "FR-005-AC-4", "FR-005-AC-16")]
pub(super) fn begin_generation(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
    action: OperatorAction,
) -> Result<Generation> {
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
    session.make_key_directory(step.role)?;
    session.commit(|record| record.begin(action))?;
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
    let (exit, class, known) = match outcome {
        ChildOutcome::NotSpawned => {
            session
                .commit(SessionRecord::not_spawned)
                .map_err(described)?;
            return Attempt::of(session, Some(outcome), Some(outcome.refusal()));
        }
        ChildOutcome::Exited { code, class } => (Some(code), class, true),
        ChildOutcome::Signalled { .. } | ChildOutcome::TimedOut | ChildOutcome::Lost => {
            (None, None, false)
        }
    };
    session
        .commit(|record| record.child_ended(exit, class, known))
        .map_err(described)?;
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

/// Check one key as the enrolled key of a step.
#[implements(
    "FR-013-AC-1",
    "FR-015-AC-4",
    "FR-015-AC-5",
    "FR-005-AC-3",
    "FR-012-AC-6"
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

/// Save a step's identity; the whole list must form an enrollment once complete.
pub(super) fn save_identity(session: &mut Session, found: StepKey, imported: bool) -> Result<()> {
    let work = session.record().enrolling()?;
    let mut keys: Vec<_> = work
        .steps
        .iter()
        .filter_map(|step| step.identity.as_ref().map(|found| found.key.clone()))
        .collect();
    keys.push(found.key.clone());
    if keys.len() == work.steps.len() {
        Enrollment::new(&work.principal, keys).map_err(|error| error.at(ErrorLayer::Identity))?;
    }
    session.commit(|record| record.identity(found, imported))
}

/// Record the current step's generated key when both its files exist.
/// `Ok(false)` records the absence of an identity.
#[implements("FR-004-AC-2", "FR-004-AC-8", "FR-004-AC-9", "NFR-001-AC-1")]
pub(super) fn record_identity(session: &mut Session, tool: &OpenSsh) -> Result<bool> {
    let step = current_step(session)?;
    let paths = [session.key_path(step.role), session.public_path(step.role)];
    session.check_artifacts()?;
    if paths.iter().any(|path| {
        matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }) {
        session.commit(SessionRecord::artifact_absent)?;
        return Ok(false);
    }
    let unusable = || identity_refusal("generated key files are changed, unreadable or symlinked");
    session.seal(&paths).map_err(|_| unusable())?;
    let [handle, public_key] =
        paths.map(|path| std::fs::canonicalize(path).map_err(|_| unusable()));
    let principal = session.record().enrolling()?.principal.clone();
    let found = observe_key(
        tool,
        &principal,
        &step,
        KeyReferences {
            handle: handle?,
            public_key: public_key?,
            native_identity: None,
        },
    )?;
    save_identity(session, found, false)?;
    Ok(true)
}

/// Import the planned native identity: one save, no child and no prompt.
#[implements("FR-005-AC-14", "FR-005-AC-15", "FR-013-AC-2")]
fn import_step(session: &mut Session, tool: &OpenSsh, policy: &LocalPolicy) -> Result<()> {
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
    let principal = session.record().enrolling()?.principal.clone();
    let found = observe_key(tool, &principal, &step, observed.into_parts())?;
    save_identity(session, found, true)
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
    "NFR-001-AC-3"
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
