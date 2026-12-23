// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Product operations shared by the CLI/TUI and future consumers. The core
//! decides every admission; drivers hold no guard.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::Serialize;
use uuid::Uuid;

use crate::acceptance::{self, AcceptanceVerdict, SelectedPolicy, SystemClock};
use crate::attempt::ChildOutcome;
use crate::capability::KeyCapability;
use crate::grading::Grade;
use crate::identity::{IdentityPolicy, ReceiverEnrollment};
use crate::keys::{KeyRole, KeyType, SignerMode, Tier};
use crate::openssh::OpenSsh;
use crate::session::{
    self, lifecycle, read_artifact, Checkpoint, EnrollStage, Operation, OperationKind,
    OperatorAction, Provenance, SessionRecord, SessionView, SignStage, Stage, Work,
};
use crate::statement::{digest, render, Profile, Response, SignatureEntry, MAX_SIGNATURE};
use crate::{Error, ErrorCode, ErrorLayer, Result};

mod approval;
#[cfg(feature = "cli")]
mod dialogue;
mod enroll;
#[cfg(feature = "cli")]
pub(crate) mod git_approval;
pub(crate) mod guards;
#[cfg(feature = "cli")]
pub(crate) mod key_sets;
/// Select the same recoverable sessions for CLI and TUI policy overrides.
#[cfg(feature = "cli")]
#[implements("FR-007-AC-17")]
pub fn session_root(home: &Path, policy: &Path) -> PathBuf {
    key_sets::KeySet::for_policy(home, policy)
        .root(home)
        .join("sessions")
}
mod offer;
mod output;
mod platform;
mod publish;
mod receive;
mod recover;
#[cfg(all(feature = "cli", any(target_os = "linux", target_os = "macos")))]
pub(crate) mod registration;
mod request;
mod sign;
mod trust;

pub use crate::session::{archive, ArchivedSession};
pub use approval::{
    answer_exchange, await_approval, request_approval, waiting_approval, ApprovalAsk,
};
#[cfg(feature = "cli")]
pub use dialogue::{discard_typed_input, input_ended, show, unreadable_input};
pub use enroll::{begin_enrollment, enroll_step};
pub use offer::{
    admit_prompts, home_offers, next_step, policy_overview, published_enrollment, require_home,
    NextStep, PolicyOverview, Prompts,
};
pub use output::FreshOutput;
pub use platform::{LocalVerification, Probe};
pub use publish::publish_enrollment;
pub use receive::{receive, Receipt, Receiving};
pub use recover::{reconcile, Reconciled};
pub use request::{
    create_request, import_for_signing, import_request, statement_for, DEFAULT_LIFETIME_SECONDS,
};
pub use sign::{
    begin_sign_work, begin_sign_work_guarded, prepare_sign, retry, sign_step, CompletionEvidence,
    SignSelection, WorkTicket,
};
pub use trust::{
    export_trust, import_trust, preview_trust, signer_enrollment, Expectation, TrustPreview,
    TrustedKey,
};

/// Key types the prerequisite report states a security-key or post-quantum
/// capability for.
const REPORTED_KEY_TYPES: [KeyType; 5] = [
    KeyType::Ed25519Sk,
    KeyType::EcdsaSk,
    KeyType::Ecdsa384Sk,
    KeyType::Mldsa44Ed25519,
    KeyType::Mldsa87P384,
];
/// One route's observed key capability, with the strength of its key type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RouteReport {
    /// Signer mode the capability was asked for.
    pub mode: SignerMode,
    /// Key type asked about.
    pub key_type: KeyType,
    /// Strength tier of that key type.
    pub tier: Tier,
    /// The capability machine's answer.
    pub capability: KeyCapability,
    /// What a refused route lacks.
    pub reason: Option<Refusal>,
}
fn platform_os() -> &'static str {
    #[cfg(all(test, target_os = "linux", feature = "cli"))]
    if crate::native::SIMULATED.get() == Some(&SignerMode::WindowsHello) {
        return "windows";
    }
    std::env::consts::OS
}

/// Read-only prerequisite report; no installation or hardware interaction occurs.
#[derive(Clone, Debug, Serialize)]
pub struct SetupReport {
    /// Platform signing is independent of the OpenSSH FIDO provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_signer: Option<RouteReport>,
    /// Host-level refusal independent of the selected tool's capabilities.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_refusal: Option<Refusal>,
    /// Read-only system availability. This grants no signing authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_verification: Option<LocalVerification>,
    /// Exact selected executable.
    pub keygen: PathBuf,
    /// Sibling ssh version.
    pub openssh_version: String,
    /// The software Ed25519 route.
    pub software: RouteReport,
    /// Each security-key and post-quantum type.
    pub key_types: Vec<RouteReport>,
    /// Import of an existing macOS native identity.
    pub macos_native: RouteReport,
    /// What choosing the native route, or a hardware declaration of its
    /// strength, means.
    pub macos_native_requires: &'static str,
    /// Trusted display capabilities remain unavailable.
    pub trusted_display: bool,
    /// Clear local prerequisites and next action.
    pub next_action: &'static str,
}
/// Strength statement of the native route and the hardware declarations that
/// share it.
const NATIVE_REQUIRES: &str = "macos_native, macos_se_biometric and windows_hello_tpm keys are \
    tier classical_256: each needs a post-quantum companion key, alone it is incomplete, and a \
    verifier policy may also require a signature stronger than 256 bits";
#[implements("FR-005-AC-6", "FR-005-AC-10", "FR-005-AC-17")]
fn route(tool: &OpenSsh, key_type: KeyType, mode: SignerMode) -> Result<RouteReport> {
    let assessed = tool.assess(key_type, mode)?;
    Ok(RouteReport {
        mode,
        key_type,
        tier: key_type.tier(),
        capability: assessed.capability(),
        reason: assessed
            .reason()
            .map(|reason| Refusal::from(&reason.refusal(key_type, tool.path()))),
    })
}
/// Detect tools/providers without creating identities or installing packages.
#[implements(
    "FR-005-AC-1",
    "FR-005-AC-6",
    "FR-005-AC-17",
    "FR-018-AC-1",
    "FR-018-AC-19"
)]
pub fn setup(tool: &OpenSsh) -> Result<SetupReport> {
    let storage_refusal = session::require_private_storage(ErrorLayer::Session)
        .err()
        .as_ref()
        .map(Refusal::from);
    let next_action = if storage_refusal.is_some() {
        "Use a supported host to set up signing. You can check this computer’s capabilities here."
    } else {
        "Enroll one signer. Local file passphrase protects the handle; FIDO PIN/biometric verifies you; touch establishes presence."
    };
    let key_types = REPORTED_KEY_TYPES
        .into_iter()
        .map(|key_type| {
            let mode = if key_type.is_security_key() {
                SignerMode::YubikeyTouch
            } else {
                SignerMode::Software
            };
            route(tool, key_type, mode)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(SetupReport {
        platform_signer: match platform_os() {
            "windows" => Some(route(tool, KeyType::EcdsaSk, SignerMode::WindowsHello)?),
            "linux" => Some(route(tool, KeyType::Ecdsa, SignerMode::LinuxFingerprint)?),
            _ => None,
        },
        storage_refusal,
        local_verification: platform::inspect(tool),
        keygen: tool.path().to_owned(),
        openssh_version: tool.version()?,
        software: route(tool, KeyType::Ed25519, SignerMode::Software)?,
        key_types,
        macos_native: route(tool, KeyType::EcdsaSk, SignerMode::MacosNative)?,
        macos_native_requires: NATIVE_REQUIRES,
        trusted_display: false,
        next_action,
    })
}
#[implements("FR-004-AC-1", "FR-010-AC-2", "FR-010-AC-3")]
fn provenance(tool: &OpenSsh, native: bool) -> Provenance {
    #[cfg(feature = "cli")]
    let signet_revision = env!("SIGNET_SOURCE_REVISION");
    #[cfg(not(feature = "cli"))]
    let signet_revision = "unknown";
    Provenance {
        keygen: tool.path().to_owned(),
        version: tool.version().unwrap_or_else(|_| "unknown".into()),
        provider: native.then(|| PathBuf::from("/usr/lib/ssh-keychain.dylib")),
        signet_revision: signet_revision.to_owned(),
    }
}
/// Whether the selected tool is the one the session was created with.
#[implements("FR-004-AC-19")]
fn same_tool(selected: &Provenance, tool: &OpenSsh) -> bool {
    let actual = provenance(tool, selected.provider.is_some());
    selected.keygen == actual.keygen && selected.version == actual.version
}

/// How far a saved session got, for a driver's emphasis only. No admission is
/// decided from it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Condition {
    /// The goal is reached.
    Done,
    /// An attempt failed.
    Failed,
    /// What happened is not yet known.
    Uncertain,
    /// Work remains and nothing is wrong.
    Open,
}

/// The public view of a saved session: no private path and no stored prose.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SessionSummary {
    /// Record version.
    pub version: u32,
    /// The session.
    pub session_id: Uuid,
    /// The current attempt.
    pub operation_id: Uuid,
    /// Enrollment or signing.
    pub kind: OperationKind,
    /// Saved state.
    pub stage: Stage,
    /// Role of the key the current step uses.
    pub role: Option<KeyRole>,
    /// Fingerprint of the primary key, once known.
    pub fingerprint: Option<String>,
    /// The report of the step a report addresses.
    pub operator_action: OperatorAction,
    /// Derived from the kind and state.
    pub next_action: &'static str,
}
impl SessionSummary {
    /// Describe a record.
    #[implements("FR-012-AC-3", "FR-012-AC-6")]
    pub fn of(record: &SessionRecord) -> Self {
        let (role, fingerprint) = match &record.work {
            Work::Sign(work) => (
                work.current()
                    .and_then(|i| work.steps.get(i))
                    .map(|step| step.role),
                Some(work.enrollment.primary().public.fingerprint.clone()),
            ),
            Work::Enroll(work) => (
                work.current()
                    .and_then(|i| work.steps.get(i))
                    .map(|step| step.role),
                work.steps
                    .iter()
                    .filter(|step| step.role == KeyRole::Primary)
                    .find_map(|step| step.identity.as_ref())
                    .map(|found| found.key.public.fingerprint.clone()),
            ),
        };
        Self {
            version: record.version,
            session_id: record.session_id,
            operation_id: record.operation_id,
            kind: record.kind(),
            stage: record.stage(),
            role,
            fingerprint,
            operator_action: record.operator_action(),
            next_action: lifecycle::next_action(Some(record.stage())),
        }
    }
    /// The kind's wire name.
    pub const fn kind_name(&self) -> &'static str {
        match self.kind {
            OperationKind::Enroll => "enroll",
            OperationKind::Sign => "sign",
        }
    }
    /// The stage's wire name.
    pub const fn stage_name(&self) -> &'static str {
        self.stage.as_str()
    }
    /// How far the session got.
    #[implements("FR-007-AC-5")]
    pub const fn condition(&self) -> Condition {
        match self.stage {
            Stage::Sign(stage) => match stage {
                SignStage::Verified => Condition::Done,
                SignStage::ObservedFailure => Condition::Failed,
                SignStage::AwaitingHuman | SignStage::UnknownInteraction => Condition::Uncertain,
                SignStage::NotStarted | SignStage::PartiallySigned | SignStage::ObservedSuccess => {
                    Condition::Open
                }
            },
            Stage::Enroll(stage) => match stage {
                EnrollStage::Published => Condition::Done,
                EnrollStage::ObservedFailure => Condition::Failed,
                EnrollStage::AwaitingHuman
                | EnrollStage::UnknownInteraction
                | EnrollStage::Publishing => Condition::Uncertain,
                EnrollStage::NotStarted
                | EnrollStage::PartiallyEnrolled
                | EnrollStage::ObservedSuccess
                | EnrollStage::ReadyToPublish => Condition::Open,
            },
        }
    }
}
/// Provider for the current step's prompt. Admission is checked again at dispatch.
#[cfg(feature = "cli")]
#[implements("FR-007-AC-4", "FR-018-AC-2", "FR-018-AC-15")]
pub(crate) fn prompt_step(
    session: &Checkpoint,
) -> Result<(
    SignerMode,
    crate::authenticator::AuthenticatorClass,
    usize,
    usize,
)> {
    match &session.record().work {
        Work::Sign(work) => work.current().and_then(|i| {
            work.enrollment.keys().iter().nth(i).map(|key| {
                (
                    key.public.mode,
                    key.public.declared_class,
                    i + 1,
                    work.enrollment.keys().iter().count(),
                )
            })
        }),
        Work::Enroll(work) => work.current().and_then(|i| {
            work.steps
                .get(i)
                .map(|step| (step.mode, step.declared_class, i + 1, work.steps.len()))
        }),
    }
    .ok_or_else(|| {
        crate::Error::new(
            crate::ErrorCode::Invalid,
            crate::ErrorLayer::Session,
            "No current step to display",
        )
    })
}

/// The public view of an open or read session.
#[implements("FR-012-AC-2")]
pub fn summary(session: &Checkpoint) -> SessionSummary {
    SessionSummary::of(session.record())
}
/// Public subject of a saved operation for the terminal's review and export screens.
#[cfg(feature = "cli")]
#[implements("FR-007-AC-5")]
pub(crate) fn session_subject(
    session: &Checkpoint,
) -> (&str, Option<&crate::statement::Statement>) {
    match &session.record().work {
        Work::Enroll(work) => (&work.principal, None),
        Work::Sign(work) => {
            let statement = work.request.statement();
            (&statement.fields().principal, Some(statement))
        }
    }
}
/// A typed refusal as data.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Refusal {
    /// Stable code.
    pub code: &'static str,
    /// The layer that failed.
    pub layer: &'static str,
    /// Safe explanation.
    pub message: String,
}
impl From<&Error> for Refusal {
    fn from(error: &Error) -> Self {
        Self {
            code: error.code.as_str(),
            layer: error.layer.as_str(),
            message: error.message.to_string(),
        }
    }
}

/// The public facts of a step whose result was not accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReport {
    /// The session the step belongs to.
    pub session_id: Uuid,
    /// The saved state after the step.
    pub stage: &'static str,
    /// How the child ended; none when the step ran no child.
    pub child_outcome: Option<&'static str>,
    /// The class of a nonzero exit.
    pub failure_class: Option<&'static str>,
    /// Derived from the kind and state.
    pub next_action: &'static str,
}

/// The typed result of one generation, import or signing step.
#[derive(Debug)]
pub struct Attempt {
    /// The saved state after the step.
    pub session: SessionSummary,
    /// How the child ended; none when the step ran no child.
    pub outcome: Option<ChildOutcome>,
    /// The Response, once every step is verified.
    pub response: Option<Response>,
    /// Why the step was not accepted.
    pub refusal: Option<Error>,
    /// The key of the next step, when one can follow at once.
    pub next: Option<KeyRole>,
}
impl Attempt {
    /// Whether OpenSSH may have reached the person, so a report of the
    /// interaction means something.
    #[implements("FR-004-AC-20", "FR-007-AC-14", "FR-012-AC-2")]
    pub fn reportable(&self) -> bool {
        self.outcome != Some(ChildOutcome::NotSpawned)
    }
    /// The facts a driver states beside this step's refusal.
    #[implements("FR-006-AC-10", "FR-012-AC-6")]
    pub fn report(&self) -> AttemptReport {
        let (child_outcome, failure_class) = match self.outcome {
            None => (None, None),
            Some(ChildOutcome::NotSpawned) => (Some("not_spawned"), None),
            Some(ChildOutcome::Exited { class, .. }) => {
                (Some("exited"), class.map(|class| class.as_str()))
            }
            Some(ChildOutcome::Signalled { .. }) => (Some("signalled"), None),
            Some(ChildOutcome::TimedOut) => (Some("timed_out"), None),
            Some(ChildOutcome::Lost) => (Some("lost"), None),
        };
        AttemptReport {
            session_id: self.session.session_id,
            stage: self.session.stage_name(),
            child_outcome,
            failure_class,
            next_action: self.session.next_action,
        }
    }
    #[implements("FR-012-AC-6", "FR-015-AC-10")]
    fn of(
        session: &Checkpoint,
        outcome: Option<ChildOutcome>,
        refusal: Option<Error>,
    ) -> Result<Self> {
        let summary = SessionSummary::of(session.record());
        let response = if session.stage() == Stage::Sign(SignStage::Verified) {
            Some(response(session)?)
        } else {
            None
        };
        let next = matches!(
            session.stage(),
            Stage::Sign(SignStage::PartiallySigned) | Stage::Enroll(EnrollStage::PartiallyEnrolled)
        )
        .then_some(summary.role)
        .flatten()
        .filter(|_| refusal.is_none());
        Ok(Self {
            session: summary,
            outcome,
            response,
            refusal,
            next,
        })
    }
}

/// One session directory of a listing.
#[derive(Clone, Debug, Serialize)]
pub struct SessionEntry {
    /// The session.
    pub session_id: Uuid,
    /// Its state, when readable.
    pub summary: Option<SessionSummary>,
    /// Why it cannot be read: unreadable, inconsistent or busy.
    pub refusal: Option<Refusal>,
}
/// Every session, each on its own: one that cannot be read never hides another.
/// Takes no exclusive lock and writes nothing.
#[implements("FR-006-AC-6", "FR-012-AC-5", "FR-013-AC-6")]
pub fn list(root: &Path) -> Result<Vec<SessionEntry>> {
    Ok(session::session_ids(root)?
        .into_iter()
        .map(|session_id| match SessionView::read(root, session_id) {
            Ok(view) => SessionEntry {
                session_id,
                summary: Some(SessionSummary::of(view.record())),
                refusal: None,
            },
            Err(error) => SessionEntry {
                session_id,
                summary: None,
                refusal: Some(Refusal::from(&error)),
            },
        })
        .collect())
}
/// Each operation with admission or the typed refusal, by the saved state. An
/// unreadable session offers archive only.
#[implements("FR-012-AC-1", "FR-012-AC-5")]
pub fn offered_operations(root: &Path, id: Uuid) -> Vec<(Operation, Result<()>)> {
    let view = SessionView::read(root, id);
    Operation::ALL
        .iter()
        .map(|&operation| {
            let admission = match &view {
                Ok(view) => lifecycle::require(view.stage(), operation),
                Err(_) if operation == Operation::Archive => Ok(()),
                Err(error) => Err(Error::new(error.code, error.layer, error.message.clone())),
            };
            (operation, admission)
        })
        .collect()
}

/// The Response of a verified session, with every step's signature in signer
/// order. No other session yields one.
#[implements("FR-006-AC-5", "FR-008-AC-2", "FR-015-AC-10", "FR-004-AC-24")]
pub fn response(session: &Checkpoint) -> Result<Response> {
    lifecycle::require(session.stage(), Operation::Response)?;
    session.check_artifacts()?;
    let work = session.record().signing()?;
    let unreadable = || {
        Error::new(
            ErrorCode::Artifact,
            ErrorLayer::Session,
            "signature must be bounded ASCII OpenSSH text",
        )
    };
    let signatures = work
        .steps
        .iter()
        .map(|step| {
            let verified = step.verified.as_ref().ok_or_else(unreadable)?;
            let bytes = read_artifact(&session.step_signature_path(verified.operation_id))?;
            let signature = String::from_utf8(bytes).map_err(|_| unreadable())?;
            if signature.len() > MAX_SIGNATURE || !signature.is_ascii() {
                return Err(unreadable());
            }
            Ok(SignatureEntry {
                role: step.role,
                signature,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Response::new(work.request.clone(), signatures).map_err(|error| error.at(ErrorLayer::Session))
}

/// Whether a signer's own signature counts as made: every identity fact holds.
/// A receiver's strength rule does not turn a made signature into a failed one.
#[implements("FR-003-AC-14", "FR-015-AC-9")]
const fn signature_verified(grade: Grade) -> bool {
    match grade {
        Grade::Approved | Grade::WeakAlgorithm | Grade::BelowPolicy | Grade::PostQuantumMissing => {
            true
        }
        Grade::InvalidSignature
        | Grade::KeyTypeMismatch
        | Grade::Untrusted
        | Grade::PresenceMissing
        | Grade::Incomplete => false,
    }
}
/// Re-evaluate a signer's own response against its own policy. The audience is
/// the one the signer put in the request.
#[implements("FR-017-AC-6", "FR-003-AC-4")]
fn evaluate_own(
    response: &Response,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    verifier: &SelectedPolicy,
) -> Result<AcceptanceVerdict> {
    let receiver = ReceiverEnrollment::of_signer(&policy.snapshot()?)?;
    Ok(acceptance::inspect(
        response,
        &receiver,
        verifier,
        &response.request().statement().fields().audience,
        &SystemClock,
        tool,
    )?
    .verdict)
}

/// Version of the evidence export.
const EXPORT_VERSION: u32 = 2;
/// The public facts of one signed step.
#[derive(Clone, Debug, Serialize)]
pub struct ExportStep {
    /// Part the key plays.
    pub role: KeyRole,
    /// Digest of the exact signature bytes.
    pub signature_digest: String,
    /// Human action, explicitly separate and bounded.
    pub operator_action: OperatorAction,
}
/// Public evidence bundle built from a fixed schema, never a directory archive.
#[derive(Clone, Debug, Serialize)]
pub struct EvidenceExport {
    /// Evidence protocol version.
    pub version: u32,
    /// Public session UUID.
    pub session_id: Uuid,
    /// Public UUID of the last attempt.
    pub operation_id: Uuid,
    /// Exact request and opaque signatures.
    pub response: Response,
    /// Sanitized independent observations with no raw logs or private references.
    pub verification: AcceptanceVerdict,
    /// Digest of exact signed request bytes.
    pub request_digest: String,
    /// One entry per signature, in signer order.
    pub steps: Vec<ExportStep>,
    /// The tool that made this observation.
    pub tool_version: String,
}
/// Reverify exact artifacts and emit only the public schema allowlist. A read:
/// it writes nothing to the session.
#[implements("FR-004-AC-19", "FR-008-AC-1", "FR-008-AC-2", "FR-013-AC-6")]
pub fn export(
    session: &SessionView,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    verifier: &SelectedPolicy,
) -> Result<EvidenceExport> {
    lifecycle::require(session.stage(), Operation::Evidence)?;
    let work = session.record().signing()?;
    if policy.snapshot()?.enrollment != work.enrollment {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Policy,
            "current policy differs from immutable session identity",
        ));
    }
    let response = response(session)?;
    let verification = evaluate_own(&response, tool, policy, verifier)?;
    if !signature_verified(verification.grade()) {
        if let Some(refusal) = verification.refusal() {
            return Err(refusal);
        }
    }
    let steps = work
        .steps
        .iter()
        .filter_map(|step| {
            step.verified.as_ref().map(|verified| ExportStep {
                role: step.role,
                signature_digest: verified.signature_digest.clone(),
                operator_action: step.operator_action,
            })
        })
        .collect();
    Ok(EvidenceExport {
        version: EXPORT_VERSION,
        session_id: session.record().session_id,
        operation_id: work
            .steps
            .last()
            .and_then(|step| step.verified.as_ref())
            .map_or(session.record().operation_id, |v| v.operation_id),
        request_digest: digest(&response.request().signing_bytes()?),
        response,
        verification,
        steps,
        tool_version: tool.version().unwrap_or_else(|_| "unknown".into()),
    })
}
/// Full safe renderer used before handing a local terminal to OpenSSH.
pub fn signing_text(session: &Checkpoint) -> Result<String> {
    render(
        session.record().signing()?.request.statement(),
        Profile::FullV2,
    )
}
#[cfg(test)]
mod tests;
