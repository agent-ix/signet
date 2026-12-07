// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Product operations shared by the CLI/TUI and future consumers.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::Serialize;
use uuid::Uuid;

use crate::acceptance::{self, AcceptanceVerdict, SelectedPolicy, SystemClock};
use crate::capability::{KeyCapability, SignerCapability};
use crate::enrollment::{EnrolledKey, Enrollment, EnrollmentPlan, PublicKey};
use crate::grading::Grade;
use crate::identity::{
    check_identity, signer_line, IdentityPolicy, ImportedIdentity, KeyReferences, LocalPolicy,
    NativeImport, ReceiverEnrollment,
};
use crate::keys::{KeyChoice, KeyRole, KeyType, SignerMode, Tier};
use crate::openssh::{AuthenticatorClass, KeyUse, OpenSsh, PromptMode, Verification};
use crate::session::{
    self, ArtifactManifest, AttemptOutcome, OperationKind, OperatorAction, Provenance, Session,
    SessionRecord, Stage, Transition, SESSION_VERSION,
};
use crate::statement::{
    digest, render, Profile, Request, Response, SignatureEntry, Statement, MAX_SIGNATURE,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

mod sign_work;
pub use sign_work::{
    begin_sign_work, begin_sign_work_guarded, prepare_sign, CompletionEvidence, SignSelection,
    WorkTicket,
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
    pub reason: Option<String>,
}
/// Read-only prerequisite report; no installation or hardware interaction occurs.
#[derive(Clone, Debug, Serialize)]
pub struct SetupReport {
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
    tier classical_256: each needs a post-quantum companion key, and a verifier policy may grade \
    one alone as below policy";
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
            .map(|reason| reason.refusal(key_type, tool.path()).message.into()),
    })
}
/// Detect tools/providers without creating identities or installing packages.
#[implements("FR-005-AC-1", "FR-005-AC-6", "FR-005-AC-17")]
pub fn setup(tool: &OpenSsh) -> Result<SetupReport> {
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
        keygen: tool.path().to_owned(),
        openssh_version: tool.version()?,
        software: route(tool, KeyType::Ed25519, SignerMode::Software)?,
        key_types,
        macos_native: route(tool, KeyType::EcdsaSk, SignerMode::MacosNative)?,
        macos_native_requires: NATIVE_REQUIRES,
        trusted_display: false,
        next_action: "Enroll one signer. Local file passphrase protects the handle; FIDO PIN/biometric verifies you; touch establishes presence.",
    })
}
#[implements("FR-004-AC-1", "FR-010-AC-2", "FR-010-AC-3")]
fn provenance(tool: &OpenSsh, mode: SignerMode) -> Provenance {
    #[cfg(feature = "cli")]
    let signet_revision = env!("SIGNET_SOURCE_REVISION");
    #[cfg(not(feature = "cli"))]
    let signet_revision = "unknown";
    Provenance {
        keygen: tool.path().to_owned(),
        version: tool.version().unwrap_or_else(|_| "unknown".into()),
        provider: (mode == SignerMode::MacosNative)
            .then(|| PathBuf::from("/usr/lib/ssh-keychain.dylib")),
        signet_revision: signet_revision.to_owned(),
    }
}
/// The facts of a session's one key, fixed at creation.
struct SessionKey {
    mode: SignerMode,
    key_type: KeyType,
    declared_class: AuthenticatorClass,
}
fn new_record(
    tool: &OpenSsh,
    kind: OperationKind,
    key: SessionKey,
    principal: &str,
) -> SessionRecord {
    SessionRecord {
        version: SESSION_VERSION,
        session_id: Uuid::nil(),
        operation_id: Uuid::new_v4(),
        kind,
        stage: Stage::NotStarted,
        mode: key.mode,
        key_type: key.key_type,
        declared_class: key.declared_class,
        principal: principal.to_owned(),
        enrollment: None,
        request: None,
        request_digest: None,
        signature_digest: None,
        public_key_digest: None,
        artifacts: ArtifactManifest::for_kind(kind),
        publication: None,
        command_exit: None,
        verification: None,
        operator_action: OperatorAction::Unknown,
        pending_action: "Ready for an explicit operation; resume never retries it".into(),
        provenance: provenance(tool, key.mode),
    }
}
/// One-step sessions hold one key. A companion needs its own signing step.
#[implements("FR-005-AC-12")]
fn single_key<T>(companion: Option<&T>) -> Result<()> {
    if companion.is_some() {
        return Err(Error::new(
            ErrorCode::Unavailable,
            ErrorLayer::Session,
            "dual enrollment and signing are not available in this build",
        ));
    }
    Ok(())
}
/// Create an enrollment checkpoint before any key generation.
#[implements(
    "FR-004-AC-1",
    "FR-005-AC-2",
    "FR-005-AC-7",
    "FR-005-AC-12",
    "FR-015-AC-1"
)]
pub fn begin_enrollment(root: &Path, tool: &OpenSsh, plan: &EnrollmentPlan) -> Result<Session> {
    for choice in plan.keys().iter() {
        tool.signer_capability(choice.key_type(), choice.mode())?;
    }
    single_key(plan.keys().companion())?;
    let choice: &KeyChoice = plan.keys().primary();
    let key = SessionKey {
        mode: choice.mode(),
        key_type: choice.key_type(),
        declared_class: choice.declared_class(),
    };
    Session::create(
        root,
        new_record(tool, OperationKind::Enroll, key, plan.principal()),
    )
}
/// Run exactly one explicit enrollment, then verify the resulting public identity.
#[implements(
    "FR-004-AC-1",
    "FR-004-AC-2",
    "FR-004-AC-7",
    "FR-004-AC-8",
    "FR-005-AC-2"
)]
pub fn run_enrollment(
    session: &mut Session,
    tool: &OpenSsh,
    prompt: PromptMode,
    native: Option<NativeImport<'_>>,
) -> Result<()> {
    if session.record().kind != OperationKind::Enroll || session.record().stage != Stage::NotStarted
    {
        return Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "enrollment has already been attempted; resume only inspects artifacts",
        ));
    }
    ensure_tool(session, tool)?;
    let capability = tool.signer_capability(session.record().key_type, session.record().mode)?;
    if session.record().mode == SignerMode::MacosNative {
        let native = native.ok_or_else(|| Error::new(ErrorCode::Identity, ErrorLayer::Identity, "native import requires exact handle, public file, identity reference and fingerprint"))?;
        let imported = ImportedIdentity::observe(tool, &native)?;
        let enrollment = one_key_enrollment(session, tool, imported.into_parts())?;
        session.record_mut().enrollment = Some(enrollment);
        session.save()?;
    }
    session.begin(tool, &capability)?;
    session.record_mut().pending_action =
        "OpenSSH owns secret entry. Unknown interaction remains unknown after interruption.".into();
    session.save()?;
    if session.record().mode == SignerMode::MacosNative {
        session.record_mut().command_exit = Some(0);
    } else {
        let destination = session.key_path();
        let result = tool.generate(
            &capability,
            KeyUse {
                mode: session.record().mode,
                key_type: session.record().key_type,
                handle: &destination,
            },
            prompt,
        );
        seal_owned(session)?;
        match result {
            Ok(exit) => {
                session.record_mut().command_exit = exit;
            }
            Err(error) => {
                observe_attempt(session, AttemptOutcome::OutcomeUnknown)?;
                session.save()?;
                return Err(error);
            }
        }
    }
    observe_attempt(
        session,
        AttemptOutcome::Completed(session.record().command_exit),
    )?;
    session.save()?;
    reconcile_enrollment(session, tool)
}
/// Record the identity of a session's one key, only when the tool reads the
/// planned key type from its public key.
#[implements("FR-015-AC-4", "FR-005-AC-3", "FR-013-AC-1")]
fn one_key_enrollment(
    session: &Session,
    tool: &OpenSsh,
    references: KeyReferences,
) -> Result<Enrollment> {
    let record = session.record();
    let (key_type, fingerprint) = tool.observe_public_key(&references.public_key)?;
    if *key_type.get() != record.key_type {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "public key type differs from the planned key type",
        ));
    }
    let passphrase_protected = match references.native_identity {
        // A native handle is never opened.
        Some(_) => false,
        None => tool.passphrase_protected(&references.handle)?,
    };
    let public = PublicKey {
        role: KeyRole::Primary,
        mode: record.mode,
        key_type: record.key_type,
        declared_class: record.declared_class,
        fingerprint: fingerprint.get().clone(),
        allowed_signers_line: signer_line(&record.principal, &references.public_key)?,
    };
    Enrollment::new(
        &record.principal,
        vec![EnrolledKey {
            public,
            handle: references.handle,
            public_key: references.public_key,
            native_identity: references.native_identity,
            passphrase_protected,
        }],
    )
    .map_err(|error| error.at(ErrorLayer::Identity))
}
#[implements("FR-004-AC-2", "FR-004-AC-5", "FR-004-AC-8", "FR-004-AC-9")]
fn reconcile_enrollment(session: &mut Session, tool: &OpenSsh) -> Result<()> {
    seal_owned(session)?;
    session.check_artifacts()?;
    if matches!(session.record().stage, Stage::Publishing | Stage::Published) {
        return reconcile_publication(session, tool, false);
    }
    if session.record().enrollment.is_none()
        && session.key_path().is_file()
        && session.public_path().is_file()
    {
        let parts = KeyReferences {
            handle: std::fs::canonicalize(session.key_path())
                .map_err(Error::io_at(ErrorLayer::Session))?,
            public_key: std::fs::canonicalize(session.public_path())
                .map_err(Error::io_at(ErrorLayer::Session))?,
            native_identity: None,
        };
        let enrollment = one_key_enrollment(session, tool, parts)?;
        session.record_mut().enrollment = Some(enrollment);
    }
    if let Some(enrollment) = &session.record().enrollment {
        check_identity(enrollment, tool)?;
        let public_digest = digest(&session::read_bounded(
            &enrollment.primary().public_key,
            ErrorLayer::Identity,
        )?);
        session.record_mut().public_key_digest = Some(public_digest);
        session.transition(Transition::IdentityObserved)?;
        session.record_mut().pending_action = "Public identity found. Publish into an explicitly selected fresh local policy; key possession is checked at first signature.".into();
    } else {
        session.transition(Transition::IdentityAbsent)?;
        session.record_mut().pending_action = "Inspect the interrupted enrollment. Do not retry creation; start a new explicit operation only after resolving possible hardware identity creation.".into();
    }
    session.save()
}
/// Commit an observed exact identity to a new digest-bound local policy.
#[implements("FR-005-AC-3", "FR-005-AC-5", "FR-004-AC-8", "FR-004-AC-10")]
pub fn publish_enrollment(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> Result<Enrollment> {
    ensure_tool(session, tool)?;
    if session.record().kind != OperationKind::Enroll {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "session is not enrollment",
        ));
    }
    reconcile_enrollment(session, tool)?;
    let enrollment = session.record().enrollment.clone().ok_or_else(|| {
        Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "no exact public identity is available",
        )
    })?;
    if session.record().stage == Stage::Published {
        return Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "enrollment already published",
        ));
    }
    if let Some(intent) = &session.record().publication {
        if std::fs::canonicalize(policy.directory()).map_err(Error::io_at(ErrorLayer::Policy))?
            != intent.directory
        {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "publication target cannot change",
            ));
        }
    } else {
        let intent = policy.prepare(tool, &enrollment)?;
        session.transition(Transition::BeginPublish)?;
        session.record_mut().publication = Some(intent);
        session.save()?;
    }
    reconcile_publication(session, tool, true)?;
    session.record().enrollment.clone().ok_or_else(|| {
        Error::new(
            ErrorCode::Identity,
            ErrorLayer::Session,
            "publication identity missing",
        )
    })
}

#[implements("FR-004-AC-10", "FR-005-AC-5")]
fn reconcile_publication(session: &mut Session, tool: &OpenSsh, write_missing: bool) -> Result<()> {
    session.check_artifacts()?;
    let enrollment = session.record().enrollment.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::Identity,
            ErrorLayer::Session,
            "publication identity missing",
        )
    })?;
    let intent = session.record().publication.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "publication intent missing",
        )
    })?;
    let result =
        LocalPolicy::new(&intent.directory).publication(tool, enrollment, intent, write_missing)?;
    if result {
        let event = if session.record().stage == Stage::Published {
            Transition::RevalidatePublished
        } else {
            Transition::PublishComplete
        };
        session.transition(event)?;
        session.record_mut().pending_action = "Enrollment published. Create a request using this exact fingerprint; class remains operator-declared.".into();
    } else {
        if session.record().stage == Stage::Published {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Policy,
                "published policy artifact disappeared",
            ));
        }
        session.transition(Transition::PublishIncomplete)?;
        session.record_mut().pending_action = "Policy publication was interrupted. Explicitly continue enrollment publication using this same selected policy destination; resume never writes missing policy files.".into();
    }
    session.save()
}
/// Make a typed file request and immutable session before signing.
#[implements(
    "FR-001-AC-5",
    "FR-004-AC-1",
    "FR-004-AC-12",
    "FR-004-AC-13",
    "FR-006-AC-5",
    "FR-015-AC-7"
)]
pub fn begin_request(
    root: &Path,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    statement: Statement,
    profile: Profile,
) -> Result<Session> {
    let snapshot = policy.snapshot()?;
    let enrollment = &snapshot.enrollment;
    if statement.fields().signers != enrollment.signers()
        || statement.fields().principal != enrollment.principal()
    {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "request does not select the enrolled principal and signers",
        ));
    }
    for key in enrollment.keys().iter() {
        tool.signer_capability(key.public.key_type, key.public.mode)?;
    }
    single_key(enrollment.keys().companion())?;
    check_identity(enrollment, tool)?;
    let request = Request::new(statement, profile)?;
    let primary = &enrollment.primary().public;
    let key = SessionKey {
        mode: primary.mode,
        key_type: primary.key_type,
        declared_class: primary.declared_class,
    };
    let mut record = new_record(tool, OperationKind::Sign, key, enrollment.principal());
    let bytes = request.signing_bytes()?;
    session::private_dir(root, ErrorLayer::Session)?;
    let _request_lock = session::lock_file(&root.join("requests.lock"), ErrorLayer::Session)?;
    let request_digest = digest(&bytes);
    let claim = session::request_claim_path(root, &request_digest);
    if std::fs::symlink_metadata(&claim).is_ok() {
        return Err(Error::new(ErrorCode::Interrupted, ErrorLayer::Session, "this exact request already has a session; use status/resume instead of signing it again"));
    }
    record.request_digest = Some(request_digest);
    record.request = Some(request);
    record.enrollment = Some(snapshot.enrollment);
    record.public_key_digest = Some(digest(&session::read_bounded(
        &record
            .enrollment
            .as_ref()
            .ok_or_else(|| {
                Error::new(ErrorCode::Identity, ErrorLayer::Session, "identity missing")
            })?
            .primary()
            .public_key,
        ErrorLayer::Identity,
    )?));
    record.session_id = Uuid::new_v4();
    session::write_new(
        &claim,
        record.session_id.to_string().as_bytes(),
        ErrorLayer::Session,
    )?;
    #[cfg(unix)]
    std::fs::File::open(root)
        .and_then(|directory| directory.sync_all())
        .map_err(Error::io_at(ErrorLayer::Session))?;
    let session = Session::create(root, record)?;
    session::write_new(&session.payload_path(), &bytes, ErrorLayer::Session)?;
    Ok(session)
}
#[implements("FR-004-AC-8")]
fn ensure_tool(session: &Session, tool: &OpenSsh) -> Result<()> {
    let selected = &session.record().provenance;
    let actual = provenance(tool, session.record().mode);
    if selected.keygen != actual.keygen
        || selected.version != actual.version
        || selected.provider != actual.provider
    {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Tool,
            "selected tool differs from session provenance",
        ));
    }
    Ok(())
}
fn observe_attempt(session: &mut Session, outcome: AttemptOutcome) -> Result<()> {
    if let Some(event) = outcome.transition() {
        session.transition(event)?;
    }
    Ok(())
}
/// Run one explicit signature; never replay after an attempted operation.
#[implements(
    "FR-004-AC-1",
    "FR-004-AC-2",
    "FR-004-AC-5",
    "FR-004-AC-7",
    "FR-004-AC-8",
    "FR-004-AC-12",
    "FR-011-AC-1",
    "FR-011-AC-2"
)]
pub fn sign(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    prompt: PromptMode,
    action: OperatorAction,
) -> Result<()> {
    let selection = prepare_sign(session, tool, policy)?;
    let payload = session.payload_path();
    let ticket = begin_sign_work(session, tool, policy, &selection, action)?;
    let result = tool.sign(
        ticket.capability(),
        KeyUse {
            mode: selection.mode(),
            key_type: selection.key_type(),
            handle: &selection.enrollment.primary().handle,
        },
        &payload,
        selection.namespace(),
        prompt,
    );
    let evidence = match result {
        Ok(exit) => CompletionEvidence::observed(exit),
        Err(error) => CompletionEvidence::unknown(None, error),
    };
    ticket.complete(tool, policy, evidence)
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
) -> Result<acceptance::Observed> {
    let receiver = ReceiverEnrollment::of_signer(&policy.snapshot()?)?;
    acceptance::inspect(
        response,
        &receiver,
        verifier,
        &response.request().statement().fields().audience,
        &SystemClock,
        tool,
    )
}
/// Reconcile existing artifacts only. No generation/signature command is run.
#[implements(
    "FR-004-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-5",
    "FR-004-AC-7",
    "FR-004-AC-8",
    "FR-004-AC-9",
    "FR-002-AC-3"
)]
pub fn resume(session: &mut Session, tool: &OpenSsh, policy: &dyn IdentityPolicy) -> Result<()> {
    if session.record().kind == OperationKind::Enroll {
        ensure_tool(session, tool)?;
        return reconcile_enrollment(session, tool);
    }
    let observation = inspect_sign_session(session, tool, policy)?;
    apply_sign_observation(session, observation).map(drop)
}

/// Reconcile the attempt that just ran. A signature that does not verify refuses
/// the signing step, after the signature and the failed stage are saved.
#[implements("FR-003-AC-2", "FR-003-AC-14")]
fn finish_sign(session: &mut Session, tool: &OpenSsh, policy: &dyn IdentityPolicy) -> Result<()> {
    let observation = inspect_sign_session(session, tool, policy)?;
    apply_sign_observation(session, observation)?.map_or(Ok(()), Err)
}

struct SignObservation {
    signature_digest: String,
    verification: Verification,
    refusal: Option<Error>,
}

/// What a signing step reports for a signature that did not verify: missing
/// presence as the verdict states it, and every other reason as a rejected
/// signature of this identity.
#[implements("FR-003-AC-2", "FR-003-AC-14")]
fn signing_refusal(verdict: &AcceptanceVerdict) -> Option<Error> {
    if signature_verified(verdict.grade()) {
        return None;
    }
    verdict.refusal().map(|refused| match refused.code {
        ErrorCode::Presence => refused,
        _ => Error::new(ErrorCode::Signature, ErrorLayer::Identity, refused.message),
    })
}

#[implements(
    "FR-004-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-8",
    "FR-011-AC-2",
    "FR-011-AC-5"
)]
fn inspect_sign_session(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<Option<SignObservation>> {
    ensure_tool(session, tool)?;
    seal_owned(session)?;
    session.check_artifacts()?;
    if session.record().enrollment.as_ref() != Some(&policy.snapshot()?.enrollment) {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Policy,
            "current policy differs from immutable session identity",
        ));
    }
    if !session.signature_path().exists() {
        return Ok(None);
    }
    let response = session_response(session)?;
    let observed = evaluate_own(&response, tool, policy, &SelectedPolicy::built_in()?)?;
    let mut verification = observed.primary.ok_or_else(|| {
        Error::new(
            ErrorCode::Signature,
            ErrorLayer::Session,
            "the primary signature was not observed",
        )
    })?;
    verification.principal_trusted = observed
        .verdict
        .signatures()
        .iter()
        .all(|signature| signature.principal_trusted);
    Ok(Some(SignObservation {
        signature_digest: digest(&session::read_private(
            &session.signature_path(),
            ErrorLayer::Session,
        )?),
        refusal: signing_refusal(&observed.verdict),
        verification,
    }))
}

#[implements(
    "FR-004-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-9",
    "FR-011-AC-2",
    "FR-011-AC-5"
)]
fn apply_sign_observation(
    session: &mut Session,
    observation: Option<SignObservation>,
) -> Result<Option<Error>> {
    let Some(SignObservation {
        signature_digest,
        verification,
        refusal,
    }) = observation
    else {
        session.transition(Transition::SignatureAbsent)?;
        session.record_mut().pending_action = "No signature found. Resume never signs; inspect prior interaction and create a new explicit request if appropriate.".into();
        session.save()?;
        return Ok(None);
    };
    session.record_mut().signature_digest = Some(signature_digest);
    session.record_mut().verification = Some(verification);
    session.transition(if refusal.is_none() {
        Transition::SignatureVerified
    } else {
        Transition::SignatureRejected
    })?;
    session.record_mut().pending_action = match &refusal {
        Some(refused) => {
            format!("{refused}. Archive and create a new request; no automatic retry is permitted.")
        }
        None => "Signature verified. Human prompt action remains separately reported; export evidence or return the response.".into(),
    };
    session.save()?;
    Ok(refusal)
}
/// The Response of a verified session. No other session yields one.
#[implements("FR-006-AC-5", "FR-008-AC-2")]
pub fn response(session: &Session) -> Result<Response> {
    if session.record().stage != Stage::Verified {
        return Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "only a verified session yields a response",
        ));
    }
    session_response(session)
}
/// Assemble the session-owned artifacts for verification, without parsing the
/// SSHSIG.
#[implements("FR-006-AC-5")]
fn session_response(session: &Session) -> Result<Response> {
    session.check_artifacts()?;
    let request = session.record().request.clone().ok_or_else(|| {
        Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "session has no signing request",
        )
    })?;
    let signature = String::from_utf8(session::read_private(
        &session.signature_path(),
        ErrorLayer::Session,
    )?)
    .map_err(|_| {
        Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "signature must be ASCII OpenSSH text",
        )
    })?;
    if signature.len() > MAX_SIGNATURE {
        return Err(Error::new(
            ErrorCode::Oversized,
            ErrorLayer::Session,
            "signature exceeds its bound",
        ));
    }
    Response::new(
        request,
        vec![SignatureEntry {
            role: KeyRole::Primary,
            signature,
        }],
    )
    .map_err(|error| error.at(ErrorLayer::Session))
}
fn seal_owned(session: &Session) -> Result<()> {
    for path in [
        session.key_path(),
        session.public_path(),
        session.signature_path(),
    ] {
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "owned artifact has unexpected type",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(Error::io_at(ErrorLayer::Session))?;
            }
        }
    }
    Ok(())
}
/// Version of the evidence export.
const EXPORT_VERSION: u32 = 2;
/// Public evidence bundle built from a fixed schema, never a directory archive.
#[derive(Clone, Debug, Serialize)]
pub struct EvidenceExport {
    /// Evidence protocol version.
    pub version: u32,
    /// Public session UUID.
    pub session_id: Uuid,
    /// Public operation UUID.
    pub operation_id: Uuid,
    /// Exact request and opaque signature.
    pub response: Response,
    /// Sanitized independent observations with no raw logs or private references.
    pub verification: AcceptanceVerdict,
    /// Digest of exact signed request bytes.
    pub request_digest: String,
    /// Digest of exact signature bytes.
    pub signature_digest: String,
    /// Human action remains explicitly separate and bounded.
    pub operator_action: OperatorAction,
}
/// Reverify exact artifacts and emit only the public schema allowlist.
#[implements("FR-008-AC-1", "FR-008-AC-2")]
pub fn export(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    verifier: &SelectedPolicy,
) -> Result<EvidenceExport> {
    resume(session, tool, policy)?;
    if session.record().stage != Stage::Verified {
        return Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "only verified signatures can export public evidence",
        ));
    }
    let response = response(session)?;
    let verification = evaluate_own(&response, tool, policy, verifier)?.verdict;
    Ok(EvidenceExport {
        version: EXPORT_VERSION,
        session_id: session.record().session_id,
        operation_id: session.record().operation_id,
        request_digest: digest(&response.request().signing_bytes()?),
        signature_digest: digest(&session::read_private(
            &session.signature_path(),
            ErrorLayer::Session,
        )?),
        response,
        verification,
        operator_action: session.record().operator_action,
    })
}
/// Full safe renderer used before handing a local terminal to OpenSSH.
pub fn signing_text(session: &Session) -> Result<String> {
    let request = session.record().request.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "no request to display",
        )
    })?;
    render(request.statement(), Profile::FullV2)
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::{signature_verified, Grade};

    /// A signer's own signature missing a required flag is a failed attempt; a
    /// receiver's strength rule alone is not.
    #[test]
    #[trace("FR-003-AC-14", "FR-015-AC-9")]
    fn only_identity_facts_decide_whether_a_signature_was_made() {
        let made: Vec<_> = Grade::ALL
            .iter()
            .copied()
            .filter(|&grade| signature_verified(grade))
            .collect();
        assert_eq!(
            made,
            [
                Grade::WeakAlgorithm,
                Grade::BelowPolicy,
                Grade::PostQuantumMissing,
                Grade::Approved
            ]
        );
    }
}
