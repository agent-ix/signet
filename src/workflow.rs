// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Product operations shared by the CLI/TUI and future consumers.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capability::TypeRecognition;
use crate::enrollment::{EnrolledKey, Enrollment, EnrollmentPlan, PublicKey};
use crate::identity::{
    check_identity, signer_line, IdentityPolicy, ImportedIdentity, KeyReferences, LocalPolicy,
    NativeImport,
};
use crate::keys::{KeyChoice, KeyRole, KeyType, SignerMode};
use crate::openssh::{AuthenticatorClass, Flags, OpenSsh, PromptMode, Verification};
use crate::session::{
    self, ArtifactManifest, AttemptOutcome, OperationKind, OperatorAction, Provenance, ReplayStore,
    Session, SessionRecord, Stage, Transition, SESSION_VERSION,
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

/// Key types the prerequisite report states support for.
const REPORTED_KEY_TYPES: [KeyType; 4] = [
    KeyType::Ed25519Sk,
    KeyType::Ecdsa384Sk,
    KeyType::Mldsa44Ed25519,
    KeyType::Mldsa87P384,
];
/// One observed answer from the selected `ssh-keygen`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct KeyTypeSupport {
    /// Key type asked about.
    pub key_type: KeyType,
    /// What the tool did with it.
    pub support: TypeRecognition,
}
/// Read-only prerequisite report; no installation or hardware interaction occurs.
#[derive(Clone, Debug, Serialize)]
pub struct SetupReport {
    /// Exact selected executable.
    pub keygen: PathBuf,
    /// Sibling ssh version.
    pub openssh_version: String,
    /// Software fixtures are available with OpenSSH.
    pub software: bool,
    /// Observed key type support of the selected executable.
    pub key_types: Vec<KeyTypeSupport>,
    /// FIDO route is a candidate until a device operation succeeds.
    pub yubikey: &'static str,
    /// Existing measured macOS provider is present.
    pub macos_native_existing_identity: bool,
    /// Trusted display capabilities remain unavailable.
    pub trusted_display: bool,
    /// Clear local prerequisites and next action.
    pub next_action: &'static str,
}
/// Detect tools/providers without creating identities or installing packages.
#[implements("FR-005-AC-1", "FR-005-AC-6")]
pub fn setup(tool: &OpenSsh) -> Result<SetupReport> {
    let key_types = REPORTED_KEY_TYPES
        .into_iter()
        .map(|key_type| {
            Ok(KeyTypeSupport {
                key_type,
                support: tool.type_recognition(key_type)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(SetupReport {
        keygen: tool.path().to_owned(), openssh_version: tool.version()?, software: true, key_types,
        yubikey: "requires FIDO-capable OpenSSH, connected device and a local terminal; capability is not a hardware measurement",
        macos_native_existing_identity: cfg!(target_os = "macos") && Path::new("/usr/lib/ssh-keychain.dylib").is_file(),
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
#[implements("FR-004-AC-1", "FR-005-AC-2", "FR-005-AC-7", "FR-015-AC-1")]
pub fn begin_enrollment(root: &Path, tool: &OpenSsh, plan: &EnrollmentPlan) -> Result<Session> {
    single_key(plan.keys().companion())?;
    let choice: &KeyChoice = plan.keys().primary();
    if choice.mode() != SignerMode::MacosNative {
        tool.require_key_type(choice.key_type())?;
    }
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
    if session.record().mode == SignerMode::MacosNative {
        let native = native.ok_or_else(|| Error::new(ErrorCode::Identity, ErrorLayer::Identity, "native import requires exact handle, public file, identity reference and fingerprint"))?;
        let imported = ImportedIdentity::observe(tool, &native)?;
        let enrollment = one_key_enrollment(session, tool, imported.into_parts())?;
        session.record_mut().enrollment = Some(enrollment);
        session.save()?;
    }
    session.transition(Transition::Begin)?;
    session.record_mut().pending_action =
        "OpenSSH owns secret entry. Unknown interaction remains unknown after interruption.".into();
    session.save()?;
    if session.record().mode == SignerMode::MacosNative {
        session.record_mut().command_exit = Some(0);
    } else {
        let result = tool.generate(
            session.record().mode,
            session.record().key_type,
            &session.key_path(),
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
#[implements("FR-001-AC-5", "FR-004-AC-1", "FR-004-AC-12", "FR-006-AC-5")]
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
        selection.mode(),
        &selection.enrollment.primary().handle,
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
/// Safe public observations shared by CLI responses and evidence exports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicVerification {
    /// Cryptographic validity, independent of principal policy.
    pub signature_valid: bool,
    /// Exact expected fingerprint and local allowed principal matched.
    pub principal_trusted: bool,
    /// Exact observed successful fingerprint.
    pub fingerprint: Option<String>,
    /// Raw diagnostic flags; null differs from zero.
    pub flags: Flags,
    /// Observed presence; null means unknown.
    pub user_present: Option<bool>,
    /// Observed verification (PIN or biometric); null means unknown.
    pub user_verified: Option<bool>,
    /// Enrollment declaration associated only with a trusted fingerprint.
    pub declared_class: Option<AuthenticatorClass>,
    /// Recomputed renderer binding matched.
    pub display_digest_bound: bool,
    /// No helper is enrolled/qualified in this product block.
    pub helper_enrollment_trusted: bool,
    /// No current route proves trusted display.
    pub trusted_display: bool,
    /// Policy and replay consumption actually accepted this request.
    pub accepted: bool,
}
#[implements("FR-003-AC-4", "FR-001-AC-5", "FR-003-AC-12")]
fn inspect(
    response: &Response,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<(PublicVerification, Verification)> {
    let snapshot = policy.snapshot()?;
    let statement = response.request().statement();
    let fields = statement.fields();
    let key = &snapshot.enrollment.primary().public;
    let [entry] = response.signatures() else {
        return Err(Error::new(
            ErrorCode::Unavailable,
            ErrorLayer::Session,
            "dual enrollment and signing are not available in this build",
        ));
    };
    let observation = tool.verify_raw(
        &response.request().signing_bytes()?,
        entry.signature.as_bytes(),
        fields.purpose.namespace(),
        &fields.principal,
        &key.fingerprint,
        Some(key.key_type),
        &snapshot.allowed_signers,
    )?;
    let trusted = observation.principal_trusted
        && snapshot.enrollment.signers() == fields.signers
        && snapshot.enrollment.principal() == fields.principal;
    let report = PublicVerification {
        signature_valid: observation.signature_valid,
        principal_trusted: trusted,
        fingerprint: observation.fingerprint.clone(),
        flags: observation.flags,
        user_present: observation.flags.user_present(),
        user_verified: observation.flags.user_verified(),
        declared_class: trusted.then_some(key.declared_class),
        display_digest_bound: true,
        helper_enrollment_trusted: false,
        trusted_display: false,
        accepted: false,
    };
    Ok((report, observation))
}
/// Verify and accept with independent audience/clock/local replay policy.
#[implements("FR-002-AC-1", "FR-002-AC-2", "FR-003-AC-4")]
pub fn verify(
    response: &Response,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    audience: &str,
    now: u64,
    replay: &ReplayStore,
) -> Result<PublicVerification> {
    response.request().statement().check_policy(audience, now)?;
    let (mut report, _) = inspect(response, tool, policy)?;
    if report.signature_valid && report.principal_trusted {
        replay.consume(response.request(), audience, now)?;
        report.accepted = true;
    }
    Ok(report)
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
    apply_sign_observation(session, observation)
}

struct SignObservation {
    signature_digest: String,
    report: PublicVerification,
    verification: Verification,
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
    let response = response(session)?;
    let (report, verification) = inspect(&response, tool, policy)?;
    Ok(Some(SignObservation {
        signature_digest: digest(&session::read_private(
            &session.signature_path(),
            ErrorLayer::Session,
        )?),
        report,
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
) -> Result<()> {
    let Some(SignObservation {
        signature_digest,
        report,
        verification,
    }) = observation
    else {
        session.transition(Transition::SignatureAbsent)?;
        session.record_mut().pending_action = "No signature found. Resume never signs; inspect prior interaction and create a new explicit request if appropriate.".into();
        return session.save();
    };
    session.record_mut().signature_digest = Some(signature_digest);
    session.record_mut().verification = Some(verification);
    session.transition(if report.signature_valid && report.principal_trusted {
        Transition::SignatureVerified
    } else {
        Transition::SignatureRejected
    })?;
    session.record_mut().pending_action = if session.record().stage == Stage::Verified { "Signature verified. Human prompt action remains separately reported; export evidence or return the response." } else { "Verification failed; inspect identity and artifacts. No automatic retry is permitted." }.into();
    session.save()
}
/// Read an exact session-owned response without parsing the SSHSIG.
#[implements("FR-006-AC-5")]
pub fn response(session: &Session) -> Result<Response> {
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
/// Public evidence bundle built from a fixed schema, never a directory archive.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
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
    pub verification: PublicVerification,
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
    let (verification, _) = inspect(&response, tool, policy)?;
    Ok(EvidenceExport {
        version: 1,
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
