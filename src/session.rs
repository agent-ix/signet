// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Private, locked, atomic session storage and verifier-owned nonce consumption.
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authenticator::AuthenticatorClass;
use crate::enrollment::Enrollment;
use crate::identity::{IdentityPolicy, LocalPolicy};
use crate::keys::{KeyType, SignerMode};
use crate::openssh::Verification;
use crate::statement::{decode, digest, Request, MAX_INPUT};
use crate::{Error, ErrorCode, ErrorLayer, Result};

const REQUEST_ARTIFACT: &str = "request.json";
const SIGNATURE_ARTIFACT: &str = "request.json.sig";
const KEY_ARTIFACT: &str = "key";
const PUBLIC_KEY_ARTIFACT: &str = "key.pub";
/// Version of the session record; no other version is read.
pub const SESSION_VERSION: u32 = 2;

/// A durable operation's kind.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// Exactly one attempted key generation/import.
    Enroll,
    /// Exactly one attempted signature.
    Sign,
}
/// Explicit durable operation stage; verification does not infer UI action.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// No irreversible command has started.
    NotStarted,
    /// Checkpoint written before handing the terminal to OpenSSH.
    AwaitingHuman,
    /// Command returned success; artifacts still require verification.
    ObservedSuccess,
    /// Command returned failure.
    ObservedFailure,
    /// Interruption or ambiguous artifacts require human inspection.
    UnknownInteraction,
    /// Exact artifacts and identity have been verified.
    Verified,
    /// Enrollment public identity checked; possession is not asserted.
    ReadyToPublish,
    /// Exact publication intent checkpointed before policy writes.
    Publishing,
    /// Enrollment published into its exact digest-bound policy.
    Published,
}
/// Events admitted by the operation-kind transition table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transition {
    /// Begin exactly one child/import attempt.
    Begin,
    /// Child returned zero.
    ChildSuccess,
    /// Child returned nonzero or signal.
    ChildFailure,
    /// Child outcome cannot be established.
    Interrupted,
    /// No signature artifact exists and none has been observed before.
    SignatureAbsent,
    /// Exact signature, request, identity, tool and render binding verified.
    SignatureVerified,
    /// Exact artifact was inspected and did not verify.
    SignatureRejected,
    /// Exact enrollment identity validated.
    IdentityObserved,
    /// No enrollment identity exists and none has been observed before.
    IdentityAbsent,
    /// Persist publication intent before writing any policy bytes.
    BeginPublish,
    /// Only some or none of the exact intended policy files exist.
    PublishIncomplete,
    /// Both exact intended policy files are present.
    PublishComplete,
    /// Published identity and policy still match.
    RevalidatePublished,
}
/// Native-start result category shared with future qualified helper adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptOutcome {
    /// No native/device operation started.
    NotStarted,
    /// Native work started but its result cannot be confirmed; never retry implicitly.
    OutcomeUnknown,
    /// A command completed with an observed exit.
    Completed(Option<i32>),
}
impl AttemptOutcome {
    /// Choose the shared child-result event; no-start has no child-result transition.
    #[implements("FR-003-AC-10")]
    pub fn transition(self) -> Option<Transition> {
        match self {
            Self::NotStarted => None,
            Self::OutcomeUnknown => Some(Transition::Interrupted),
            Self::Completed(Some(0)) => Some(Transition::ChildSuccess),
            Self::Completed(_) => Some(Transition::ChildFailure),
        }
    }
}
/// The single transition definition used by every workflow route.
///
/// Evidence-specific guards are checked by the workflow before emitting an event.
#[implements("FR-004-AC-7", "FR-004-AC-9", "FR-005-AC-5", "FR-004-AC-10")]
pub fn next_stage(kind: OperationKind, from: Stage, event: Transition) -> Result<Stage> {
    use OperationKind::{Enroll, Sign};
    use Stage::*;
    use Transition::*;
    let next = match (kind, from, event) {
        (_, NotStarted, Begin) => AwaitingHuman,
        (_, AwaitingHuman, ChildSuccess) => ObservedSuccess,
        (_, AwaitingHuman, ChildFailure) => ObservedFailure,
        (_, AwaitingHuman, Interrupted) => UnknownInteraction,
        (Sign, NotStarted, SignatureAbsent) | (Enroll, NotStarted, IdentityAbsent) => NotStarted,
        (
            Sign,
            AwaitingHuman | ObservedSuccess | ObservedFailure | UnknownInteraction,
            SignatureAbsent,
        )
        | (
            Enroll,
            AwaitingHuman | ObservedSuccess | ObservedFailure | UnknownInteraction,
            IdentityAbsent,
        ) => UnknownInteraction,
        (
            Sign,
            AwaitingHuman | ObservedSuccess | ObservedFailure | UnknownInteraction | Verified,
            SignatureVerified,
        ) => Verified,
        (
            Sign,
            AwaitingHuman | ObservedSuccess | ObservedFailure | UnknownInteraction | Verified,
            SignatureRejected,
        ) => ObservedFailure,
        (
            Enroll,
            AwaitingHuman | ObservedSuccess | ObservedFailure | UnknownInteraction | ReadyToPublish,
            IdentityObserved,
        ) => ReadyToPublish,
        (Enroll, ReadyToPublish, BeginPublish) => Publishing,
        (Enroll, Publishing, PublishIncomplete) => Publishing,
        (Enroll, Publishing, PublishComplete) | (Enroll, Published, RevalidatePublished) => {
            Published
        }
        _ => {
            return Err(Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "event is forbidden in this operation state",
            ))
        }
    };
    Ok(next)
}

/// Fixed relative artifact identities; a record cannot route outside its session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    /// Canonical request artifact, for signing only.
    pub request: Option<String>,
    /// OpenSSH signature output, for signing only.
    pub signature: Option<String>,
    /// Session-owned key handle, for enrollment only; never read.
    pub key: Option<String>,
    /// Session-owned public identity, for enrollment only.
    pub public_key: Option<String>,
}
impl ArtifactManifest {
    /// Exact names for one operation kind; external native references live in enrollment.
    pub fn for_kind(kind: OperationKind) -> Self {
        match kind {
            OperationKind::Enroll => Self {
                request: None,
                signature: None,
                key: Some(KEY_ARTIFACT.into()),
                public_key: Some(PUBLIC_KEY_ARTIFACT.into()),
            },
            OperationKind::Sign => Self {
                request: Some(REQUEST_ARTIFACT.into()),
                signature: Some(SIGNATURE_ARTIFACT.into()),
                key: None,
                public_key: None,
            },
        }
    }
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
/// Versioned checkpoint. Private paths and raw verifier output never export.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    /// Exactly [`SESSION_VERSION`].
    pub version: u32,
    /// Random session identifier, also the directory name.
    pub session_id: Uuid,
    /// Random operation identifier; never reused for a second attempt.
    pub operation_id: Uuid,
    /// Enrollment or signing.
    pub kind: OperationKind,
    /// Durable stage.
    pub stage: Stage,
    /// Declared route.
    pub mode: SignerMode,
    /// Planned key type, fixed at creation.
    pub key_type: KeyType,
    /// Declared class, fixed at creation.
    pub declared_class: AuthenticatorClass,
    /// Literal enrolled principal.
    pub principal: String,
    /// Expected exact identity; absent until enrollment reconciles.
    pub enrollment: Option<Enrollment>,
    /// Expected immutable signing request, if applicable.
    pub request: Option<Request>,
    /// Digest of canonical request bytes, never silently rebased.
    pub request_digest: Option<String>,
    /// Digest once signature has been observed.
    pub signature_digest: Option<String>,
    /// Digest of the selected public identity bytes once observed.
    pub public_key_digest: Option<String>,
    /// Fixed expected artifact identities.
    pub artifacts: ArtifactManifest,
    /// Selected policy publication target, persisted before any policy bytes.
    pub publication: Option<PublicationIntent>,
    /// OpenSSH process exit; null on interruption or signal.
    pub command_exit: Option<i32>,
    /// Independent private verifier outputs.
    pub verification: Option<Verification>,
    /// Human report, never inferred from the signature file.
    pub operator_action: OperatorAction,
    /// Safe next action chosen by the workflow.
    pub pending_action: String,
    /// Exact tool/provider provenance.
    pub provenance: Provenance,
}
/// Locked private operation directory; dropping releases the kernel lock.
pub struct Session {
    directory: PathBuf,
    _lock: File,
    /// Current strict checkpoint, persisted explicitly by save.
    record: SessionRecord,
    persisted: SessionRecord,
}
impl Session {
    /// Immutable view shared by CLI, TUI and library consumers.
    pub fn record(&self) -> &SessionRecord {
        &self.record
    }
    pub(crate) fn record_mut(&mut self) -> &mut SessionRecord {
        &mut self.record
    }
    pub(crate) fn transition(&mut self, event: Transition) -> Result<()> {
        self.record.stage = next_stage(self.record.kind, self.record.stage, event)?;
        Ok(())
    }
    /// Record a bounded operator report without changing observed command/artifact evidence.
    #[implements("FR-004-AC-5")]
    pub fn report_action(&mut self, action: OperatorAction) -> Result<()> {
        self.record.operator_action = action;
        self.save()
    }
    /// Create a new unique directory and its checkpoint under a private root.
    #[implements("FR-004-AC-1", "FR-004-AC-4", "NFR-001-AC-1")]
    pub(crate) fn create(root: &Path, mut record: SessionRecord) -> Result<Self> {
        private_dir(root, ErrorLayer::Session)?;
        if record.session_id.is_nil() {
            record.session_id = Uuid::new_v4();
        }
        let directory = root.join(record.session_id.to_string());
        private_dir(&directory, ErrorLayer::Session)?;
        let lock = lock_file(&directory.join("lock"), ErrorLayer::Session)?;
        if record.stage != Stage::NotStarted {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "new sessions must be not_started",
            ));
        }
        validate_record(&record)?;
        let mut session = Self {
            directory,
            _lock: lock,
            persisted: record.clone(),
            record,
        };
        session.save()?;
        Ok(session)
    }
    /// Open and exclusively lock a session. UUID selection prevents traversal.
    #[implements("FR-004-AC-4", "FR-004-AC-6", "FR-004-AC-11")]
    pub fn open(root: &Path, id: Uuid) -> Result<Self> {
        check_private(root, true, ErrorLayer::Session)?;
        let directory = root.join(id.to_string());
        check_private(&directory, true, ErrorLayer::Session)?;
        let lock = lock_file(&directory.join("lock"), ErrorLayer::Session)?;
        let record: SessionRecord = decode(
            &read_private(&directory.join("session.json"), ErrorLayer::Session)?,
            ErrorLayer::Session,
        )?;
        if record.version != SESSION_VERSION
            || record.session_id != id
            || record.operation_id.is_nil()
        {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "unsupported or mismatched session identity",
            ));
        }
        validate_record(&record)?;
        let session = Self {
            directory,
            _lock: lock,
            persisted: record.clone(),
            record,
        };
        session.check_terminal_artifacts()?;
        Ok(session)
    }
    /// Exact private directory, for library-owned fixed artifact names.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    /// Fixed payload artifact, never deserialized from an external path.
    pub fn payload_path(&self) -> PathBuf {
        self.directory.join(REQUEST_ARTIFACT)
    }
    /// Fixed public key artifact, distinct from the private handle.
    pub fn public_path(&self) -> PathBuf {
        self.directory.join(PUBLIC_KEY_ARTIFACT)
    }
    /// Fixed session-owned key artifact; Signet never reads its bytes.
    pub fn key_path(&self) -> PathBuf {
        self.directory.join(KEY_ARTIFACT)
    }
    /// Fixed signature artifact selected by OpenSSH.
    pub fn signature_path(&self) -> PathBuf {
        self.directory.join(SIGNATURE_ARTIFACT)
    }
    /// Refuse a signing session that does not own its exact durable request claim.
    #[implements("FR-004-AC-12")]
    pub(crate) fn check_request_claim(&self) -> Result<()> {
        let digest = self.record.request_digest.as_deref().ok_or_else(|| {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "signing request digest missing",
            )
        })?;
        let root = self.directory.parent().ok_or_else(|| {
            Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "session root missing",
            )
        })?;
        let owner = read_private(&request_claim_path(root,digest), ErrorLayer::Session).map_err(|_| Error::new(ErrorCode::Interrupted, ErrorLayer::Session,"exact request claim is absent or malformed; signing requires operator reconciliation"))?;
        if owner != self.record.session_id.to_string().as_bytes() {
            return Err(Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "exact request claim belongs to another session",
            ));
        }
        Ok(())
    }
    #[implements("FR-004-AC-11")]
    fn check_terminal_artifacts(&self) -> Result<()> {
        if matches!(self.record.stage, Stage::Verified | Stage::Published) {
            self.check_artifacts()?;
        }
        if self.record.stage == Stage::Published {
            let intent = self.record.publication.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Session,
                    "published intent missing",
                )
            })?;
            let actual = LocalPolicy::new(&intent.directory).snapshot()?;
            if self.record.enrollment.as_ref() != Some(&actual.enrollment) {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Policy,
                    "published policy differs from terminal checkpoint",
                ));
            }
        }
        Ok(())
    }
    /// Atomically persist the checkpoint and sync its directory.
    #[implements("FR-004-AC-1", "FR-004-AC-8", "FR-004-AC-11")]
    pub(crate) fn save(&mut self) -> Result<()> {
        validate_record(&self.record)?;
        let old = &self.persisted;
        let new = &self.record;
        if old.version != new.version
            || old.session_id != new.session_id
            || old.operation_id != new.operation_id
            || old.kind != new.kind
            || old.mode != new.mode
            || old.key_type != new.key_type
            || old.declared_class != new.declared_class
            || old.principal != new.principal
            || old.request != new.request
            || old.request_digest != new.request_digest
            || old.artifacts != new.artifacts
            || old.provenance != new.provenance
            || old
                .publication
                .as_ref()
                .is_some_and(|p| Some(p) != new.publication.as_ref())
            || old
                .public_key_digest
                .as_ref()
                .is_some_and(|d| Some(d) != new.public_key_digest.as_ref())
            || old
                .signature_digest
                .as_ref()
                .is_some_and(|d| Some(d) != new.signature_digest.as_ref())
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "selected session references or observed artifacts changed",
            ));
        }
        if old.enrollment.is_some() && old.enrollment != new.enrollment {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Session,
                "selected enrollment identity changed",
            ));
        }
        self.check_terminal_artifacts()?;
        atomic_write(
            &self.directory.join("session.json"),
            &serde_json::to_vec_pretty(&self.record)
                .map_err(Error::json_at(ErrorLayer::Session))?,
            ErrorLayer::Session,
        )?;
        self.persisted = self.record.clone();
        Ok(())
    }
    /// Refuse modified immutable request/signature artifacts.
    #[implements("FR-004-AC-3", "FR-004-AC-6", "FR-004-AC-8")]
    pub fn check_artifacts(&self) -> Result<()> {
        if let Some(request) = &self.record.request {
            let expected = request
                .signing_bytes()
                .map_err(|error| error.at(ErrorLayer::Session))?;
            let actual = read_private(&self.payload_path(), ErrorLayer::Session).map_err(|_| {
                Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "immutable request artifact disappeared or is inaccessible",
                )
            })?;
            if actual != expected
                || self.record.request_digest.as_deref() != Some(digest(&actual).as_str())
            {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "immutable request artifact differs",
                ));
            }
        }
        if let Some(expected) = &self.record.signature_digest {
            if digest(
                &read_private(&self.signature_path(), ErrorLayer::Session).map_err(|_| {
                    Error::new(
                        ErrorCode::Artifact,
                        ErrorLayer::Session,
                        "observed signature disappeared or is inaccessible",
                    )
                })?,
            ) != *expected
            {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "observed signature artifact differs",
                ));
            }
        }
        if let Some(expected) = &self.record.public_key_digest {
            let enrollment = self.record.enrollment.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::Identity,
                    ErrorLayer::Session,
                    "observed public identity missing",
                )
            })?;
            let metadata =
                fs::symlink_metadata(&enrollment.primary().public_key).map_err(|_| {
                    Error::new(
                        ErrorCode::Artifact,
                        ErrorLayer::Session,
                        "observed public identity disappeared",
                    )
                })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "observed public identity must remain a regular nonsymlink file",
                ));
            }
            if digest(
                &read_bounded(&enrollment.primary().public_key, ErrorLayer::Session).map_err(
                    |_| {
                        Error::new(
                            ErrorCode::Artifact,
                            ErrorLayer::Session,
                            "observed public identity disappeared",
                        )
                    },
                )?,
            ) != *expected
            {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "observed public identity bytes changed",
                ));
            }
        }
        Ok(())
    }
}

#[implements("FR-004-AC-6", "FR-004-AC-8", "FR-004-AC-11")]
fn validate_record(record: &SessionRecord) -> Result<()> {
    crate::statement::validate_atom(&record.principal)
        .map_err(|error| error.at(ErrorLayer::Session))?;
    if record.version != SESSION_VERSION
        || record.operation_id.is_nil()
        || record.artifacts != ArtifactManifest::for_kind(record.kind)
        || !record.provenance.keygen.is_absolute()
        || record
            .provenance
            .provider
            .as_ref()
            .is_some_and(|p| !p.is_absolute())
    {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "session version, identity, provenance or artifact manifest invalid",
        ));
    }
    if let Some(enrollment) = &record.enrollment {
        let key = &enrollment.primary().public;
        if enrollment.principal() != record.principal
            || key.mode != record.mode
            || key.key_type != record.key_type
            || key.declared_class != record.declared_class
        {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Session,
                "session enrollment identity mismatch",
            ));
        }
    }
    match record.kind {
        OperationKind::Enroll => {
            if record.request.is_some()
                || record.request_digest.is_some()
                || record.signature_digest.is_some()
                || record.verification.is_some()
                || record.stage == Stage::Verified
            {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Session,
                    "enrollment has signing-only fields or state",
                ));
            }
            if matches!(
                record.stage,
                Stage::ReadyToPublish | Stage::Publishing | Stage::Published
            ) && record.enrollment.is_none()
            {
                return Err(Error::new(
                    ErrorCode::Identity,
                    ErrorLayer::Session,
                    "enrollment state requires exact identity",
                ));
            }
            if matches!(record.stage, Stage::Publishing | Stage::Published)
                != record.publication.is_some()
            {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Session,
                    "publication intent/state mismatch",
                ));
            }
        }
        OperationKind::Sign => {
            let request = record.request.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Session,
                    "signing request missing",
                )
            })?;
            let enrollment = record.enrollment.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::Identity,
                    ErrorLayer::Session,
                    "signing identity missing",
                )
            })?;
            if record.request_digest.as_deref()
                != Some(
                    digest(
                        &request
                            .signing_bytes()
                            .map_err(|error| error.at(ErrorLayer::Session))?,
                    )
                    .as_str(),
                )
                || enrollment.signers() != request.statement().fields().signers
                || record.principal != request.statement().fields().principal
                || record.publication.is_some()
                || matches!(
                    record.stage,
                    Stage::ReadyToPublish | Stage::Publishing | Stage::Published
                )
            {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Session,
                    "signing fields, identity or stage mismatch",
                ));
            }
        }
    }
    if let Some(publication) = &record.publication {
        if !publication.directory.is_absolute()
            || !crate::statement::is_digest(&publication.allowed_signers_digest)
        {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "publication reference invalid",
            ));
        }
    }
    for observed in [&record.signature_digest, &record.public_key_digest]
        .into_iter()
        .flatten()
    {
        if !crate::statement::is_digest(observed) {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "observed artifact digest malformed",
            ));
        }
    }
    if record.stage == Stage::Verified {
        let complete = record.signature_digest.is_some()
            && record.public_key_digest.is_some()
            && record.verification.as_ref().is_some_and(|v| {
                v.signature_valid
                    && v.principal_trusted
                    && v.check_exit == Some(0)
                    && v.verify_exit == Some(0)
                    && v.fingerprint.as_ref()
                        == record
                            .enrollment
                            .as_ref()
                            .map(|e| &e.primary().public.fingerprint)
            });
        if !complete {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "verified checkpoint lacks exact successful verification evidence",
            ));
        }
    }
    if record.stage == Stage::Published {
        let bound = record.public_key_digest.is_some()
            && record
                .enrollment
                .as_ref()
                .zip(record.publication.as_ref())
                .is_some_and(|(e, p)| e.allowed_signers_digest() == p.allowed_signers_digest);
        if !bound {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "published checkpoint lacks exact policy digest binding",
            ));
        }
    }
    Ok(())
}
/// One fixed claim location shared by reservation and signing ownership checks.
pub(crate) fn request_claim_path(root: &Path, digest: &str) -> PathBuf {
    root.join(format!("request-{}", digest.trim_start_matches("sha256:")))
}
/// Create/check a private directory without relaxing existing permissions.
#[implements("NFR-001-AC-1")]
pub fn private_dir(path: &Path, layer: ErrorLayer) -> Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(Error::io_at(layer))?;
    }
    check_private(path, true, layer)
}
/// Reject symlinks and insecure existing files/directories before use.
#[implements("FR-004-AC-6", "NFR-001-AC-1")]
pub fn check_private(path: &Path, directory: bool, layer: ErrorLayer) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(Error::io_at(layer))?;
    if metadata.file_type().is_symlink()
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(Error::new(
            ErrorCode::Artifact,
            layer,
            "private artifact is a symlink or has the wrong type",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorCode::Artifact,
                layer,
                "existing private storage has group/other permissions",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        return Err(Error::new(
            ErrorCode::Unqualified,
            layer,
            "private storage ACL qualification is pending on this platform",
        ));
    }
    #[allow(unreachable_code)]
    Ok(())
}
/// Read a bounded private public-data artifact, never a private key handle.
pub fn read_private(path: &Path, layer: ErrorLayer) -> Result<Vec<u8>> {
    check_private(path, false, layer)?;
    read_bounded(path, layer)
}
/// Read bounded user-supplied public input.
pub fn read_bounded(path: &Path, layer: ErrorLayer) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(Error::io_at(layer))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(MAX_INPUT).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::io_at(layer))?;
    if bytes.len() > MAX_INPUT {
        return Err(Error::new(
            ErrorCode::Oversized,
            layer,
            "file exceeds 1 MiB",
        ));
    }
    Ok(bytes)
}
fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}
/// Create a fresh private artifact; never overwrite an existing key/signature.
#[implements("FR-005-AC-4", "NFR-001-AC-1")]
pub fn write_new(path: &Path, bytes: &[u8], layer: ErrorLayer) -> Result<()> {
    let mut file = options()
        .create_new(true)
        .open(path)
        .map_err(Error::io_at(layer))?;
    file.write_all(bytes).map_err(Error::io_at(layer))?;
    file.sync_all().map_err(Error::io_at(layer))?;
    Ok(())
}
/// Replace only one known session-owned checkpoint using a synced atomic rename.
#[implements("FR-004-AC-1", "FR-005-AC-4")]
pub fn atomic_write(path: &Path, bytes: &[u8], layer: ErrorLayer) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        Error::new(
            ErrorCode::Storage,
            layer,
            "artifact needs a parent directory",
        )
    })?;
    if fs::symlink_metadata(path).is_ok() {
        check_private(path, false, layer)?;
    }
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(Error::io_at(layer))?;
    temporary.write_all(bytes).map_err(Error::io_at(layer))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(Error::io_at(layer))?;
    temporary.persist(path).map_err(|_| {
        Error::new(
            ErrorCode::Storage,
            layer,
            "atomic artifact replacement failed",
        )
    })?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(Error::io_at(layer))?;
    Ok(())
}
/// Kernel lock with no stale PID guessing; released automatically on process exit.
#[implements("FR-004-AC-4", "FR-002-AC-2")]
pub fn lock_file(path: &Path, layer: ErrorLayer) -> Result<File> {
    if fs::symlink_metadata(path).is_ok() {
        check_private(path, false, layer)?;
    }
    let file = options()
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(Error::io_at(layer))?;
    file.try_lock().map_err(|_| {
        Error::new(
            ErrorCode::Locked,
            layer,
            "another process holds this session or policy lock",
        )
    })?;
    Ok(file)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplayEntry {
    key: String,
    expires_at: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    version: u32,
    high_water: u64,
    entries: Vec<ReplayEntry>,
}
/// Durable local replay store; verifier-owned path, never chosen by a request.
pub struct ReplayStore {
    directory: PathBuf,
}
impl ReplayStore {
    /// Select private storage for one verifier's accepted nonces.
    pub fn new(directory: &Path) -> Result<Self> {
        private_dir(directory, ErrorLayer::Replay)?;
        Ok(Self {
            directory: directory.to_owned(),
        })
    }
    /// Atomically consume a valid single-use statement after signature/trust checks.
    #[implements("FR-002-AC-2", "FR-002-AC-3", "FR-002-AC-4")]
    pub fn consume(&self, request: &Request, audience: &str, now: u64) -> Result<()> {
        let statement = request.statement();
        statement.check_policy(audience, now)?;
        if !statement.fields().purpose.single_use() {
            return Ok(());
        }
        let _lock = lock_file(&self.directory.join("lock"), ErrorLayer::Replay)?;
        let path = self.directory.join("nonces.json");
        let mut record: ReplayRecord = if path.exists() {
            decode(
                &read_private(&path, ErrorLayer::Replay)?,
                ErrorLayer::Replay,
            )?
        } else {
            ReplayRecord {
                version: 1,
                high_water: 0,
                entries: Vec::new(),
            }
        };
        if record.version != 1
            || record.entries.len() > 8192
            || record.high_water > crate::statement::MAX_TIME
            || record.entries.iter().any(|e| {
                !crate::statement::is_digest(&e.key)
                    || e.expires_at == 0
                    || e.expires_at > crate::statement::MAX_TIME
            })
        {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Replay,
                "replay store version or bound invalid",
            ));
        }
        if now < record.high_water {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Replay,
                "receiver clock precedes replay high-water",
            ));
        }
        record.entries.retain(|entry| entry.expires_at > now);
        let s = request.statement().fields();
        let key = digest(&crate::statement::canonical(&(
            s.purpose.namespace(),
            &s.audience,
            &s.principal,
            &s.nonce,
        ))?);
        if record.entries.iter().any(|entry| entry.key == key) {
            return Err(Error::new(
                ErrorCode::Replay,
                ErrorLayer::Replay,
                "nonce has already been accepted",
            ));
        }
        if record.entries.len() >= 8192 {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Replay,
                "replay store full; wait for expiry",
            ));
        }
        record.entries.push(ReplayEntry {
            key,
            expires_at: s.expires_at.ok_or_else(|| {
                Error::new(
                    ErrorCode::Policy,
                    ErrorLayer::Request,
                    "single-use expiry missing",
                )
            })?,
        });
        record.high_water = now;
        atomic_write(
            &path,
            &serde_json::to_vec(&record).map_err(Error::json_at(ErrorLayer::Replay))?,
            ErrorLayer::Replay,
        )
    }
}
