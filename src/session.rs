// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Private, locked, atomic session storage and verifier-owned nonce consumption.
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::Enrollment;
use crate::openssh::{SignerMode, Verification};
use crate::statement::{decode, digest, Request, MAX_INPUT};
use crate::{Error, ErrorCode, Result};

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
}
/// Operator report, separate from a command's result; no free-form secret field.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, clap::ValueEnum)]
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
    /// Exactly version one.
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
    pub record: SessionRecord,
}
impl Session {
    /// Create a new unique directory and its checkpoint under a private root.
    #[implements("FR-004-AC-1", "FR-004-AC-4", "NFR-001-AC-1")]
    pub fn create(root: &Path, mut record: SessionRecord) -> Result<Self> {
        private_dir(root)?;
        record.session_id = Uuid::new_v4();
        let directory = root.join(record.session_id.to_string());
        private_dir(&directory)?;
        let lock = lock_file(&directory.join("lock"))?;
        let session = Self {
            directory,
            _lock: lock,
            record,
        };
        session.save()?;
        Ok(session)
    }
    /// Open and exclusively lock a session. UUID selection prevents traversal.
    #[implements("FR-004-AC-4", "FR-004-AC-6")]
    pub fn open(root: &Path, id: Uuid) -> Result<Self> {
        check_private(root, true)?;
        let directory = root.join(id.to_string());
        check_private(&directory, true)?;
        let lock = lock_file(&directory.join("lock"))?;
        let record: SessionRecord = decode(&read_private(&directory.join("session.json"))?)?;
        if record.version != 1 || record.session_id != id || record.operation_id.is_nil() {
            return Err(Error::new(
                ErrorCode::Invalid,
                "unsupported or mismatched session identity",
            ));
        }
        crate::statement::validate_atom(&record.principal)?;
        if let Some(request) = &record.request {
            request.validate()?;
        }
        Ok(Self {
            directory,
            _lock: lock,
            record,
        })
    }
    /// Exact private directory, for library-owned fixed artifact names.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    /// Fixed payload artifact, never deserialized from an external path.
    pub fn payload_path(&self) -> PathBuf {
        self.directory.join("request.json")
    }
    /// Fixed public key artifact, distinct from the private handle.
    pub fn public_path(&self) -> PathBuf {
        self.directory.join("key.pub")
    }
    /// Fixed session-owned key artifact; Signet never reads its bytes.
    pub fn key_path(&self) -> PathBuf {
        self.directory.join("key")
    }
    /// Fixed signature artifact selected by OpenSSH.
    pub fn signature_path(&self) -> PathBuf {
        self.directory.join("request.json.sig")
    }
    /// Atomically persist the checkpoint and sync its directory.
    #[implements("FR-004-AC-1")]
    pub fn save(&self) -> Result<()> {
        atomic_write(
            &self.directory.join("session.json"),
            &serde_json::to_vec_pretty(&self.record)?,
        )
    }
    /// Refuse modified immutable request/signature artifacts.
    #[implements("FR-004-AC-3", "FR-004-AC-6")]
    pub fn check_artifacts(&self) -> Result<()> {
        if let Some(request) = &self.record.request {
            let expected = request.signing_bytes()?;
            let actual = read_private(&self.payload_path())?;
            if actual != expected
                || self.record.request_digest.as_deref() != Some(digest(&actual).as_str())
            {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    "immutable request artifact differs",
                ));
            }
        }
        if let Some(expected) = &self.record.signature_digest {
            if digest(&read_private(&self.signature_path())?) != *expected {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    "observed signature artifact differs",
                ));
            }
        }
        Ok(())
    }
}
/// Create/check a private directory without relaxing existing permissions.
#[implements("NFR-001-AC-1")]
pub fn private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)?;
    }
    check_private(path, true)
}
/// Reject symlinks and insecure existing files/directories before use.
#[implements("FR-004-AC-6", "NFR-001-AC-1")]
pub fn check_private(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(Error::new(
            ErrorCode::Artifact,
            "private artifact is a symlink or has the wrong type",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorCode::Artifact,
                "existing private storage has group/other permissions",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        return Err(Error::new(
            ErrorCode::Unqualified,
            "private storage ACL qualification is pending on this platform",
        ));
    }
    #[allow(unreachable_code)]
    Ok(())
}
/// Read a bounded private public-data artifact, never a private key handle.
pub fn read_private(path: &Path) -> Result<Vec<u8>> {
    check_private(path, false)?;
    read_bounded(path)
}
/// Read bounded user-supplied public input.
pub fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(MAX_INPUT).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT {
        return Err(Error::new(ErrorCode::Oversized, "file exceeds 1 MiB"));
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
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = options().create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
/// Replace only one known session-owned checkpoint using a synced atomic rename.
#[implements("FR-004-AC-1", "FR-005-AC-4")]
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::new(ErrorCode::Storage, "artifact needs a parent directory"))?;
    if path.exists() {
        check_private(path, false)?;
    }
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|_| Error::new(ErrorCode::Storage, "atomic artifact replacement failed"))?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}
/// Kernel lock with no stale PID guessing; released automatically on process exit.
#[implements("FR-004-AC-4", "FR-002-AC-2")]
pub fn lock_file(path: &Path) -> Result<File> {
    if path.exists() {
        check_private(path, false)?;
    }
    let file = options().create(true).truncate(false).open(path)?;
    file.try_lock().map_err(|_| {
        Error::new(
            ErrorCode::Locked,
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
    entries: Vec<ReplayEntry>,
}
/// Durable local replay store; verifier-owned path, never chosen by a request.
pub struct ReplayStore {
    directory: PathBuf,
}
impl ReplayStore {
    /// Select private storage for one verifier's accepted nonces.
    pub fn new(directory: &Path) -> Result<Self> {
        private_dir(directory)?;
        Ok(Self {
            directory: directory.to_owned(),
        })
    }
    /// Atomically consume a valid single-use statement after signature/trust checks.
    #[implements("FR-002-AC-2", "FR-002-AC-3")]
    pub fn consume(&self, request: &Request, audience: &str, now: u64) -> Result<()> {
        request.validate()?;
        request.statement.check_policy(audience, now)?;
        if !request.statement.purpose.single_use() {
            return Ok(());
        }
        let _lock = lock_file(&self.directory.join("lock"))?;
        let path = self.directory.join("nonces.json");
        let mut record: ReplayRecord = if path.exists() {
            decode(&read_private(&path)?)?
        } else {
            ReplayRecord {
                version: 1,
                entries: Vec::new(),
            }
        };
        if record.version != 1 || record.entries.len() > 16384 {
            return Err(Error::new(
                ErrorCode::Invalid,
                "replay store version or bound invalid",
            ));
        }
        record.entries.retain(|entry| entry.expires_at > now);
        let s = &request.statement;
        let key = digest(&crate::statement::canonical(&(
            s.purpose.namespace(),
            &s.audience,
            &s.principal,
            &s.nonce,
        ))?);
        if record.entries.iter().any(|entry| entry.key == key) {
            return Err(Error::new(
                ErrorCode::Replay,
                "nonce has already been accepted",
            ));
        }
        if record.entries.len() >= 16384 {
            return Err(Error::new(
                ErrorCode::Oversized,
                "replay store full; wait for expiry",
            ));
        }
        record.entries.push(ReplayEntry {
            key,
            expires_at: s
                .expires_at
                .ok_or_else(|| Error::new(ErrorCode::Policy, "single-use expiry missing"))?,
        });
        atomic_write(&path, &serde_json::to_vec(&record)?)
    }
}
