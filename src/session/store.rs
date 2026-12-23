// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Every durable mutation of private state: session creation, checkpoints,
//! claims, archive and the whole-or-nothing file writes they use.
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ix_trace_rs::implements;
use uuid::Uuid;

use super::lifecycle::{EnrollStage, SignStage, Stage};
use super::record::{
    attempt_request, attempt_signature, key_artifact, Evidence, OperatorAction, Report,
    SessionRecord, Work, SESSION_VERSION,
};
use crate::identity::{LocalPolicy, PolicyState};
use crate::keys::KeyRole;
use crate::statement::{decode, digest, MAX_INPUT};
use crate::{Error, ErrorCode, ErrorLayer, Result};

const RECORD: &str = "session.json";
const ARCHIVE: &str = "archive";
const REQUESTS_LOCK: &str = "requests.lock";
const STAGING: &str = ".new-";
/// How long an import waits for another import's claim.
const CLAIM_WAIT: Duration = Duration::from_secs(5);

/// Failure injection at each durable write, only in the test configuration.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    thread_local! {
        static WRITES: Cell<u32> = const { Cell::new(0) };
        static FAIL_FROM: Cell<u32> = const { Cell::new(u32::MAX) };
    }
    /// Fail the `write`th durable write from now, counted from zero, and every
    /// later one, as a process death would.
    pub(crate) fn fail_from(write: u32) {
        WRITES.set(0);
        FAIL_FROM.set(write);
    }
    /// Stop failing and return how many writes were attempted.
    pub(crate) fn clear() -> u32 {
        FAIL_FROM.set(u32::MAX);
        WRITES.replace(0)
    }
    pub(super) fn reached() -> bool {
        let write = WRITES.get();
        WRITES.set(write + 1);
        write >= FAIL_FROM.get()
    }
}
/// One durable write is about to happen.
pub(crate) fn point(layer: ErrorLayer) -> Result<()> {
    #[cfg(test)]
    if fault::reached() {
        return Err(Error::new(
            ErrorCode::Storage,
            layer,
            "injected write failure",
        ));
    }
    let _ = layer;
    Ok(())
}

/// The strictly read contents of one session directory.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    directory: PathBuf,
    record: SessionRecord,
}
impl Checkpoint {
    /// The saved record.
    pub fn record(&self) -> &SessionRecord {
        &self.record
    }
    /// The saved state.
    pub fn stage(&self) -> Stage {
        self.record.stage()
    }
    /// Exact private directory, for library-owned fixed artifact names.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    /// The request copy of the current attempt.
    pub fn payload_path(&self) -> PathBuf {
        self.directory
            .join(attempt_request(self.record.operation_id))
    }
    /// The signature of the current attempt.
    pub fn signature_path(&self) -> PathBuf {
        self.directory
            .join(attempt_signature(self.record.operation_id))
    }
    /// The signature an earlier attempt left for a verified step.
    pub(crate) fn step_signature_path(&self, operation_id: Uuid) -> PathBuf {
        self.directory.join(attempt_signature(operation_id))
    }
    /// The session-owned key of one role; Signet never reads its bytes.
    pub fn key_path(&self, role: KeyRole) -> PathBuf {
        self.directory.join(key_artifact(role))
    }
    /// The session-owned public key of one role.
    pub fn public_path(&self, role: KeyRole) -> PathBuf {
        let mut name = self.key_path(role).into_os_string();
        name.push(".pub");
        name.into()
    }
    /// Directory of the sessions this one belongs to.
    pub(crate) fn root(&self) -> Result<&Path> {
        self.directory.parent().ok_or_else(|| {
            Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "session root missing",
            )
        })
    }
    /// Refuse a signing session that does not own its exact durable request claim.
    #[implements("FR-004-AC-12")]
    pub(crate) fn check_request_claim(&self) -> Result<()> {
        let work = self.record.signing()?;
        let refused = |message| Error::new(ErrorCode::Interrupted, ErrorLayer::Session, message);
        let owner = read_private(
            &claim_path(self.root()?, &work.request_digest),
            ErrorLayer::Session,
        )
        .map_err(|_| refused("exact request claim is absent or malformed; archive this session"))?;
        if owner != self.record.session_id.to_string().as_bytes() {
            return Err(refused("exact request claim belongs to another session"));
        }
        Ok(())
    }
    /// Refuse a removed or changed observed artifact.
    #[implements("FR-004-AC-3", "FR-004-AC-6", "FR-004-AC-8")]
    pub fn check_artifacts(&self) -> Result<()> {
        match &self.record.work {
            Work::Sign(work) => {
                let bytes = work
                    .request
                    .signing_bytes()
                    .map_err(|error| error.at(ErrorLayer::Session))?;
                for verified in work.steps.iter().filter_map(|step| step.verified.as_ref()) {
                    let request = self.directory.join(attempt_request(verified.operation_id));
                    if read_artifact(&request)? != bytes {
                        return Err(changed("immutable request artifact differs"));
                    }
                    let signature = self.step_signature_path(verified.operation_id);
                    if digest(&read_artifact(&signature)?) != verified.signature_digest {
                        return Err(changed("observed signature artifact differs"));
                    }
                }
                if let Some(attempt) = &work.attempt {
                    if read_artifact(&self.payload_path())? != bytes {
                        return Err(changed("immutable request artifact differs"));
                    }
                    if let Some(expected) = &attempt.signature_digest {
                        if &digest(&read_artifact(&self.signature_path())?) != expected {
                            return Err(changed("observed signature artifact differs"));
                        }
                    }
                }
            }
            Work::Enroll(work) => {
                for found in work.steps.iter().filter_map(|step| step.identity.as_ref()) {
                    let public = &found.key.public_key;
                    let regular = fs::symlink_metadata(public).is_ok_and(|m| m.is_file());
                    if !regular
                        || read_bounded(public, ErrorLayer::Session)
                            .map(|bytes| digest(&bytes))
                            .ok()
                            .as_ref()
                            != Some(&found.public_key_digest)
                    {
                        return Err(changed("observed public identity disappeared or changed"));
                    }
                }
            }
        }
        Ok(())
    }
    #[implements("FR-004-AC-11")]
    fn check_terminal_artifacts(&self) -> Result<()> {
        match &self.record.work {
            Work::Sign(work) if work.stage == SignStage::Verified => self.check_artifacts(),
            Work::Enroll(work) if work.stage == EnrollStage::Published => {
                self.check_artifacts()?;
                let published = work
                    .publication
                    .as_ref()
                    .map(|intent| LocalPolicy::new(&intent.directory).observe());
                match published {
                    Some(PolicyState::Configured(snapshot))
                        if Some(&snapshot.enrollment) == work.enrollment()?.as_ref() =>
                    {
                        Ok(())
                    }
                    _ => Err(Error::new(
                        ErrorCode::Artifact,
                        ErrorLayer::Policy,
                        "published policy differs from terminal checkpoint",
                    )),
                }
            }
            Work::Sign(_) | Work::Enroll(_) => Ok(()),
        }
    }
}

fn changed(message: &'static str) -> Error {
    Error::new(ErrorCode::Artifact, ErrorLayer::Session, message)
}

/// Read a file a child was to make. No failure here is a storage failure.
#[implements("FR-012-AC-6")]
pub(crate) fn read_artifact(path: &Path) -> Result<Vec<u8>> {
    read_private(path, ErrorLayer::Session).map_err(|_| {
        changed("session artifact is absent, inaccessible, oversized or not a private regular file")
    })
}

/// Read one record: unreadable content is an artifact refusal, another version
/// an invalid one.
#[implements("FR-003-AC-9", "FR-004-AC-6")]
fn read_record(directory: &Path, id: Uuid) -> Result<SessionRecord> {
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    let unreadable = || changed("session record is missing, corrupt, oversized or not private");
    let bytes =
        read_private(&directory.join(RECORD), ErrorLayer::Session).map_err(|_| unreadable())?;
    let probe: Version = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
    if probe.version != SESSION_VERSION {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Session,
            "session record version is not supported; reset it by hand",
        ));
    }
    let record: SessionRecord = decode(&bytes, ErrorLayer::Session).map_err(|_| unreadable())?;
    if record.session_id != id || record.validate().is_err() {
        return Err(unreadable());
    }
    Ok(record)
}

/// A held lock on a session directory itself, so a session whose files are
/// wrong can still be locked and nothing is created inside it.
#[implements("FR-004-AC-22", "FR-018-AC-19", "FR-018-AC-4", "FR-018-AC-20")]
fn lock_directory(path: &Path, shared: bool) -> Result<FileLock> {
    require_private_storage(ErrorLayer::Session)?;
    let refused = |message| Error::new(ErrorCode::Interrupted, ErrorLayer::Session, message);
    let metadata = fs::symlink_metadata(path).map_err(|_| refused("no such session"))?;
    if !metadata.is_dir() {
        return Err(changed("session path is not a directory"));
    }
    #[cfg(windows)]
    {
        check_private(path, true, ErrorLayer::Session)?;
        return signet_win32::storage::lock_dir(path, shared)
            .map(FileLock)
            .map_err(|err| {
                if err.raw_os_error() == Some(32) {
                    Error::new(
                        ErrorCode::Locked,
                        ErrorLayer::Session,
                        "another process holds this session",
                    )
                } else {
                    changed("session directory cannot be locked")
                }
            });
    }
    #[cfg(not(windows))]
    {
        let file = File::open(path).map_err(|_| changed("session directory cannot be opened"))?;
        let locked = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        locked.map_err(|_| {
            Error::new(
                ErrorCode::Locked,
                ErrorLayer::Session,
                "another process holds this session",
            )
        })?;
        let lock = FileLock(file);
        #[cfg(unix)]
        check_still_named(&lock, path)?;
        Ok(lock)
    }
}

/// After locking, the path must still name the locked directory: an archive may
/// have moved it between opening and locking.
#[cfg(unix)]
#[implements("FR-004-AC-22")]
fn check_still_named(lock: &FileLock, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let moved = || {
        Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "session was archived while it was being opened",
        )
    };
    let locked = lock.0.metadata().map_err(|_| moved())?;
    let named = fs::symlink_metadata(path).map_err(|_| moved())?;
    if (locked.dev(), locked.ino()) != (named.dev(), named.ino()) {
        return Err(moved());
    }
    Ok(())
}

/// A session opened for reading only: it has no operation that writes.
#[derive(Debug)]
pub struct SessionView {
    checkpoint: Checkpoint,
    _lock: FileLock,
}
impl Deref for SessionView {
    type Target = Checkpoint;
    fn deref(&self) -> &Checkpoint {
        &self.checkpoint
    }
}
impl SessionView {
    /// Read one session under a shared lock; a writer makes it busy.
    #[implements("FR-013-AC-6", "FR-004-AC-6", "FR-004-AC-11")]
    pub fn read(root: &Path, id: Uuid) -> Result<Self> {
        let (checkpoint, lock) = open_checkpoint(root, id, true)?;
        Ok(Self {
            checkpoint,
            _lock: lock,
        })
    }
}

fn open_checkpoint(root: &Path, id: Uuid, shared: bool) -> Result<(Checkpoint, FileLock)> {
    let directory = root.join(id.to_string());
    let lock = lock_directory(&directory, shared)?;
    check_private(root, true, ErrorLayer::Session)?;
    check_private(&directory, true, ErrorLayer::Session)?;
    let record = read_record(&directory, id)?;
    let checkpoint = Checkpoint { directory, record };
    checkpoint.check_terminal_artifacts()?;
    Ok((checkpoint, lock))
}

/// Locked private operation directory; dropping releases the kernel lock.
#[derive(Debug)]
pub struct Session {
    checkpoint: Checkpoint,
    _lock: FileLock,
}
impl Deref for Session {
    type Target = Checkpoint;
    fn deref(&self) -> &Checkpoint {
        &self.checkpoint
    }
}
impl Session {
    /// Open and exclusively lock a session. UUID selection prevents traversal.
    #[implements("FR-004-AC-4", "FR-004-AC-6", "FR-004-AC-11")]
    pub fn open(root: &Path, id: Uuid) -> Result<Self> {
        let (checkpoint, lock) = open_checkpoint(root, id, false)?;
        Ok(Self {
            checkpoint,
            _lock: lock,
        })
    }
    /// Create a session that appears complete or not at all: it is built beside
    /// the listing and renamed into it.
    #[implements("FR-004-AC-1", "FR-004-AC-17", "NFR-001-AC-1")]
    pub(crate) fn create(root: &Path, mut record: SessionRecord) -> Result<Self> {
        private_dir(root, ErrorLayer::Session)?;
        record.require_initial()?;
        record.refresh_artifacts();
        record.validate()?;
        let name = record.session_id.to_string();
        let staging = root.join(format!("{STAGING}{name}"));
        private_dir(&staging, ErrorLayer::Session)?;
        let lock = lock_directory(&staging, false)?;
        write_record(&staging, &record)?;
        let directory = root.join(&name);
        rename(&staging, &directory, ErrorLayer::Session)?;
        Ok(Self {
            checkpoint: Checkpoint { directory, record },
            _lock: lock,
        })
    }
    /// Apply one change and save it. A refused or failed change leaves the
    /// checkpoint, in memory and on disk, as it was.
    #[implements("FR-004-AC-1", "FR-004-AC-8", "FR-004-AC-11", "FR-013-AC-2")]
    pub(crate) fn commit(&mut self, evidence: impl Evidence) -> Result<()> {
        let mut next = self.checkpoint.clone();
        evidence.record(&mut next.record)?;
        if next.record == self.checkpoint.record {
            return Ok(());
        }
        next.record.validate()?;
        self.checkpoint.record.check_successor(&next.record)?;
        next.check_terminal_artifacts()?;
        write_record(&next.directory, &next.record)?;
        self.checkpoint = next;
        Ok(())
    }
    /// Record a bounded operator report without changing observed evidence.
    #[implements("FR-004-AC-5", "FR-004-AC-20")]
    pub fn report_action(&mut self, action: OperatorAction) -> Result<()> {
        self.commit(Report(action))
    }
    /// Write this attempt's copy of the request, or require it to be exact. An
    /// agent route calls it before its child reads [`Checkpoint::payload_path`].
    #[implements("FR-004-AC-8", "FR-004-AC-17")]
    pub fn write_attempt_request(&self) -> Result<()> {
        let bytes = self
            .record
            .signing()?
            .request
            .signing_bytes()
            .map_err(|error| error.at(ErrorLayer::Session))?;
        let path = self.payload_path();
        if fs::symlink_metadata(&path).is_ok() {
            return if read_artifact(&path)? == bytes {
                Ok(())
            } else {
                Err(changed("immutable request artifact differs"))
            };
        }
        let attempts = self.directory.join("attempts");
        private_dir(&attempts, ErrorLayer::Session)?;
        private_dir(
            &attempts.join(self.record.operation_id.to_string()),
            ErrorLayer::Session,
        )?;
        write_new(&path, &bytes, ErrorLayer::Session)
    }
    /// Create the private directory one role's key is generated into.
    pub(crate) fn make_key_directory(&self, role: KeyRole) -> Result<()> {
        private_dir(&self.directory.join("keys"), ErrorLayer::Session)?;
        let key = self.key_path(role);
        let parent = key.parent().ok_or_else(|| changed("key path"))?;
        private_dir(parent, ErrorLayer::Session)
    }
    /// Give the files a child made private modes. Unexpected types refuse.
    #[implements("NFR-001-AC-1", "FR-012-AC-6", "FR-018-AC-4")]
    pub(crate) fn seal(&self, paths: &[PathBuf]) -> Result<()> {
        for path in paths {
            let Ok(metadata) = fs::symlink_metadata(path) else {
                continue;
            };
            if !metadata.is_file() {
                return Err(changed("owned artifact has unexpected type"));
            }
            #[cfg(windows)]
            check_private(path, false, ErrorLayer::Session)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|_| changed("owned artifact cannot be made private"))?;
            }
        }
        Ok(())
    }
}

#[implements("FR-004-AC-1")]
fn write_record(directory: &Path, record: &SessionRecord) -> Result<()> {
    atomic_write(
        &directory.join(RECORD),
        &serde_json::to_vec_pretty(record).map_err(Error::json_at(ErrorLayer::Session))?,
        ErrorLayer::Session,
    )
}

#[cfg(not(windows))]
fn sync_directory(path: &Path, layer: ErrorLayer) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(Error::io_at(layer))
}
/// One atomic, synced rename.
#[implements("FR-018-AC-4")]
fn rename(from: &Path, to: &Path, layer: ErrorLayer) -> Result<()> {
    point(layer)?;
    #[cfg(windows)]
    return signet_win32::storage::rename(from, to, false).map_err(Error::io_at(layer));
    #[cfg(not(windows))]
    {
        fs::rename(from, to).map_err(Error::io_at(layer))?;
        for path in [from, to] {
            if let Some(parent) = path.parent() {
                sync_directory(parent, layer)?;
            }
        }
        Ok(())
    }
}

/// Every session in the listing, by id.
pub(crate) fn session_ids(root: &Path) -> Result<Vec<Uuid>> {
    let storage = Error::io_at(ErrorLayer::Session);
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(storage(error)),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let name = entry.map_err(&storage)?.file_name();
        if let Some(id) = name.to_str().and_then(|v| Uuid::parse_str(v).ok()) {
            if Some(id.to_string().as_str()) == name.to_str() {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

/// One fixed claim location shared by reservation and signing ownership checks.
pub(crate) fn claim_path(root: &Path, digest: &str) -> PathBuf {
    root.join(format!("request-{}", digest.trim_start_matches("sha256:")))
}
fn archive_root(root: &Path) -> Result<PathBuf> {
    root.parent()
        .map(|home| home.join(ARCHIVE))
        .ok_or_else(|| changed("session root missing"))
}

/// Reserve one exact request for one session. The returned lock is held until
/// that session exists, so no other import sees the claim without it. A claim
/// naming neither a live nor an archived session is replaced.
#[implements("FR-004-AC-12", "FR-004-AC-17")]
pub(crate) fn claim_request(
    root: &Path,
    digest: &str,
    session_id: Uuid,
    admit: impl FnOnce() -> Result<()>,
) -> Result<FileLock> {
    private_dir(root, ErrorLayer::Session)?;
    let lock = lock_file_within(&root.join(REQUESTS_LOCK), ErrorLayer::Session, CLAIM_WAIT)?;
    let claim = claim_path(root, digest);
    let refused = || {
        Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "this exact request already has a session; use status instead of importing it again",
        )
    };
    if fs::symlink_metadata(&claim).is_ok() {
        let owner = read_private(&claim, ErrorLayer::Session).map_err(|_| refused())?;
        let owner = std::str::from_utf8(&owner)
            .ok()
            .and_then(|text| Uuid::parse_str(text).ok())
            .ok_or_else(refused)?
            .to_string();
        for place in [root.to_owned(), archive_root(root)?] {
            match fs::symlink_metadata(place.join(&owner)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(refused()),
            }
        }
    }
    // Facts a wait for the lock may have changed.
    admit()?;
    atomic_write(
        &claim,
        session_id.to_string().as_bytes(),
        ErrorLayer::Session,
    )?;
    Ok(lock)
}

/// Where an archived session now is.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ArchivedSession {
    /// The archived session.
    pub session_id: Uuid,
    /// Its directory.
    pub location: PathBuf,
}

/// Move a whole session directory out of the listing. Nothing inside it
/// changes, and its request claim, keys and policy stay.
#[implements("FR-004-AC-22", "FR-004-AC-17", "FR-012-AC-5")]
pub fn archive(root: &Path, id: Uuid) -> Result<ArchivedSession> {
    let directory = root.join(id.to_string());
    let lock = lock_directory(&directory, false)?;
    // An unreadable session has no state to refuse by and is still archived.
    if let Ok(record) = read_record(&directory, id) {
        check_archivable(&directory, &record)?;
    }
    let archive = archive_root(root)?;
    private_dir(&archive, ErrorLayer::Session)?;
    let location = archive.join(id.to_string());
    if fs::symlink_metadata(&location).is_ok() {
        return Err(changed("an archived session of this id already exists"));
    }
    rename(&directory, &location, ErrorLayer::Session)?;
    drop(lock);
    Ok(ArchivedSession {
        session_id: id,
        location,
    })
}

#[implements("FR-004-AC-22")]
fn check_archivable(directory: &Path, record: &SessionRecord) -> Result<()> {
    if matches!(
        record.stage(),
        Stage::Sign(SignStage::AwaitingHuman) | Stage::Enroll(EnrollStage::AwaitingHuman)
    ) {
        return Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "an attempt is awaiting the human; resume to reconcile it first",
        ));
    }
    let Work::Enroll(work) = &record.work else {
        return Ok(());
    };
    let Some(intent) = &work.publication else {
        return Ok(());
    };
    let PolicyState::Configured(snapshot) = LocalPolicy::new(&intent.directory).observe() else {
        return Ok(());
    };
    let held = fs::canonicalize(directory).map_err(|_| changed("session directory"))?;
    if snapshot
        .enrollment
        .keys()
        .iter()
        .any(|key| key.handle.starts_with(&held))
    {
        return Err(Error::new(
            ErrorCode::Policy,
            ErrorLayer::Policy,
            "the selected policy signs with keys held in this session; reset that policy first",
        ));
    }
    Ok(())
}

/// Check the host before even creating the first private directory.
#[implements("FR-018-AC-19")]
pub(crate) fn require_private_storage(layer: ErrorLayer) -> Result<()> {
    if cfg!(any(unix, windows)) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::Unqualified,
            layer,
            "private storage ACL qualification is pending on this platform",
        ))
    }
}

/// Create/check a private directory without relaxing existing permissions.
#[implements("NFR-001-AC-1", "FR-018-AC-19", "FR-018-AC-4")]
pub fn private_dir(path: &Path, layer: ErrorLayer) -> Result<()> {
    require_private_storage(layer)?;
    if !path.exists() {
        #[cfg(windows)]
        {
            point(layer)?;
            signet_win32::storage::create_dir(path).map_err(Error::io_at(layer))?;
        }
        #[cfg(not(windows))]
        {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            point(layer)?;
            builder.create(path).map_err(Error::io_at(layer))?;
        }
    }
    check_private(path, true, layer)
}
/// Reject symlinks and insecure existing files/directories before use.
#[implements("FR-004-AC-6", "NFR-001-AC-1", "FR-018-AC-4")]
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
    #[cfg(windows)]
    signet_win32::storage::check(path).map_err(|_| {
        Error::new(
            ErrorCode::Artifact,
            layer,
            "private storage requires a local path and an owner-only ACL",
        )
    })?;
    require_private_storage(layer)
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
/// Create a fresh private artifact that appears complete or not at all; never
/// overwrite an existing key, signature, policy or output.
#[implements("FR-005-AC-4", "NFR-001-AC-1", "FR-004-AC-17", "FR-018-AC-4")]
pub fn write_new(path: &Path, bytes: &[u8], layer: ErrorLayer) -> Result<()> {
    #[cfg(windows)]
    {
        let (temporary, _) = staged(path, bytes, layer)?;
        let temp = temporary.into_temp_path();
        return signet_win32::storage::rename(&temp, path, false).map_err(Error::io_at(layer));
    }
    #[cfg(not(windows))]
    {
        let (temporary, parent) = staged(path, bytes, layer)?;
        temporary.persist_noclobber(path).map_err(|_| {
            Error::new(
                ErrorCode::Storage,
                layer,
                "fresh artifact could not be created",
            )
        })?;
        sync_directory(parent, layer)
    }
}
/// Replace only one known session-owned checkpoint using a synced atomic rename.
#[implements("FR-004-AC-1", "FR-005-AC-4", "FR-018-AC-4")]
pub fn atomic_write(path: &Path, bytes: &[u8], layer: ErrorLayer) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        check_private(path, false, layer)?;
    }
    #[cfg(windows)]
    {
        let (temporary, _) = staged(path, bytes, layer)?;
        let temp = temporary.into_temp_path();
        return signet_win32::storage::rename(&temp, path, true).map_err(Error::io_at(layer));
    }
    #[cfg(not(windows))]
    {
        let (temporary, parent) = staged(path, bytes, layer)?;
        temporary.persist(path).map_err(|_| {
            Error::new(
                ErrorCode::Storage,
                layer,
                "atomic artifact replacement failed",
            )
        })?;
        sync_directory(parent, layer)
    }
}
/// Name prefix of a staged file; one remains only if its writer was killed.
pub(crate) const STAGED_PREFIX: &str = ".signet-staged-";
/// A synced private temporary file beside its destination.
#[implements("FR-018-AC-4")]
fn staged<'p>(
    path: &'p Path,
    bytes: &[u8],
    layer: ErrorLayer,
) -> Result<(tempfile::NamedTempFile, &'p Path)> {
    point(layer)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(windows)]
    let mut temporary = tempfile::Builder::new()
        .prefix(STAGED_PREFIX)
        .make_in(parent, signet_win32::storage::create_file)
        .map_err(Error::io_at(layer))?;
    #[cfg(not(windows))]
    let mut temporary = tempfile::Builder::new()
        .prefix(STAGED_PREFIX)
        .tempfile_in(parent)
        .map_err(Error::io_at(layer))?;
    temporary.write_all(bytes).map_err(Error::io_at(layer))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(Error::io_at(layer))?;
    Ok((temporary, parent))
}
/// A held kernel lock. Dropping it unlocks explicitly: closing alone leaves the
/// lock held while another thread's newly spawned child still shares the
/// descriptor, until that child executes.
#[derive(Debug)]
pub struct FileLock(File);
impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the descriptor releases the lock if unlocking fails.
        let _ = self.0.unlock();
    }
}
/// [`lock_file`] that waits up to `wait` for a holder to release.
#[implements("FR-002-AC-2")]
pub(crate) fn lock_file_within(path: &Path, layer: ErrorLayer, wait: Duration) -> Result<FileLock> {
    let deadline = Instant::now() + wait;
    loop {
        match lock_file(path, layer) {
            Err(error) if error.code == ErrorCode::Locked && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            outcome => return outcome,
        }
    }
}
/// A lock readers hold together: it excludes only a holder of [`lock_file`].
#[implements("FR-004-AC-4", "FR-002-AC-2")]
pub(crate) fn lock_file_shared(path: &Path, layer: ErrorLayer) -> Result<FileLock> {
    lock(path, layer, File::try_lock_shared)
}
/// Kernel lock with no stale PID guessing; released automatically on process exit.
#[implements("FR-004-AC-4", "FR-002-AC-2")]
pub fn lock_file(path: &Path, layer: ErrorLayer) -> Result<FileLock> {
    lock(path, layer, File::try_lock)
}
#[implements("FR-004-AC-4", "FR-002-AC-2", "FR-018-AC-19", "FR-018-AC-4")]
fn lock(
    path: &Path,
    layer: ErrorLayer,
    take: fn(&File) -> std::result::Result<(), std::fs::TryLockError>,
) -> Result<FileLock> {
    require_private_storage(layer)?;
    if fs::symlink_metadata(path).is_ok() {
        check_private(path, false, layer)?;
    }
    #[cfg(windows)]
    let file = match signet_win32::storage::create_file(path) {
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            check_private(path, false, layer)?;
            options().open(path)
        }
        result => result,
    }
    .map_err(Error::io_at(layer))?;
    #[cfg(not(windows))]
    let file = options()
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(Error::io_at(layer))?;
    #[cfg(windows)]
    check_private(path, false, layer)?;
    take(&file).map_err(|_| {
        Error::new(
            ErrorCode::Locked,
            layer,
            "another process holds this session or policy lock",
        )
    })?;
    Ok(FileLock(file))
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    #[cfg(windows)]
    #[test]
    #[trace("FR-018-AC-4", "FR-004-AC-22")]
    fn windows_private_storage_excludes_other_writers_and_publishes_atomically() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("private");
        let layer = ErrorLayer::Session;
        private_dir(&path, layer).unwrap();
        let first = lock_directory(&path, true).unwrap();
        let second = lock_directory(&path, true).unwrap();
        assert_eq!(
            lock_directory(&path, false).unwrap_err().code,
            ErrorCode::Locked
        );
        drop((first, second));
        let _lock = lock_directory(&path, false).unwrap();
        let file = path.join("record");
        write_new(&file, b"first", layer).unwrap();
        assert!(write_new(&file, b"second", layer).is_err());
        assert_eq!(read_private(&file, layer).unwrap(), b"first");
        atomic_write(&file, b"last", layer).unwrap();
        assert_eq!(read_private(&file, layer).unwrap(), b"last");
    }

    /// PM-067 and PM-300: the writer replaces its record and moves its directory
    /// under its lock, and no other lock is admitted before, between or after.
    #[test]
    #[trace("FR-018-AC-20", "FR-018-AC-4", "FR-004-AC-4")]
    fn the_writer_replaces_and_moves_under_a_lock_that_excludes_every_other() {
        let parent = tempfile::tempdir().unwrap();
        let layer = ErrorLayer::Session;
        let staging = parent.path().join("staging");
        let session = parent.path().join("session");
        private_dir(&staging, layer).unwrap();
        let lock = lock_directory(&staging, false).unwrap();
        let excluded = |directory: &Path| {
            for shared in [true, false] {
                let refused = lock_directory(directory, shared).unwrap_err();
                assert_eq!(refused.code, ErrorCode::Locked, "shared: {shared}");
            }
        };
        for bytes in [b"first".as_slice(), b"second"] {
            excluded(&staging);
            atomic_write(&staging.join(RECORD), bytes, layer).unwrap();
            assert_eq!(read_private(&staging.join(RECORD), layer).unwrap(), bytes);
        }
        rename(&staging, &session, layer).unwrap();
        excluded(&session);
        atomic_write(&session.join(RECORD), b"third", layer).unwrap();
        excluded(&session);
        drop(lock);
        let _reader = lock_directory(&session, true).unwrap();
        assert_eq!(
            read_private(&session.join(RECORD), layer).unwrap(),
            b"third"
        );
    }

    /// PM-301: nothing in the directory is replaced under a reader.
    #[cfg(windows)]
    #[test]
    #[trace("FR-018-AC-20", "FR-018-AC-4")]
    fn windows_readers_admit_each_other_and_no_replacement() {
        let parent = tempfile::tempdir().unwrap();
        let layer = ErrorLayer::Session;
        let session = parent.path().join("session");
        private_dir(&session, layer).unwrap();
        let record = session.join(RECORD);
        write_new(&record, b"before", layer).unwrap();
        let _readers = [true, true].map(|shared| lock_directory(&session, shared).unwrap());
        assert_eq!(
            lock_directory(&session, false).unwrap_err().code,
            ErrorCode::Locked
        );
        assert_eq!(
            atomic_write(&record, b"after", layer).unwrap_err().code,
            ErrorCode::Storage
        );
        assert_eq!(read_private(&record, layer).unwrap(), b"before");
        assert_eq!(fs::read_dir(&session).unwrap().count(), 1);
    }

    /// PM-246: a process that opened the directory before an archive moved it,
    /// and locks it afterwards, is refused.
    #[cfg(unix)]
    #[test]
    #[trace("FR-004-AC-22")]
    fn a_lock_taken_after_an_archive_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let live = base.path().join("session");
        fs::create_dir(&live).unwrap();
        let opened = File::open(&live).unwrap();
        fs::rename(&live, base.path().join("archived")).unwrap();
        opened.try_lock().unwrap();
        let lock = FileLock(opened);
        let refused = check_still_named(&lock, &live).unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Interrupted, ErrorLayer::Session)
        );
        // Another directory at the old name is not the locked one.
        fs::create_dir(&live).unwrap();
        assert!(check_still_named(&lock, &live).is_err());
    }
}
