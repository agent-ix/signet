// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Local identity snapshots; declarations never become hardware evidence. The
//! submodules turn outside identity evidence into the same receiver trust.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;

use crate::acceptance::ReceiverClock;
use crate::enrollment::{Enrollment, PublicEnrollment, PublicKey};
use crate::grading::{EnrolledRole, PurposeKind};
use crate::keys::{required_flags, KeyList, KeyRole, KeyType, SignerMode};
use crate::openssh::OpenSsh;
use crate::session::{read_bounded, read_private};
use crate::statement::{decode, digest, validate_atom, NAMESPACES};
use crate::{Error, ErrorCode, ErrorLayer, Result};

pub mod archive;
pub mod certificate;
pub mod evidence;
#[cfg(feature = "identity")]
pub mod key_enrollment;
pub mod policy;
#[cfg(feature = "identity")]
pub mod provider;
#[cfg(feature = "identity")]
pub mod push;
#[cfg(all(feature = "identity", any(test, feature = "test-support")))]
pub mod scripted;
#[cfg(feature = "identity")]
pub mod token;

use certificate::CertifiedRecord;
use evidence::{Basis, Resolved, Watched};

const ALLOWED_SIGNERS: &str = "allowed-signers";
const SIGNER_RECORD: &str = "enrollment.json";
const VERIFIER_RECORD: &str = "trusted-signer.json";
const CERTIFIED_RECORD: &str = "certified-signer.json";
/// The file the directory's writers lock.
const LOCK: &str = "lock";
const LEGACY_NAMESPACES: &str = "git,signet.ea-approval.v2,signet.manual-attestation.v2,signet.relay-instruction.v2,signet.cli-approval.v2,engineering-assurance-second-signature";
/// The only public key record a native identity may hold.
const NATIVE_KEY_NAME: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

/// The canonical allowed-signers line of one public key file, without its line
/// end. The file's comment is not part of it.
#[implements("FR-005-AC-3", "FR-015-AC-6")]
pub(crate) fn signer_line(principal: &str, public_key: &Path) -> Result<String> {
    let refused = |message| Error::new(ErrorCode::Identity, ErrorLayer::Identity, message);
    // A file a child made, or the operator named: never a storage failure.
    let public = read_bounded(public_key, ErrorLayer::Identity)
        .map_err(|_| refused("public identity cannot be read"))?;
    let public = String::from_utf8(public).map_err(|_| refused("public identity is not text"))?;
    let public = public.trim_end_matches(['\r', '\n']);
    let one_record = || refused("public identity must contain one ASCII OpenSSH record");
    if public.contains(['\r', '\n']) || public.len() > 16384 || !public.is_ascii() {
        return Err(one_record());
    }
    let mut fields = public.split_ascii_whitespace();
    let (Some(name), Some(key)) = (fields.next(), fields.next()) else {
        return Err(one_record());
    };
    Ok(canonical_line(principal, name, key))
}
/// The canonical allowed-signers line for newly enrolled keys.
#[implements("FR-015-AC-6")]
pub(crate) fn canonical_line(principal: &str, type_name: &str, key: &str) -> String {
    format!(
        "{principal} namespaces=\"{}\" {type_name} {key}",
        NAMESPACES.join(",")
    )
}

/// Match a freshly derived line to the stored authorization of the same key.
/// Legacy records keep their original, narrower namespace list.
#[implements("FR-015-AC-6")]
pub(crate) fn matches_signer_line(canonical: &str, recorded: &str) -> bool {
    if canonical == recorded {
        return true;
    }
    let Some((principal, rest)) = canonical.split_once(" namespaces=\"") else {
        return false;
    };
    rest.split_once("\" ").is_some_and(|(_, key)| {
        recorded == format!("{principal} namespaces=\"{LEGACY_NAMESPACES}\" {key}")
    })
}

/// Check each enrolled key against the files it names.
#[implements(
    "FR-005-AC-3",
    "FR-004-AC-3",
    "FR-015-AC-4",
    "FR-015-AC-6",
    "FR-018-AC-6"
)]
pub(crate) fn check_identity(enrollment: &Enrollment, tool: &OpenSsh) -> Result<()> {
    let refused = |code, message| Error::new(code, ErrorLayer::Identity, message);
    let missing = || {
        refused(
            ErrorCode::Identity,
            "enrolled identity reference is absent or inaccessible",
        )
    };
    for key in enrollment.keys().iter() {
        let handle = std::fs::symlink_metadata(&key.handle).map_err(|_| missing())?;
        let public = std::fs::symlink_metadata(&key.public_key).map_err(|_| missing())?;
        if handle.file_type().is_symlink()
            || !handle.is_file()
            || public.file_type().is_symlink()
            || !public.is_file()
        {
            return Err(refused(
                ErrorCode::Artifact,
                "identity reference must not be a symlink",
            ));
        }
        if key.public.mode.platform_key() {
            crate::native::reference(
                &key.handle,
                key.public.mode,
                enrollment.principal(),
                &read_bounded(&key.public_key, ErrorLayer::Identity)?,
            )?;
        }
        let (key_type, fingerprint) = tool.observe_public_key(&key.public_key)?;
        if *key_type.get() != key.public.key_type
            || *fingerprint.get() != key.public.fingerprint
            || !matches_signer_line(
                &signer_line(enrollment.principal(), &key.public_key)?,
                &key.public.allowed_signers_line,
            )
        {
            return Err(refused(
                ErrorCode::Identity,
                "public identity differs from enrollment",
            ));
        }
    }
    Ok(())
}

/// Exact existing native identity selected by the operator, never an inventory
/// label.
pub struct NativeImport<'a> {
    /// Existing local handle path; contents are never read.
    pub handle: &'a Path,
    /// Matching explicitly selected public file.
    pub public_key: &'a Path,
    /// Exact CTK identity hash/reference established outside Signet.
    pub identity_reference: &'a str,
    /// Independently selected fingerprint expected from the public file.
    pub expected_fingerprint: &'a str,
}
impl<'a> NativeImport<'a> {
    /// The four fields of an import, all of them or none.
    #[implements("FR-005-AC-15", "FR-012-AC-2")]
    pub fn from_fields(
        handle: Option<&'a Path>,
        public_key: Option<&'a Path>,
        identity_reference: Option<&'a str>,
        expected_fingerprint: Option<&'a str>,
    ) -> Result<Option<Self>> {
        match (handle, public_key, identity_reference, expected_fingerprint) {
            (
                Some(handle),
                Some(public_key),
                Some(identity_reference),
                Some(expected_fingerprint),
            ) => Ok(Some(Self {
                handle,
                public_key,
                identity_reference,
                expected_fingerprint,
            })),
            (None, None, None, None) => Ok(None),
            _ => Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "native import requires all exact identity fields",
            )),
        }
    }
}
/// The local references of one key.
#[derive(Debug)]
pub(crate) struct KeyReferences {
    pub(crate) handle: PathBuf,
    pub(crate) public_key: PathBuf,
    pub(crate) native_identity: Option<String>,
}
/// A native identity observed to be a P-256 security key with the selected
/// fingerprint. Only [`ImportedIdentity::observe`] builds one.
#[derive(Debug)]
pub struct ImportedIdentity(KeyReferences);
impl ImportedIdentity {
    /// A software key, or any other type, is never imported as native.
    #[implements("FR-005-AC-15")]
    pub fn observe(tool: &OpenSsh, import: &NativeImport<'_>) -> Result<Self> {
        let refused = |message| Error::new(ErrorCode::Identity, ErrorLayer::Identity, message);
        validate_atom(import.identity_reference).map_err(|error| error.at(ErrorLayer::Identity))?;
        let canonical = |path: &Path| {
            let metadata =
                std::fs::symlink_metadata(path).map_err(Error::io_at(ErrorLayer::Identity))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(refused(
                    "native identity reference must be a regular nonsymlink file",
                ));
            }
            std::fs::canonicalize(path).map_err(Error::io_at(ErrorLayer::Identity))
        };
        let handle = canonical(import.handle)?;
        let public_key = canonical(import.public_key)?;
        let record = read_bounded(&public_key, ErrorLayer::Identity)?;
        let (key_type, fingerprint) = tool.observe_public_key(&public_key)?;
        if record.split(u8::is_ascii_whitespace).next() != Some(NATIVE_KEY_NAME)
            || *key_type.get() != KeyType::EcdsaSk
        {
            return Err(refused("native import requires a P-256 security key"));
        }
        if fingerprint.get() != import.expected_fingerprint {
            return Err(refused(
                "native public identity does not match the selected fingerprint",
            ));
        }
        Ok(Self(KeyReferences {
            handle,
            public_key,
            native_identity: Some(import.identity_reference.to_owned()),
        }))
    }
    pub(crate) fn into_parts(self) -> KeyReferences {
        self.0
    }
}

/// Trusted local snapshot, independent of any request's claimed principal.
#[derive(Clone, Debug)]
pub struct IdentitySnapshot {
    /// Exact OpenSSH allowed-signers bytes.
    pub allowed_signers: Vec<u8>,
    /// Digest-bound declaration and exact key references.
    pub enrollment: Enrollment,
}
/// An imported public enrollment and the signer bytes beside it.
#[derive(Clone, Debug)]
pub struct VerifierSnapshot {
    /// Exact OpenSSH allowed-signers bytes.
    pub allowed_signers: Vec<u8>,
    /// The public enrollment the receiver imported.
    pub enrollment: PublicEnrollment,
}
/// What a policy directory holds, read from its files only.
#[derive(Debug)]
pub enum PolicyState {
    /// Neither file exists.
    Absent,
    /// Exactly the allowed-signers file exists.
    Incomplete,
    /// A digest-bound signer policy.
    Configured(IdentitySnapshot),
    /// A digest-bound verifier policy.
    Verifier(VerifierSnapshot),
    /// Certified keys, resolved again on every use.
    Certified(CertifiedRecord),
    /// Mismatched, malformed, symlinked, mixed or non-private content.
    Damaged(Error),
}
/// The receiver's snapshotted facts about one signer, from a local policy
/// directory or explicitly selected public enrollment.
#[derive(Debug)]
pub struct ReceiverEnrollment {
    principal: String,
    roles: KeyList<EnrolledRole>,
    allowed_signers: Vec<u8>,
    primary_mode: SignerMode,
    basis: Basis,
}
impl ReceiverEnrollment {
    #[implements("FR-003-AC-14", "FR-017-AC-3")]
    fn new<'a>(
        principal: &str,
        keys: impl Iterator<Item = &'a PublicKey>,
        allowed_signers: Vec<u8>,
    ) -> Result<Self> {
        let keys: Vec<_> = keys.collect();
        let primary_mode = keys
            .iter()
            .find(|key| key.role == KeyRole::Primary)
            .map(|key| key.mode)
            .ok_or_else(policy_refusal)?;
        let roles = keys.into_iter().map(|key| EnrolledRole {
            role: key.role,
            key_type: key.key_type,
            principal: principal.to_owned(),
            fingerprint: key.fingerprint.clone(),
            required_flags: required_flags(key.role, key.mode),
            declared_class: key.declared_class,
        });
        Ok(Self {
            principal: principal.to_owned(),
            roles: KeyList::new(roles).map_err(|_| policy_refusal())?,
            allowed_signers,
            primary_mode,
            basis: Basis::Stored,
        })
    }
    /// Trust that rests on identity evidence and ends with it.
    #[implements("FR-025-AC-7")]
    pub(crate) fn resolved(public: &PublicEnrollment, limits: Resolved) -> Result<Self> {
        let mut enrollment = Self::from_public(public, public.allowed_signers())?;
        enrollment.basis = Basis::Resolved(limits);
        Ok(enrollment)
    }
    /// The same trust as a record of the decision made with it at `at`. It can
    /// be judged at that instant and never consumed.
    #[implements("FR-019-AC-6", "FR-017-AC-6")]
    pub(crate) fn recorded(mut self, purpose: PurposeKind, at: u64) -> Result<Self> {
        self.require_current(purpose, at)?;
        self.basis = Basis::Recorded { purpose, at };
        Ok(self)
    }
    /// Refuse a purpose or an instant this trust does not cover.
    pub(crate) fn require_current(&self, purpose: PurposeKind, now: u64) -> Result<()> {
        self.basis.require_current(purpose, now)
    }
    /// The same at the commit, with the files behind the trust compared again.
    pub(crate) fn require_committable(&self, purpose: PurposeKind, now: u64) -> Result<()> {
        self.basis.require_committable(purpose, now)
    }
    /// The mode this side enrolled the primary key with.
    pub const fn primary_mode(&self) -> SignerMode {
        self.primary_mode
    }
    /// The facts a signer's own policy states.
    pub(crate) fn of_signer(snapshot: &IdentitySnapshot) -> Result<Self> {
        let enrollment = &snapshot.enrollment;
        Self::new(
            enrollment.principal(),
            enrollment.keys().iter().map(|key| &key.public),
            snapshot.allowed_signers.clone(),
        )
    }
    /// The enrolled principal.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// Enrolled facts per role, in signing order.
    pub const fn roles(&self) -> &KeyList<EnrolledRole> {
        &self.roles
    }
    /// The signer bytes OpenSSH is given.
    pub fn allowed_signers(&self) -> &[u8] {
        &self.allowed_signers
    }
    /// Construct receiver trust from an explicitly selected public enrollment
    /// and its exact allowed-signers snapshot.
    ///
    /// This checks that the two inputs agree. It does not establish who
    /// authorized either input; the caller selects and trusts their source.
    #[implements("FR-020-AC-4")]
    pub fn from_public(enrollment: &PublicEnrollment, allowed_signers: Vec<u8>) -> Result<Self> {
        if enrollment.allowed_signers() != allowed_signers {
            return Err(policy_refusal());
        }
        Self::new(
            enrollment.principal(),
            enrollment.keys().iter(),
            allowed_signers,
        )
    }
}
/// The signer's own local authority. Outside identity evidence enters through
/// [`evidence::KeyOwnership`] instead and never authorizes signing.
pub trait IdentityPolicy {
    /// Resolve local authority; request data cannot expand trust.
    fn snapshot(&self) -> Result<IdentitySnapshot>;
}
/// Local digest-bound allowed-signers policy in a private directory.
#[derive(Clone, Debug)]
pub struct LocalPolicy {
    directory: PathBuf,
}
impl LocalPolicy {
    /// Choose trusted configuration; never obtain this from a request.
    pub fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
        }
    }
    /// Exact configured policy location; public requests cannot choose it.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    /// Whether every file of a publication exists with exactly its bytes. With
    /// `write_missing`, absent ones are created, allowed signers first; nothing
    /// is ever overwritten. The caller holds the directory's lock to write.
    #[implements(
        "FR-004-AC-10",
        "FR-004-AC-17",
        "FR-005-AC-3",
        "FR-005-AC-5",
        "FR-014-AC-3"
    )]
    pub(crate) fn intended_files(
        &self,
        enrollment: &Enrollment,
        write_missing: bool,
    ) -> Result<bool> {
        crate::session::check_private(&self.directory, true, ErrorLayer::Policy)?;
        // A trust import may have finished the same directory as a verifier.
        if std::fs::symlink_metadata(self.directory.join(VERIFIER_RECORD)).is_ok() {
            return Err(policy_refusal());
        }
        let [(_, allowed), (record_name, metadata)] = Self::enrollment_files(enrollment)?;
        self.pair(&allowed, (record_name, &metadata), write_missing)
    }
    /// The exact named policy artifacts shared by both enrollment profiles.
    pub(crate) fn enrollment_files(
        enrollment: &Enrollment,
    ) -> Result<[(&'static str, Vec<u8>); 2]> {
        let metadata =
            serde_json::to_vec_pretty(enrollment).map_err(Error::json_at(ErrorLayer::Policy))?;
        Ok([
            (ALLOWED_SIGNERS, enrollment.allowed_signers()),
            (SIGNER_RECORD, metadata),
        ])
    }
    /// The same for a trust import's verifier pair. Without `write_missing` a
    /// directory that does not exist holds nothing that could differ.
    #[implements("FR-014-AC-4", "FR-004-AC-17")]
    pub(crate) fn trusted_files(
        &self,
        public: &PublicEnrollment,
        write_missing: bool,
    ) -> Result<bool> {
        if !write_missing
            && matches!(
                std::fs::symlink_metadata(&self.directory),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        {
            return Ok(false);
        }
        crate::session::check_private(&self.directory, true, ErrorLayer::Policy)?;
        self.only_import_files(&[ALLOWED_SIGNERS, VERIFIER_RECORD])?;
        let record =
            serde_json::to_vec_pretty(public).map_err(Error::json_at(ErrorLayer::Policy))?;
        self.pair(
            &public.allowed_signers(),
            (VERIFIER_RECORD, &record),
            write_missing,
        )
    }
    /// A trust import takes a fresh directory, or one holding only what an
    /// import leaves: its own `records`, whose bytes are compared, the lock, and
    /// a staged file of a stopped write.
    #[implements("FR-014-AC-2", "FR-014-AC-4")]
    fn only_import_files(&self, records: &[&str]) -> Result<()> {
        let storage = Error::io_at(ErrorLayer::Policy);
        for entry in std::fs::read_dir(&self.directory).map_err(&storage)? {
            let entry = entry.map_err(&storage)?;
            let name = entry.file_name();
            let staged = name
                .to_str()
                .is_some_and(|name| name.starts_with(crate::session::STAGED_PREFIX));
            let ours = staged || name == LOCK || records.iter().any(|expected| name == *expected);
            if !ours || !entry.file_type().map_err(&storage)?.is_file() {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Policy,
                    "the directory holds other files; import into a new or empty one",
                ));
            }
        }
        Ok(())
    }
    /// Whether the directory may take a certified record: it is absent, fresh or
    /// already holds one.
    #[implements("FR-014-AC-6")]
    pub(crate) fn admit_certified(&self) -> Result<()> {
        if matches!(
            std::fs::symlink_metadata(&self.directory),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ) {
            return Ok(());
        }
        crate::session::check_private(&self.directory, true, ErrorLayer::Policy)?;
        self.only_import_files(&[CERTIFIED_RECORD])
    }
    /// Write the certified record whole, replacing the one the caller compared.
    /// The caller holds the directory's lock.
    #[implements("FR-014-AC-6", "FR-014-AC-7")]
    pub(crate) fn write_certified(&self, record: &CertifiedRecord) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(record).map_err(Error::json_at(ErrorLayer::Policy))?;
        crate::session::atomic_write(
            &self.directory.join(CERTIFIED_RECORD),
            &bytes,
            ErrorLayer::Policy,
        )
    }
    /// The lock under which the directory's files are written.
    pub(crate) fn exclusive(&self) -> Result<crate::session::FileLock> {
        crate::session::lock_file(&self.directory.join(LOCK), ErrorLayer::Policy)
    }
    fn pair(&self, allowed: &[u8], record: (&str, &[u8]), write_missing: bool) -> Result<bool> {
        let mut missing = Vec::new();
        for (name, expected) in [(ALLOWED_SIGNERS, allowed), record] {
            let path = self.directory.join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(_) => {
                    if read_private(&path, ErrorLayer::Policy)? != expected {
                        return Err(Error::new(
                            ErrorCode::Artifact,
                            ErrorLayer::Policy,
                            "a policy file differs; use a fresh directory or reset it by hand",
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing.push((path, expected));
                }
                Err(error) => return Err(Error::io_at(ErrorLayer::Policy)(error)),
            }
        }
        if write_missing {
            for (path, expected) in &missing {
                crate::session::write_new(path, expected, ErrorLayer::Policy)?;
            }
        }
        Ok(write_missing || missing.is_empty())
    }
}
#[implements("FR-005-AC-3")]
fn policy_refusal() -> Error {
    Error::new(
        ErrorCode::Policy,
        ErrorLayer::Policy,
        "local trust policy is absent, malformed or inaccessible",
    )
}
impl LocalPolicy {
    /// Read the directory's state from its files. Takes no lock and writes
    /// nothing.
    #[implements("FR-005-AC-3", "FR-007-AC-9")]
    pub fn observe(&self) -> PolicyState {
        match std::fs::symlink_metadata(&self.directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return PolicyState::Absent
            }
            Err(_) => return PolicyState::Damaged(policy_refusal()),
            Ok(_) => {
                if crate::session::check_private(&self.directory, true, ErrorLayer::Policy).is_err()
                {
                    return PolicyState::Damaged(policy_refusal());
                }
            }
        }
        self.read_state().unwrap_or_else(PolicyState::Damaged)
    }
    fn read_state(&self) -> Result<PolicyState> {
        let present = |name| match std::fs::symlink_metadata(self.directory.join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(policy_refusal()),
        };
        let read = |name| {
            read_private(&self.directory.join(name), ErrorLayer::Policy)
                .map_err(|_| policy_refusal())
        };
        let (signers, signer, verifier) = (
            present(ALLOWED_SIGNERS)?,
            present(SIGNER_RECORD)?,
            present(VERIFIER_RECORD)?,
        );
        if present(CERTIFIED_RECORD)? {
            if signers || signer || verifier {
                return Err(policy_refusal());
            }
            return CertifiedRecord::decode(&read(CERTIFIED_RECORD)?)
                .map(PolicyState::Certified)
                .map_err(|_| policy_refusal());
        }
        match (signers, signer, verifier) {
            (false, false, false) => Ok(PolicyState::Absent),
            (true, false, false) => Ok(PolicyState::Incomplete),
            (true, true, false) => {
                let allowed_signers = read(ALLOWED_SIGNERS)?;
                let enrollment: Enrollment = decode(&read(SIGNER_RECORD)?, ErrorLayer::Policy)
                    .map_err(|_| policy_refusal())?;
                if enrollment.allowed_signers_digest() != digest(&allowed_signers) {
                    return Err(policy_refusal());
                }
                Ok(PolicyState::Configured(IdentitySnapshot {
                    allowed_signers,
                    enrollment,
                }))
            }
            (true, false, true) => {
                let allowed_signers = read(ALLOWED_SIGNERS)?;
                let enrollment = PublicEnrollment::decode(&read(VERIFIER_RECORD)?)
                    .map_err(|_| policy_refusal())?;
                if enrollment.allowed_signers() != allowed_signers {
                    return Err(policy_refusal());
                }
                Ok(PolicyState::Verifier(VerifierSnapshot {
                    allowed_signers,
                    enrollment,
                }))
            }
            (false, true, _) | (false, false, true) | (true, true, true) => Err(policy_refusal()),
        }
    }
    fn locked_state(&self) -> Result<PolicyState> {
        crate::session::check_private(&self.directory, true, ErrorLayer::Policy)
            .map_err(|_| policy_refusal())?;
        let _lock =
            crate::session::lock_file_shared(&self.directory.join("lock"), ErrorLayer::Policy)?;
        Ok(self.observe())
    }
    /// The receiver's facts from a signer or verifier policy. A certified policy
    /// states none by itself; see [`Self::resolve_receiver`].
    #[implements("FR-005-AC-3")]
    pub fn receiver(&self) -> Result<ReceiverEnrollment> {
        match self.locked_state()? {
            PolicyState::Configured(snapshot) => ReceiverEnrollment::of_signer(&snapshot),
            PolicyState::Verifier(snapshot) => ReceiverEnrollment::from_public(
                &snapshot.enrollment,
                snapshot.allowed_signers.clone(),
            ),
            PolicyState::Absent | PolicyState::Incomplete | PolicyState::Certified(_) => {
                Err(policy_refusal())
            }
            PolicyState::Damaged(error) => Err(error),
        }
    }
    /// The receiver's facts for one purpose at this instant, from any policy
    /// form. The certificates of a certified policy are resolved again.
    #[implements("FR-014-AC-6", "FR-025-AC-7")]
    pub fn resolve_receiver(
        &self,
        purpose: PurposeKind,
        clock: &dyn ReceiverClock,
        tool: &OpenSsh,
    ) -> Result<ReceiverEnrollment> {
        if !matches!(self.locked_state()?, PolicyState::Certified(_)) {
            return self.receiver();
        }
        let now = clock.now().map_err(|error| error.at(ErrorLayer::Policy))?;
        let (bytes, file) =
            Watched::read(&self.directory.join(CERTIFIED_RECORD)).map_err(|_| policy_refusal())?;
        let record = CertifiedRecord::decode(&bytes).map_err(|_| policy_refusal())?;
        Ok(record.resolve(file, purpose, now, tool)?)
    }
}
impl IdentityPolicy for LocalPolicy {
    /// The signer policy; a verifier policy authorizes no signing.
    #[implements("FR-005-AC-3", "FR-007-AC-9")]
    fn snapshot(&self) -> Result<IdentitySnapshot> {
        match self.locked_state()? {
            PolicyState::Configured(snapshot) => Ok(snapshot),
            PolicyState::Absent
            | PolicyState::Incomplete
            | PolicyState::Verifier(_)
            | PolicyState::Certified(_) => Err(policy_refusal()),
            PolicyState::Damaged(error) => Err(error),
        }
    }
}
