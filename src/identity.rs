// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Local identity snapshots; declarations never become hardware evidence.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;

use crate::enrollment::{Enrollment, PublicEnrollment, PublicKey};
use crate::grading::EnrolledRole;
use crate::keys::{required_flags, KeyList, KeyRole, KeyType, SignerMode};
use crate::openssh::OpenSsh;
use crate::session::{private_dir, read_bounded, read_private, PublicationIntent};
use crate::statement::{decode, digest, validate_atom, NAMESPACES};
use crate::{Error, ErrorCode, ErrorLayer, Result};

const ALLOWED_SIGNERS: &str = "allowed-signers";
const SIGNER_RECORD: &str = "enrollment.json";
const VERIFIER_RECORD: &str = "trusted-signer.json";
/// The only public key record a native identity may hold.
const NATIVE_KEY_NAME: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

/// The allowed-signers line of one public key file, without its line end.
#[implements("FR-005-AC-3", "FR-015-AC-6")]
pub(crate) fn signer_line(principal: &str, public_key: &Path) -> Result<String> {
    let refused = |message| Error::new(ErrorCode::Identity, ErrorLayer::Identity, message);
    let public = String::from_utf8(read_bounded(public_key, ErrorLayer::Identity)?)
        .map_err(|_| refused("public identity is not text"))?;
    let public = public.trim_end_matches(['\r', '\n']);
    if public.contains(['\r', '\n']) || public.len() > 16384 || !public.is_ascii() {
        return Err(refused(
            "public identity must contain one ASCII OpenSSH record",
        ));
    }
    Ok(format!(
        "{principal} namespaces=\"{}\" {public}",
        NAMESPACES.join(",")
    ))
}

/// Check each enrolled key against the files it names.
#[implements("FR-005-AC-3", "FR-004-AC-3", "FR-015-AC-4")]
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
        let (key_type, fingerprint) = tool.observe_public_key(&key.public_key)?;
        if *key_type.get() != key.public.key_type
            || *fingerprint.get() != key.public.fingerprint
            || signer_line(enrollment.principal(), &key.public_key)?
                != key.public.allowed_signers_line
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
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Identity,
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
    /// Mismatched, malformed, symlinked, mixed or non-private content.
    Damaged(Error),
}
/// The receiver's trusted facts about one signer. Only a policy directory
/// yields one.
#[derive(Debug)]
pub struct ReceiverEnrollment {
    principal: String,
    roles: KeyList<EnrolledRole>,
    allowed_signers: Vec<u8>,
    primary_mode: SignerMode,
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
        })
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
}
/// Identity adapter seam for later trusted provider integrations.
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
    #[implements("FR-004-AC-10", "FR-005-AC-5")]
    pub(crate) fn prepare(
        &self,
        tool: &OpenSsh,
        enrollment: &Enrollment,
    ) -> Result<PublicationIntent> {
        private_dir(&self.directory, ErrorLayer::Policy)?;
        let _lock = crate::session::lock_file(&self.directory.join("lock"), ErrorLayer::Policy)?;
        if [SIGNER_RECORD, ALLOWED_SIGNERS, VERIFIER_RECORD]
            .iter()
            .any(|name| std::fs::symlink_metadata(self.directory.join(name)).is_ok())
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Policy,
                "policy exists; select a new policy directory to enroll another identity",
            ));
        }
        check_identity(enrollment, tool)?;
        Ok(PublicationIntent {
            directory: std::fs::canonicalize(&self.directory)
                .map_err(Error::io_at(ErrorLayer::Policy))?,
            allowed_signers_digest: enrollment.allowed_signers_digest().to_owned(),
        })
    }
    #[implements("FR-004-AC-10", "FR-005-AC-3", "FR-005-AC-5")]
    pub(crate) fn publication(
        &self,
        tool: &OpenSsh,
        enrollment: &Enrollment,
        intent: &PublicationIntent,
        write_missing: bool,
    ) -> Result<bool> {
        crate::session::check_private(&self.directory, true, ErrorLayer::Policy)?;
        if std::fs::canonicalize(&self.directory).map_err(Error::io_at(ErrorLayer::Policy))?
            != intent.directory
        {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "publication destination differs from durable intent",
            ));
        }
        let _lock = crate::session::lock_file(&self.directory.join("lock"), ErrorLayer::Policy)?;
        check_identity(enrollment, tool)?;
        let allowed = enrollment.allowed_signers();
        if enrollment.allowed_signers_digest() != intent.allowed_signers_digest {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "publication identity differs from durable intent",
            ));
        }
        let metadata =
            serde_json::to_vec_pretty(enrollment).map_err(Error::json_at(ErrorLayer::Policy))?;
        let mut missing = Vec::new();
        for (name, expected) in [
            (ALLOWED_SIGNERS, allowed.as_slice()),
            (SIGNER_RECORD, metadata.as_slice()),
        ] {
            let path = self.directory.join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(_) => {
                    if read_private(&path, ErrorLayer::Policy)? != expected {
                        return Err(Error::new(
                            ErrorCode::Artifact,
                            ErrorLayer::Policy,
                            "publication artifact differs; refusing overwrite",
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
            #[cfg(unix)]
            std::fs::File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(Error::io_at(ErrorLayer::Policy))?;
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
    /// Advisory metadata only: no directory creation, lock, tool or key access.
    /// Authorizing operations must still use IdentityPolicy::snapshot.
    #[cfg(feature = "cli")]
    #[implements("FR-007-AC-9")]
    pub(crate) fn inspect(&self) -> Result<Option<IdentitySnapshot>> {
        match self.observe() {
            PolicyState::Absent => Ok(None),
            PolicyState::Configured(snapshot) => Ok(Some(snapshot)),
            PolicyState::Incomplete | PolicyState::Verifier(_) => Err(policy_refusal()),
            PolicyState::Damaged(error) => Err(error),
        }
    }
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
        let _lock = crate::session::lock_file(&self.directory.join("lock"), ErrorLayer::Policy)?;
        Ok(self.observe())
    }
    /// The receiver's facts, from either policy form.
    #[implements("FR-005-AC-3")]
    pub fn receiver(&self) -> Result<ReceiverEnrollment> {
        match self.locked_state()? {
            PolicyState::Configured(snapshot) => ReceiverEnrollment::of_signer(&snapshot),
            PolicyState::Verifier(snapshot) => ReceiverEnrollment::new(
                snapshot.enrollment.principal(),
                snapshot.enrollment.keys().iter(),
                snapshot.allowed_signers.clone(),
            ),
            PolicyState::Absent | PolicyState::Incomplete => Err(policy_refusal()),
            PolicyState::Damaged(error) => Err(error),
        }
    }
}
impl IdentityPolicy for LocalPolicy {
    /// The signer policy; a verifier policy authorizes no signing.
    #[implements("FR-005-AC-3", "FR-007-AC-9")]
    fn snapshot(&self) -> Result<IdentitySnapshot> {
        match self.locked_state()? {
            PolicyState::Configured(snapshot) => Ok(snapshot),
            PolicyState::Absent | PolicyState::Incomplete | PolicyState::Verifier(_) => {
                Err(policy_refusal())
            }
            PolicyState::Damaged(error) => Err(error),
        }
    }
}
