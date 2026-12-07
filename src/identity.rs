// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Local identity snapshots; declarations never become hardware evidence.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::keys::SignerMode;
use crate::openssh::{AuthenticatorClass, OpenSsh};
use crate::session::{private_dir, read_bounded, read_private, PublicationIntent};
use crate::statement::{decode, digest, is_fingerprint, validate_atom, validate_text};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Private enrollment reference keyed by exact public fingerprint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    /// Version one.
    pub version: u32,
    /// Exact successful OpenSSH public fingerprint.
    pub fingerprint: String,
    /// One literal authorized principal.
    pub principal: String,
    /// Exact local key/handle reference; never read or exported.
    pub handle: PathBuf,
    /// Public identity file used for independent fingerprint checks.
    pub public_key: PathBuf,
    /// Exact native identity hash/reference, never a nonunique label.
    pub native_identity: Option<String>,
    /// Declared signer route.
    pub mode: SignerMode,
    /// Enrollment declaration only.
    pub declared_class: AuthenticatorClass,
    /// Exact allowed-signers bytes this metadata accompanies.
    pub allowed_signers_digest: String,
}
impl Enrollment {
    /// Check one actual key against its enrollment reference.
    #[implements("FR-005-AC-3", "FR-004-AC-3")]
    pub fn validate(&self, tool: &OpenSsh) -> Result<()> {
        validate_atom(&self.principal).map_err(|error| error.at(ErrorLayer::Identity))?;
        if self.version != 1
            || !is_fingerprint(&self.fingerprint)
            || self.declared_class != self.mode.declared_class()
            || !self.handle.is_absolute()
            || !self.public_key.is_absolute()
        {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "enrollment version, class or exact paths invalid",
            ));
        }
        if self.mode == SignerMode::MacosNative {
            let reference = self.native_identity.as_deref().ok_or_else(|| {
                Error::new(
                    ErrorCode::Identity,
                    ErrorLayer::Identity,
                    "native enrollment needs an exact identity reference",
                )
            })?;
            validate_atom(reference).map_err(|error| error.at(ErrorLayer::Identity))?;
        }
        let missing = || {
            Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "enrolled identity reference is absent or inaccessible",
            )
        };
        let handle = std::fs::symlink_metadata(&self.handle).map_err(|_| missing())?;
        let public = std::fs::symlink_metadata(&self.public_key).map_err(|_| missing())?;
        if handle.file_type().is_symlink()
            || !handle.is_file()
            || public.file_type().is_symlink()
            || !public.is_file()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Identity,
                "identity reference must not be a symlink",
            ));
        }
        if tool.fingerprint(&self.public_key)? != self.fingerprint {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "public identity differs from enrollment",
            ));
        }
        Ok(())
    }
}
/// Trusted local snapshot, independent of any request's claimed principal.
pub struct IdentitySnapshot {
    /// Exact OpenSSH allowed-signers bytes.
    pub allowed_signers: Vec<u8>,
    /// Digest-bound declaration and exact key references.
    pub enrollment: Enrollment,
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
        if std::fs::symlink_metadata(self.directory.join("enrollment.json")).is_ok()
            || std::fs::symlink_metadata(self.directory.join("allowed-signers")).is_ok()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Policy,
                "policy exists; select a new policy directory to enroll another identity",
            ));
        }
        let (allowed, _) = policy_bytes(tool, enrollment)?;
        Ok(PublicationIntent {
            directory: std::fs::canonicalize(&self.directory)
                .map_err(Error::io_at(ErrorLayer::Policy))?,
            allowed_signers_digest: digest(&allowed),
        })
    }
    #[implements("FR-004-AC-10", "FR-005-AC-3", "FR-005-AC-5")]
    pub(crate) fn publication(
        &self,
        tool: &OpenSsh,
        enrollment: &Enrollment,
        intent: &PublicationIntent,
        write_missing: bool,
    ) -> Result<Option<Enrollment>> {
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
        let (allowed, published) = policy_bytes(tool, enrollment)?;
        if digest(&allowed) != intent.allowed_signers_digest {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "publication identity differs from durable intent",
            ));
        }
        let metadata =
            serde_json::to_vec_pretty(&published).map_err(Error::json_at(ErrorLayer::Policy))?;
        let mut missing = Vec::new();
        for (name, expected) in [
            ("allowed-signers", allowed.as_slice()),
            ("enrollment.json", metadata.as_slice()),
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
        Ok((write_missing || missing.is_empty()).then_some(published))
    }
}
fn policy_bytes(tool: &OpenSsh, enrollment: &Enrollment) -> Result<(Vec<u8>, Enrollment)> {
    enrollment.validate(tool)?;
    let public = String::from_utf8(read_bounded(&enrollment.public_key, ErrorLayer::Identity)?)
        .map_err(|_| {
            Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "public identity is not text",
            )
        })?;
    let public = public.trim_end_matches(['\r', '\n']);
    if public.contains(['\r', '\n']) || public.len() > 16384 || !public.is_ascii() {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "public identity must contain one ASCII OpenSSH record",
        ));
    }
    let namespaces = "git,signet.ea-approval.v1,signet.manual-attestation.v1,signet.relay-instruction.v1,signet.cli-approval.v1";
    let allowed = format!(
        "{} namespaces=\"{namespaces}\" {public}\n",
        enrollment.principal
    )
    .into_bytes();
    let mut enrollment = enrollment.clone();
    enrollment.allowed_signers_digest = digest(&allowed);
    Ok((allowed, enrollment))
}
fn policy_refusal() -> Error {
    Error::new(
        ErrorCode::Identity,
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
        match std::fs::symlink_metadata(&self.directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(policy_refusal()),
            Ok(_) => crate::session::check_private(&self.directory, true, ErrorLayer::Policy)
                .map_err(|_| policy_refusal())?,
        }
        let mut absent = 0;
        for name in ["allowed-signers", "enrollment.json"] {
            match std::fs::symlink_metadata(self.directory.join(name)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => absent += 1,
                Err(_) => return Err(policy_refusal()),
                Ok(_) => {}
            }
        }
        if absent == 2 {
            return Ok(None);
        }
        self.read_snapshot().map(Some)
    }
    #[implements("FR-005-AC-3", "FR-007-AC-9")]
    fn read_snapshot(&self) -> Result<IdentitySnapshot> {
        let refusal = policy_refusal;
        let allowed_signers =
            read_private(&self.directory.join("allowed-signers"), ErrorLayer::Policy)
                .map_err(|_| refusal())?;
        let enrollment: Enrollment = decode(
            &read_private(&self.directory.join("enrollment.json"), ErrorLayer::Policy)
                .map_err(|_| refusal())?,
            ErrorLayer::Policy,
        )
        .map_err(|_| refusal())?;
        validate_atom(&enrollment.principal).map_err(|_| refusal())?;
        validate_text(&enrollment.allowed_signers_digest).map_err(|_| refusal())?;
        if enrollment.version != 1
            || !is_fingerprint(&enrollment.fingerprint)
            || enrollment.allowed_signers_digest != digest(&allowed_signers)
            || enrollment.declared_class != enrollment.mode.declared_class()
        {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "local trust metadata is not bound to allowed-signers",
            ));
        }
        Ok(IdentitySnapshot {
            allowed_signers,
            enrollment,
        })
    }
}
impl IdentityPolicy for LocalPolicy {
    #[implements("FR-005-AC-3", "FR-007-AC-9")]
    fn snapshot(&self) -> Result<IdentitySnapshot> {
        crate::session::check_private(&self.directory, true, ErrorLayer::Policy)
            .map_err(|_| policy_refusal())?;
        let _lock = crate::session::lock_file(&self.directory.join("lock"), ErrorLayer::Policy)?;
        self.read_snapshot()
    }
}
