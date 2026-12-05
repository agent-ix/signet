// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Local identity snapshots; declarations never become hardware evidence.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::openssh::{AuthenticatorClass, OpenSsh, SignerMode};
use crate::session::{atomic_write, private_dir, read_bounded, read_private};
use crate::statement::{decode, digest, is_fingerprint, validate_atom, validate_text};
use crate::{Error, ErrorCode, Result};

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
        validate_atom(&self.principal)?;
        if self.version != 1
            || !is_fingerprint(&self.fingerprint)
            || self.declared_class != self.mode.declared_class()
            || !self.handle.is_absolute()
            || !self.public_key.is_absolute()
        {
            return Err(Error::new(
                ErrorCode::Identity,
                "enrollment version, class or exact paths invalid",
            ));
        }
        if self.mode == SignerMode::MacosNative {
            let reference = self.native_identity.as_deref().ok_or_else(|| {
                Error::new(
                    ErrorCode::Identity,
                    "native enrollment needs an exact identity reference",
                )
            })?;
            validate_atom(reference)?;
        }
        if std::fs::symlink_metadata(&self.handle)?
            .file_type()
            .is_symlink()
            || std::fs::symlink_metadata(&self.public_key)?
                .file_type()
                .is_symlink()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                "identity reference must not be a symlink",
            ));
        }
        if tool.fingerprint(&self.public_key)? != self.fingerprint {
            return Err(Error::new(
                ErrorCode::Identity,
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
    /// Create a complete snapshot for one explicitly selected public identity.
    #[implements("FR-005-AC-2", "FR-005-AC-3")]
    pub fn enroll(&self, tool: &OpenSsh, mut enrollment: Enrollment) -> Result<Enrollment> {
        private_dir(&self.directory)?;
        let _lock = crate::session::lock_file(&self.directory.join("lock"))?;
        if self.directory.join("enrollment.json").exists()
            || self.directory.join("allowed-signers").exists()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                "policy exists; select a new policy directory to enroll another identity",
            ));
        }
        enrollment.validate(tool)?;
        let public = String::from_utf8(read_bounded(&enrollment.public_key)?)
            .map_err(|_| Error::new(ErrorCode::Identity, "public identity is not text"))?;
        let public = public.trim_end_matches(['\r', '\n']);
        if public.contains(['\r', '\n']) || public.len() > 16384 || !public.is_ascii() {
            return Err(Error::new(
                ErrorCode::Identity,
                "public identity must contain one ASCII OpenSSH record",
            ));
        }
        let namespaces = "git,signet.ea-approval.v1,signet.manual-attestation.v1,signet.relay-instruction.v1,signet.cli-approval.v1";
        let allowed = format!(
            "{} namespaces=\"{namespaces}\" {public}\n",
            enrollment.principal
        )
        .into_bytes();
        enrollment.allowed_signers_digest = digest(&allowed);
        atomic_write(&self.directory.join("allowed-signers"), &allowed)?;
        atomic_write(
            &self.directory.join("enrollment.json"),
            &serde_json::to_vec_pretty(&enrollment)?,
        )?;
        Ok(enrollment)
    }
}
impl IdentityPolicy for LocalPolicy {
    #[implements("FR-005-AC-3")]
    fn snapshot(&self) -> Result<IdentitySnapshot> {
        let _lock = crate::session::lock_file(&self.directory.join("lock"))?;
        let allowed_signers = read_private(&self.directory.join("allowed-signers"))?;
        let enrollment: Enrollment =
            decode(&read_private(&self.directory.join("enrollment.json"))?)?;
        validate_atom(&enrollment.principal)?;
        validate_text(&enrollment.allowed_signers_digest)?;
        if enrollment.version != 1
            || !is_fingerprint(&enrollment.fingerprint)
            || enrollment.allowed_signers_digest != digest(&allowed_signers)
            || enrollment.declared_class != enrollment.mode.declared_class()
        {
            return Err(Error::new(
                ErrorCode::Identity,
                "local trust metadata is not bound to allowed-signers",
            ));
        }
        Ok(IdentitySnapshot {
            allowed_signers,
            enrollment,
        })
    }
}
