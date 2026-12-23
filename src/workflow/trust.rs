// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Public enrollment hand-over. An approver writes the public form of its
//! signer policy; a receiver confirms that file against facts it obtained
//! elsewhere and makes its own verifier policy from it. The file carries no
//! authority of its own.
use std::io::Write;
use std::path::Path;

use ix_trace_rs::implements;
use serde::Serialize;

use super::{require_home, FreshOutput};
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::{PublicEnrollment, PublicKey};
use crate::identity::{IdentityPolicy, LocalPolicy, PolicyState};
use crate::keys::{required_flags, KeyRole, KeyType, SignerMode, Tier};
use crate::openssh::OpenSsh;
use crate::session::{private_dir, read_bounded, HomeOperation};
use crate::statement::digest;
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// The public facts of a policy's signer, from either policy form. A requester
/// names the signers of a statement from it.
#[implements("FR-007-AC-11", "FR-014-AC-1")]
pub fn signer_enrollment(policy: &LocalPolicy) -> Result<PublicEnrollment> {
    match policy.observe() {
        PolicyState::Verifier(snapshot) => Ok(snapshot.enrollment),
        PolicyState::Certified(record) => Ok(record.keys().enrollment().clone()),
        PolicyState::Damaged(error) => Err(error),
        PolicyState::Absent | PolicyState::Incomplete | PolicyState::Configured(_) => {
            public_form(policy)
        }
    }
}
fn public_form(policy: &LocalPolicy) -> Result<PublicEnrollment> {
    let enrollment = policy.snapshot()?.enrollment;
    PublicEnrollment::new(
        enrollment.principal(),
        enrollment
            .keys()
            .iter()
            .map(|key| key.public.clone())
            .collect(),
    )
}

/// Write the public form of a configured signer policy to a fresh file. It
/// holds no local path, and two exports of one policy are the same bytes.
#[implements("FR-014-AC-1", "FR-006-AC-9", "FR-013-AC-6")]
pub fn export_trust(policy: &LocalPolicy, output: &Path) -> Result<PublicEnrollment> {
    require_home(policy, HomeOperation::TrustExport)?;
    let public = public_form(policy)?;
    FreshOutput::reserve(output)?.write(&public)?;
    Ok(public)
}

/// What the receiver expects, obtained from somewhere other than the file.
#[derive(Clone, Copy, Debug)]
pub struct Expectation<'a> {
    /// Fingerprint of the primary key.
    pub fingerprint: &'a str,
    /// Signer mode of the primary key.
    pub mode: SignerMode,
    /// Declared authenticator class of the primary key.
    pub declared_class: AuthenticatorClass,
    /// Fingerprint of the companion key, exactly when one is expected.
    pub companion_fingerprint: Option<&'a str>,
}

/// One key the receiver is about to trust.
#[derive(Clone, Debug, Serialize)]
pub struct TrustedKey {
    /// Part the key plays.
    pub role: KeyRole,
    /// Fingerprint, observed from the key by the receiver's tool.
    pub fingerprint: String,
    /// Declared signer route.
    pub mode: SignerMode,
    /// Key type, observed from the key by the receiver's tool.
    pub key_type: KeyType,
    /// Declared authenticator class.
    pub declared_class: AuthenticatorClass,
    /// Strength tier of the key type.
    pub tier: Tier,
    /// What a signature in this mode is required to show, and what it does not.
    pub promise: String,
}
impl TrustedKey {
    #[implements("FR-014-AC-5")]
    pub(super) fn of(key: &PublicKey) -> Self {
        Self {
            role: key.role,
            fingerprint: key.fingerprint.clone(),
            mode: key.mode,
            key_type: key.key_type,
            declared_class: key.declared_class,
            tier: key.key_type.tier(),
            promise: promise(key.role, key.mode),
        }
    }
}
/// What an import trusts, and whether it was written.
#[derive(Clone, Debug, Serialize)]
pub struct TrustPreview {
    /// The principal the keys sign for.
    pub principal: String,
    /// The keys in signing order.
    pub keys: Vec<TrustedKey>,
    /// SHA-256 of the file's bytes. Confirming an import names it.
    pub digest: String,
    /// Whether the verifier policy now holds them.
    pub imported: bool,
}

/// What a mode requires of a signature, and what no signature establishes.
#[implements("FR-014-AC-5", "FR-018-AC-12")]
fn promise(role: KeyRole, mode: SignerMode) -> String {
    if mode == SignerMode::LinuxFingerprint {
        return "A Linux fingerprint check is local. The signature proves possession only. It cannot prove a scan, the TPM, user presence or verification.".into();
    }
    let flags = required_flags(role, mode);
    let required = match (flags.user_present, flags.user_verified) {
        (true, true) => "user presence and verification. The signature does not identify the method (PIN, fingerprint or face)",
        (true, false) => "user presence (a touch); not user verification",
        (false, true) => "user verification (PIN or biometric); not a touch",
        (false, false) => "no user presence and no user verification",
    };
    format!(
        "requires {required}. Mode and class are the approver's declaration: nothing attests \
         the hardware, who acted or what was displayed"
    )
}

/// A file and policy directory that passed every check of an import.
struct Checked {
    public: PublicEnrollment,
    keys: Vec<TrustedKey>,
    digest: String,
}
impl Checked {
    fn preview(self, imported: bool) -> TrustPreview {
        TrustPreview {
            principal: self.public.principal().to_owned(),
            keys: self.keys,
            digest: self.digest,
            imported,
        }
    }
}

pub(super) fn mismatch(message: &'static str) -> Error {
    Error::new(ErrorCode::Identity, ErrorLayer::Identity, message)
}

/// Every expected fact equals the file's key of that role, and no key or
/// expectation is left over.
#[implements("FR-014-AC-2", "FR-015-AC-6")]
fn expected(public: &PublicEnrollment, expectation: &Expectation<'_>) -> Result<()> {
    let primary = public.keys().primary();
    if primary.fingerprint != expectation.fingerprint
        || primary.mode != expectation.mode
        || primary.declared_class != expectation.declared_class
    {
        return Err(mismatch(
            "the primary key differs from the expected fingerprint, mode or class",
        ));
    }
    match (public.keys().companion(), expectation.companion_fingerprint) {
        (None, None) => Ok(()),
        (Some(companion), Some(fingerprint))
            if companion.fingerprint == fingerprint
                && companion.mode == SignerMode::Software
                && companion.declared_class == AuthenticatorClass::Software =>
        {
            Ok(())
        }
        (Some(_), Some(_)) => Err(mismatch(
            "the companion key differs from the expected fingerprint",
        )),
        (Some(_), None) => Err(mismatch("no fingerprint is expected for the companion key")),
        (None, Some(_)) => Err(mismatch("there is no companion key to expect")),
    }
}

/// The receiver's own tool reads the stated type and fingerprint from the key
/// bytes of the line. The temporary file is outside the policy and the home.
#[implements("FR-014-AC-2")]
fn observed(tool: &OpenSsh, key: &PublicKey) -> Result<()> {
    let storage = Error::io_at(ErrorLayer::Identity);
    let mut fields = key.allowed_signers_line.rsplit(' ');
    let (Some(blob), Some(type_name)) = (fields.next(), fields.next()) else {
        return Err(mismatch("the signer line holds no key"));
    };
    let mut file = tempfile::NamedTempFile::new().map_err(&storage)?;
    writeln!(file, "{type_name} {blob}").map_err(&storage)?;
    file.flush().map_err(&storage)?;
    let (key_type, fingerprint) = tool.observe_public_key(file.path())?;
    if *key_type.get() != key.key_type || *fingerprint.get() != key.fingerprint {
        return Err(mismatch(
            "the key does not have the stated type and fingerprint",
        ));
    }
    Ok(())
}

/// Run every check of an import. Writes nothing in the policy directory.
/// `previewed` is the digest the receiver confirmed: any other bytes refuse.
#[implements("FR-014-AC-2", "FR-014-AC-4", "FR-014-AC-5", "FR-012-AC-4")]
fn check(
    policy: &LocalPolicy,
    tool: &OpenSsh,
    file: &Path,
    expectation: &Expectation<'_>,
    previewed: Option<&str>,
) -> Result<Checked> {
    require_home(policy, HomeOperation::TrustImport)?;
    let bytes = read_bounded(file, ErrorLayer::Request)?;
    let digest = digest(&bytes);
    if previewed.is_some_and(|previewed| previewed != digest) {
        return Err(mismatch(
            "the file is not the one previewed; preview it again",
        ));
    }
    let public = PublicEnrollment::decode(&bytes).map_err(|error| error.at(ErrorLayer::Request))?;
    expected(&public, expectation)?;
    let keys = public
        .keys()
        .iter()
        .map(|key| {
            observed(tool, key)?;
            Ok(TrustedKey::of(key))
        })
        .collect::<Result<Vec<_>>>()?;
    policy.trusted_files(&public, false)?;
    Ok(Checked {
        public,
        keys,
        digest,
    })
}

/// What an import of `file` would trust, after every check; writes nothing.
#[implements("FR-014-AC-5")]
pub fn preview_trust(
    policy: &LocalPolicy,
    tool: &OpenSsh,
    file: &Path,
    expectation: &Expectation<'_>,
) -> Result<TrustPreview> {
    Ok(check(policy, tool, file, expectation, None)?.preview(false))
}

/// Make the verifier policy of a confirmed public enrollment. `previewed` is
/// [`TrustPreview::digest`] of what the receiver confirmed, so only those bytes
/// are written. Repeating it writes only what is missing; different content is
/// never overwritten.
#[implements("FR-014-AC-2", "FR-014-AC-4", "FR-004-AC-17")]
pub fn import_trust(
    policy: &LocalPolicy,
    tool: &OpenSsh,
    file: &Path,
    expectation: &Expectation<'_>,
    previewed: &str,
) -> Result<TrustPreview> {
    let checked = check(policy, tool, file, expectation, Some(previewed))?;
    private_dir(policy.directory(), ErrorLayer::Policy)?;
    {
        let _lock = policy.exclusive()?;
        // The state read again under the lock that the writes happen under.
        require_home(policy, HomeOperation::TrustImport)?;
        policy.trusted_files(&checked.public, true)?;
    }
    Ok(checked.preview(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;

    #[test]
    #[trace("FR-014-AC-5", "FR-018-AC-12", "FR-018-AC-15")]
    fn verified_presence_never_identifies_the_gesture_or_attests_the_device() {
        let verified = promise(KeyRole::Primary, SignerMode::YubikeyUv);
        assert!(verified.contains("requires user presence and verification"));
        assert!(verified.contains("does not identify the method (PIN, fingerprint or face)"));
        assert!(verified.contains("nothing attests the hardware, who acted or what was displayed"));

        let legacy = promise(KeyRole::Primary, SignerMode::YubikeyTouch);
        assert!(legacy.contains("not user verification"));
        assert!(!legacy.contains("requires user presence and verification"));
    }
}
