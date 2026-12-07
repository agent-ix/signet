// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Enrollment plans and the records an enrollment publishes.
use std::path::PathBuf;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::authenticator::AuthenticatorClass;
use crate::keys::{self, CompanionRule, KeyChoice, KeyList, KeyRole, KeyType, Keyed, SignerMode};
use crate::statement::{decode, digest, is_fingerprint, validate_atom, SignerKey};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Version of the enrollment records.
pub const ENROLLMENT_VERSION: u32 = 2;
/// Longest allowed-signers line of one key, in bytes.
const MAX_LINE: usize = 16_384;

/// What an operator asks one key of a new enrollment to be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyRequest {
    /// Part the key plays.
    pub role: KeyRole,
    /// Signer mode of the key.
    pub mode: SignerMode,
    /// The operator's declaration about the key.
    pub declared_class: AuthenticatorClass,
    /// Key type, or the table's default.
    pub key_type: Option<KeyType>,
}
impl KeyRequest {
    /// A primary key of `mode` with the default class and key type.
    pub const fn primary(mode: SignerMode) -> Self {
        Self {
            role: KeyRole::Primary,
            mode,
            declared_class: keys::default_class(mode),
            key_type: None,
        }
    }
}

/// An admitted new enrollment: its principal and ordered keys. Only
/// [`EnrollmentPlan::admit`] builds one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentPlan {
    principal: String,
    keys: KeyList<KeyChoice>,
}
impl EnrollmentPlan {
    /// Admit every key by the mode table and the list by its order and companion
    /// rules, before any session exists.
    #[implements("FR-015-AC-1", "FR-015-AC-2")]
    pub fn admit(principal: &str, requests: impl IntoIterator<Item = KeyRequest>) -> Result<Self> {
        let refused =
            |message: String| Error::new(ErrorCode::Invalid, ErrorLayer::Request, message);
        validate_atom(principal)?;
        let choices = requests
            .into_iter()
            .map(|request| {
                // `ecdsa` is the existing agent key of a published enrollment;
                // nothing generates it.
                if request.key_type == Some(KeyType::Ecdsa) {
                    return Err(refused("generation does not offer ecdsa".into()));
                }
                keys::admit(
                    request.mode,
                    request.declared_class,
                    request.role,
                    request.key_type,
                )
                .map_err(|defect| refused(defect.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            principal: principal.to_owned(),
            keys: KeyList::new(choices).map_err(|defect| refused(defect.to_string()))?,
        })
    }
    /// The principal every key signs for.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// The planned keys in signing order.
    pub const fn keys(&self) -> &KeyList<KeyChoice> {
        &self.keys
    }
    /// What an operator is told before this plan is enrolled: each key's type
    /// and tier, and the limits of a platform P-256 primary.
    #[implements("FR-005-AC-17")]
    pub fn statement(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for choice in self.keys.iter() {
            let role = match choice.role() {
                KeyRole::Primary => "primary",
                KeyRole::Companion => "companion",
            };
            let tier = choice.key_type().tier().as_str();
            lines.push(format!(
                "{role} key: mode {}, declared {}, key type {}, tier {tier}",
                choice.mode().as_str(),
                choice.declared_class().as_str(),
                choice.key_type().keygen_name(),
            ));
            let platform = choice.role() == KeyRole::Primary
                && CompanionRule::for_primary(Some(choice.mode()), choice.declared_class())
                    == CompanionRule::Required;
            if platform {
                lines.push(format!(
                    "this primary key is tier {tier}: it needs a companion key. Alone it is \
                     incomplete, and a verifier policy may also require a signature stronger \
                     than 256 bits"
                ));
            }
        }
        lines
    }
}

/// The public facts of one enrolled key. Mode and class are the approver's
/// declaration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    /// Part the key plays.
    pub role: KeyRole,
    /// Declared signer route.
    pub mode: SignerMode,
    /// Key type of the key.
    pub key_type: KeyType,
    /// Declared authenticator class.
    pub declared_class: AuthenticatorClass,
    /// Canonical OpenSSH SHA256 fingerprint.
    pub fingerprint: String,
    /// Exactly the allowed-signers line of this key, without its line end.
    pub allowed_signers_line: String,
}
impl Keyed for PublicKey {
    fn role(&self) -> KeyRole {
        self.role
    }
    fn companion_rule(&self) -> CompanionRule {
        CompanionRule::for_primary(Some(self.mode), self.declared_class)
    }
}

/// One key of a signer's private enrollment: its public facts and the local
/// references used to sign with it, which are never exported.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledKey {
    /// Public facts.
    pub public: PublicKey,
    /// Local key file or native handle; never read for a native handle.
    pub handle: PathBuf,
    /// Local public key file.
    pub public_key: PathBuf,
    /// Exact native identity reference, present exactly for macos_native.
    pub native_identity: Option<String>,
    /// Observed: the key file does not open without a passphrase.
    pub passphrase_protected: bool,
}
impl Keyed for EnrolledKey {
    fn role(&self) -> KeyRole {
        self.public.role
    }
    fn companion_rule(&self) -> CompanionRule {
        self.public.companion_rule()
    }
}

/// The rules every enrolled key obeys, in either record.
#[implements("FR-015-AC-1", "FR-015-AC-2")]
fn check_keys<'a>(principal: &str, keys: impl Iterator<Item = &'a PublicKey>) -> Result<()> {
    let refused = |message: String| Error::new(ErrorCode::Invalid, ErrorLayer::Policy, message);
    validate_atom(principal).map_err(|error| error.at(ErrorLayer::Policy))?;
    let mut fingerprints = Vec::new();
    for key in keys {
        keys::admit(key.mode, key.declared_class, key.role, Some(key.key_type))
            .map_err(|defect| refused(defect.to_string()))?;
        let line = &key.allowed_signers_line;
        if !is_fingerprint(&key.fingerprint)
            || fingerprints.contains(&&key.fingerprint)
            || line.len() > MAX_LINE
            || !line
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b) || b == b'\t')
            || line.split_once(' ').map(|(name, _)| name) != Some(principal)
        {
            return Err(refused(
                "enrolled fingerprint or signer line refused".into(),
            ));
        }
        fingerprints.push(&key.fingerprint);
    }
    Ok(())
}
fn signer(key: &PublicKey) -> SignerKey {
    SignerKey {
        role: key.role,
        key_type: key.key_type,
        fingerprint: key.fingerprint.clone(),
    }
}
/// The exact allowed-signers bytes: one line per key in key order.
fn lines<'a>(keys: impl Iterator<Item = &'a PublicKey>) -> Vec<u8> {
    keys.flat_map(|key| {
        key.allowed_signers_line
            .bytes()
            .chain(std::iter::once(b'\n'))
    })
    .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentFields {
    version: u32,
    principal: String,
    keys: Vec<EnrolledKey>,
    allowed_signers_digest: String,
}
/// The signer policy's record: one principal and its ordered keys, bound to the
/// exact allowed-signers bytes beside it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "EnrollmentFields")]
pub struct Enrollment {
    version: u32,
    principal: String,
    keys: KeyList<EnrolledKey>,
    allowed_signers_digest: String,
}
impl TryFrom<EnrollmentFields> for Enrollment {
    type Error = Error;
    fn try_from(fields: EnrollmentFields) -> Result<Self> {
        let refused = |message| Error::new(ErrorCode::Invalid, ErrorLayer::Policy, message);
        if fields.version != ENROLLMENT_VERSION {
            return Err(refused("unsupported enrollment version"));
        }
        let enrollment = Self::new(&fields.principal, fields.keys)?;
        if enrollment.allowed_signers_digest != fields.allowed_signers_digest {
            return Err(refused("enrollment is not bound to its signer lines"));
        }
        Ok(enrollment)
    }
}
impl Enrollment {
    /// Check the keys and bind the record to their allowed-signers bytes.
    #[implements("FR-015-AC-1", "FR-015-AC-6", "FR-005-AC-3")]
    pub fn new(principal: &str, keys: Vec<EnrolledKey>) -> Result<Self> {
        let refused = |message: String| Error::new(ErrorCode::Invalid, ErrorLayer::Policy, message);
        check_keys(principal, keys.iter().map(|key| &key.public))?;
        for key in &keys {
            let native = key.public.mode == SignerMode::MacosNative;
            if !key.handle.is_absolute()
                || !key.public_key.is_absolute()
                || key.native_identity.is_some() != native
                || (key.public.role == KeyRole::Companion && !key.passphrase_protected)
            {
                return Err(refused("enrolled key references refused".into()));
            }
            if let Some(reference) = &key.native_identity {
                validate_atom(reference).map_err(|error| error.at(ErrorLayer::Policy))?;
            }
        }
        let keys = KeyList::new(keys).map_err(|defect| refused(defect.to_string()))?;
        let allowed_signers_digest = digest(&lines(keys.iter().map(|key| &key.public)));
        Ok(Self {
            version: ENROLLMENT_VERSION,
            principal: principal.to_owned(),
            keys,
            allowed_signers_digest,
        })
    }
    /// The enrolled principal.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// The keys in signing order.
    pub const fn keys(&self) -> &KeyList<EnrolledKey> {
        &self.keys
    }
    /// The key whose mode is the enrolled route.
    pub const fn primary(&self) -> &EnrolledKey {
        self.keys.primary()
    }
    /// Digest of [`Enrollment::allowed_signers`].
    pub fn allowed_signers_digest(&self) -> &str {
        &self.allowed_signers_digest
    }
    /// The exact allowed-signers bytes this record accompanies.
    pub fn allowed_signers(&self) -> Vec<u8> {
        lines(self.keys.iter().map(|key| &key.public))
    }
    /// The signers a statement for this enrollment names.
    #[implements("FR-015-AC-7")]
    pub fn signers(&self) -> Vec<SignerKey> {
        self.keys.iter().map(|key| signer(&key.public)).collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicEnrollmentFields {
    version: u32,
    principal: String,
    keys: Vec<PublicKey>,
}
/// What an approver hands to requesters and receivers: public facts only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "PublicEnrollmentFields")]
pub struct PublicEnrollment {
    version: u32,
    principal: String,
    keys: KeyList<PublicKey>,
}
impl TryFrom<PublicEnrollmentFields> for PublicEnrollment {
    type Error = Error;
    fn try_from(fields: PublicEnrollmentFields) -> Result<Self> {
        if fields.version != ENROLLMENT_VERSION {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Policy,
                "unsupported public enrollment version",
            ));
        }
        Self::new(&fields.principal, fields.keys)
    }
}
impl PublicEnrollment {
    /// Check the keys by the same rules as [`Enrollment`].
    #[implements("FR-015-AC-1", "FR-015-AC-2")]
    pub fn new(principal: &str, keys: Vec<PublicKey>) -> Result<Self> {
        check_keys(principal, keys.iter())?;
        Ok(Self {
            version: ENROLLMENT_VERSION,
            principal: principal.to_owned(),
            keys: KeyList::new(keys).map_err(|defect| {
                Error::new(ErrorCode::Invalid, ErrorLayer::Policy, defect.to_string())
            })?,
        })
    }
    /// Decode bounded strict JSON.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from(decode::<PublicEnrollmentFields>(bytes, ErrorLayer::Policy)?)
    }
    /// The enrolled principal.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// The keys in signing order.
    pub const fn keys(&self) -> &KeyList<PublicKey> {
        &self.keys
    }
    /// The exact allowed-signers bytes of these keys.
    pub fn allowed_signers(&self) -> Vec<u8> {
        lines(self.keys.iter())
    }
    /// The signers a statement for this enrollment names.
    #[implements("FR-015-AC-7")]
    pub fn signers(&self) -> Vec<SignerKey> {
        self.keys.iter().map(signer).collect()
    }
}
