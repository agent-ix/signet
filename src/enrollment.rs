// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Enrollment plans and the records an enrollment publishes.
use std::path::PathBuf;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::authenticator::AuthenticatorClass;
use crate::identity::{canonical_line, matches_signer_line};
use crate::keys::{self, CompanionRule, KeyChoice, KeyList, KeyRole, KeyType, Keyed, SignerMode};
use crate::statement::{decode, digest, is_fingerprint, validate_atom, SignerKey};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Version of the enrollment records.
pub const ENROLLMENT_VERSION: u32 = 2;
/// Longest allowed-signers line of one key, in bytes.
const MAX_LINE: usize = 16_384;

/// What an operator asks one key of a new enrollment to be.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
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
                if request.key_type == Some(KeyType::Ecdsa)
                    && request.mode != SignerMode::LinuxFingerprint
                {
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
    /// Whether the primary key is still to be recorded, given the keys that are.
    #[implements("FR-007-AC-29")]
    pub fn awaits_primary(&self, recorded: &[PublicKey]) -> bool {
        let primary = self.keys.primary().role();
        !recorded.iter().any(|key| key.role == primary)
    }
    /// What an operator is told before this plan is enrolled: each key's type
    /// and tier, and the limits of a platform P-256 primary.
    #[implements("FR-005-AC-17", "FR-018-AC-2")]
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
                lines.push("The declared class proves neither hardware identity nor the verification method.".into());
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

/// Whether `line` is either exact canonical namespace list for this principal
/// and key, with no other option or comment.
#[implements("FR-015-AC-6", "FR-014-AC-2")]
fn is_canonical_line(principal: &str, key_type: KeyType, line: &str) -> bool {
    let mut fields = line.rsplitn(3, ' ');
    let (Some(key), Some(type_name)) = (fields.next(), fields.next()) else {
        return false;
    };
    line.len() <= MAX_LINE
        && key_type.public_names().contains(&type_name)
        && is_canonical_base64(key)
        && matches_signer_line(&canonical_line(principal, type_name, key), line)
}
/// Whether `text` is padded base64 that decoding and encoding again leaves
/// unchanged.
fn is_canonical_base64(text: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let padding = text.len() - text.trim_end_matches('=').len();
    if text.is_empty() || text.len() & 3 != 0 || padding > 2 {
        return false;
    }
    let mut last = 0;
    for byte in text.trim_end_matches('=').bytes() {
        match ALPHABET.iter().position(|&digit| digit == byte) {
            Some(value) => last = value,
            None => return false,
        }
    }
    // The bits the padding discards are zero.
    let unused = match padding {
        0 => 0,
        1 => 0b11,
        _ => 0b1111,
    };
    last & unused == 0
}

/// The route an operator chose for a new enrollment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnrollmentRoute {
    /// Signer mode of the primary key.
    pub mode: SignerMode,
    /// Declared class of the primary; the mode's own when absent.
    pub class: Option<AuthenticatorClass>,
    /// Key type of the primary; the table's default when absent.
    pub key_type: Option<KeyType>,
    /// Add a software post-quantum companion key.
    pub companion: bool,
}
impl EnrollmentRoute {
    /// A route of `mode` with every default and no companion.
    pub const fn new(mode: SignerMode) -> Self {
        Self {
            mode,
            class: None,
            key_type: None,
            companion: false,
        }
    }
    /// The primary's declared class.
    pub fn declared_class(self) -> AuthenticatorClass {
        self.class.unwrap_or_else(|| keys::default_class(self.mode))
    }
    /// Whether this primary may, must or must not have a companion.
    pub fn companion_rule(self) -> CompanionRule {
        CompanionRule::for_primary(Some(self.mode), self.declared_class())
    }
    /// The primary key types generation offers on this route, the default
    /// first.
    #[implements("FR-006-AC-11", "FR-015-AC-1")]
    pub fn key_types(self) -> Vec<KeyType> {
        keys::primary_key_types(self.mode, self.declared_class())
            .iter()
            .copied()
            .filter(|&key_type| {
                key_type != KeyType::Ecdsa || self.mode == SignerMode::LinuxFingerprint
            })
            .collect()
    }
    /// The admitted plan of this route for `principal`, companion first.
    #[implements("FR-015-AC-1", "FR-015-AC-2", "FR-012-AC-2")]
    pub fn plan(self, principal: &str) -> Result<EnrollmentPlan> {
        let mut primary = KeyRequest::primary(self.mode);
        primary.declared_class = self.declared_class();
        primary.key_type = self.key_type;
        let companion = self.companion.then(|| KeyRequest {
            role: KeyRole::Companion,
            ..KeyRequest::primary(SignerMode::Software)
        });
        EnrollmentPlan::admit(principal, companion.into_iter().chain([primary]))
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
        if !is_fingerprint(&key.fingerprint)
            || fingerprints.contains(&&key.fingerprint)
            || !is_canonical_line(principal, key.key_type, &key.allowed_signers_line)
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
