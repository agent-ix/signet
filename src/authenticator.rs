// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared EA-compatible declared enrollment metadata, separate from private handles.
use std::collections::{BTreeMap, BTreeSet};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::keys::{CompanionRule, KeyList, KeyListDefect, KeyRole, KeyType, Keyed, Tier};

/// Declared class, kept separate from signature observations and qualification.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum AuthenticatorClass {
    /// Software key, no hardware claim.
    Software,
    /// Operator-declared YubiKey FIDO2.
    YubikeyFido2,
    /// Operator-declared native macOS Secure Enclave route.
    MacosSeBiometric,
    /// Declared Windows Hello TPM class; platform support remains unqualified.
    WindowsHelloTpm,
    /// Declared Linux fingerprint broker key, without attestation.
    LinuxTpm,
    /// Windows platform credential, with no claim about the gesture or TPM.
    WindowsPlatform,
}
impl AuthenticatorClass {
    /// The name the class has on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::YubikeyFido2 => "yubikey_fido2",
            Self::MacosSeBiometric => "macos_se_biometric",
            Self::WindowsHelloTpm => "windows_hello_tpm",
            Self::LinuxTpm => "linux_tpm",
            Self::WindowsPlatform => "windows_platform",
        }
    }
}

/// Canonical textual OpenSSH SHA256 fingerprint; shared with the statement model.
#[implements("FR-003-AC-2", "FR-003-AC-9", "FR-010-AC-4")]
pub fn is_ssh_sha256_fingerprint(text: &str) -> bool {
    text.strip_prefix("SHA256:").is_some_and(|v| {
        v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
            && v.as_bytes()
                .last()
                .is_some_and(|b| b"AEIMQUYcgkosw048".contains(b))
    })
}

/// Shared EA-readable declared-metadata protocol; a declaration, not attestation.
pub const AUTHENTICATOR_ENROLLMENT_PROTOCOL: &str =
    "engineering-assurance.authenticator-enrollment/v2";
/// Most keys one enrollment document lists.
const MAX_ENTRIES: usize = 4096;

/// One actual public key's enrollment declaration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorEnrollmentEntry {
    /// Allowed-signers principal of the key.
    pub principal: String,
    /// Part the key plays among its principal's keys.
    pub role: KeyRole,
    /// Enrolled key type.
    pub key_type: KeyType,
    /// Canonical OpenSSH SHA256 public-key fingerprint.
    pub key_fingerprint: String,
    /// Enrollment author's claim, never per-signature evidence.
    pub authenticator_class: AuthenticatorClass,
}
impl Keyed for &AuthenticatorEnrollmentEntry {
    fn role(&self) -> KeyRole {
        self.role
    }
    fn companion_rule(&self) -> CompanionRule {
        CompanionRule::for_primary(None, self.authenticator_class)
    }
}
/// Strict multi-key metadata shared by EA readers and writers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorEnrollment {
    /// Exactly the shared protocol constant.
    pub protocol: String,
    /// Digest of the exact allowed-signers bytes, as the caller captured them.
    pub allowed_signers_sha256: String,
    /// One to 4096 keys with unique canonical fingerprints.
    pub entries: Vec<AuthenticatorEnrollmentEntry>,
}
/// The rule an enrollment document breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentDefect {
    /// Not the shared protocol constant.
    Protocol,
    /// Bound to other allowed-signers bytes.
    AllowedSignersDigest,
    /// No entry, or more than 4096.
    EntryCount,
    /// An entry names no principal.
    Principal,
    /// A fingerprint is not canonical.
    Fingerprint,
    /// Two entries name one key.
    DuplicateFingerprint,
    /// A key type of the rejected tier.
    RejectedKeyType,
    /// A companion that is not of the companion key type.
    CompanionKeyType,
    /// One principal's keys are not a key list.
    PrincipalKeys(KeyListDefect),
}
impl std::fmt::Display for EnrollmentDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Protocol => "unknown authenticator enrollment protocol",
            Self::AllowedSignersDigest => "enrollment is bound to other allowed-signers bytes",
            Self::EntryCount => "enrollment lists no key or more than 4096",
            Self::Principal => "an entry names no principal",
            Self::Fingerprint => "a key fingerprint is not canonical",
            Self::DuplicateFingerprint => "two entries name one key",
            Self::RejectedKeyType => "a key type is of the rejected tier",
            Self::CompanionKeyType => "a companion key is not mldsa44_ed25519",
            Self::PrincipalKeys(defect) => return write!(f, "one principal's keys: {defect}"),
        })
    }
}
impl std::error::Error for EnrollmentDefect {}
impl AuthenticatorEnrollment {
    /// Check the protocol, the digest binding, every entry and each principal's
    /// keys. Entry order carries no meaning.
    #[implements("FR-003-AC-9", "FR-010-AC-4")]
    pub fn validate(&self, allowed_signers_sha256: &str) -> Result<(), EnrollmentDefect> {
        if self.protocol != AUTHENTICATOR_ENROLLMENT_PROTOCOL {
            return Err(EnrollmentDefect::Protocol);
        }
        if self.allowed_signers_sha256 != allowed_signers_sha256 {
            return Err(EnrollmentDefect::AllowedSignersDigest);
        }
        if self.entries.is_empty() || self.entries.len() > MAX_ENTRIES {
            return Err(EnrollmentDefect::EntryCount);
        }
        let mut fingerprints = BTreeSet::new();
        let mut principals: BTreeMap<&str, Vec<&AuthenticatorEnrollmentEntry>> = BTreeMap::new();
        for entry in &self.entries {
            if entry.principal.is_empty() {
                return Err(EnrollmentDefect::Principal);
            }
            if !is_ssh_sha256_fingerprint(&entry.key_fingerprint) {
                return Err(EnrollmentDefect::Fingerprint);
            }
            if !fingerprints.insert(&entry.key_fingerprint) {
                return Err(EnrollmentDefect::DuplicateFingerprint);
            }
            if entry.key_type.tier() == Tier::Rejected {
                return Err(EnrollmentDefect::RejectedKeyType);
            }
            if entry.role == KeyRole::Companion && entry.key_type != KeyType::COMPANION {
                return Err(EnrollmentDefect::CompanionKeyType);
            }
            principals.entry(&entry.principal).or_default().push(entry);
        }
        for mut keys in principals.into_values() {
            keys.sort_by_key(|entry| entry.role == KeyRole::Primary);
            KeyList::new(keys).map_err(EnrollmentDefect::PrincipalKeys)?;
        }
        Ok(())
    }
}
/// Declared class and exact provenance for an accepted signature.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthenticatorDeclaration {
    /// Enrollment author's claim.
    pub declared: AuthenticatorClass,
    /// Enrolled role of the key.
    pub role: KeyRole,
    /// Enrolled key type.
    pub key_type: KeyType,
    /// Key observed from the actual successful verifier.
    pub key_fingerprint: String,
    /// Digest of exact enrollment bytes captured by the consumer.
    pub enrollment_sha256: String,
    /// Allowed-signers digest bound by that enrollment.
    pub allowed_signers_sha256: String,
    /// Same resolved commit for both trust blobs; omitted for absolute file snapshots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_commit: Option<String>,
}
