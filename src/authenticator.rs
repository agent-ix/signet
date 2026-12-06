// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared EA-compatible declared enrollment metadata, separate from private handles.
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

/// Declared class, kept separate from signature observations and qualification.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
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

/// Existing EA adjacent-metadata protocol; this is declaration, not attestation.
pub const AUTHENTICATOR_ENROLLMENT_PROTOCOL: &str =
    "engineering-assurance.authenticator-enrollment/v1";

/// One actual public key's enrollment declaration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorEnrollmentEntry {
    /// Canonical OpenSSH SHA256 public-key fingerprint.
    pub key_fingerprint: String,
    /// Enrollment author's claim, never per-signature evidence.
    pub authenticator_class: AuthenticatorClass,
}
/// Strict multi-key metadata shared by EA readers and writers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorEnrollment {
    /// Exactly the shared protocol constant.
    pub protocol: String,
    /// Exact legacy digest field; callers supply the captured allowed-signers hash.
    pub allowed_signers_sha256: String,
    /// At most 4096 unique canonical public fingerprints.
    pub entries: Vec<AuthenticatorEnrollmentEntry>,
}
impl AuthenticatorEnrollment {
    /// Validate legacy protocol, exact digest binding, bound and unique canonical keys.
    #[implements("FR-003-AC-9", "FR-010-AC-4")]
    pub fn is_valid_for(&self, allowed_signers_sha256: &str) -> bool {
        let mut fingerprints = std::collections::BTreeSet::new();
        self.protocol == AUTHENTICATOR_ENROLLMENT_PROTOCOL
            && self.allowed_signers_sha256 == allowed_signers_sha256
            && self.entries.len() <= 4096
            && self.entries.iter().all(|entry| {
                is_ssh_sha256_fingerprint(&entry.key_fingerprint)
                    && fingerprints.insert(&entry.key_fingerprint)
            })
    }
}
/// Declared class and exact provenance for an accepted signature.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthenticatorDeclaration {
    /// Enrollment author's claim.
    pub declared: AuthenticatorClass,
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
