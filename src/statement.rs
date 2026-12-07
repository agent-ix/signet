// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Strict shared wire types and deterministic rendering (FR-001, FR-002).
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Largest exact integer accepted by the JCS statement protocol.
pub const MAX_TIME: u64 = 9_007_199_254_740_991;
/// File protocol input limit, in bytes.
pub const MAX_INPUT: usize = 1_048_576;

/// Semantic fields for one signing purpose. Display text is derived from these.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Purpose {
    /// Standalone approval; Git tags retain their original payload and namespace.
    EaApproval {
        /// Repository being approved.
        repository: String,
        /// Exact approval record identifier.
        record_id: String,
    },
    /// Human assertion about one criterion and record.
    ManualAttestation {
        /// Criterion being asserted.
        criterion: String,
        /// Exact assertion record.
        record_id: String,
    },
    /// Single-use command for a relay destination.
    RelayInstruction {
        /// Intended lead destination.
        destination: String,
        /// Entire instruction, with no truncation.
        instruction: String,
    },
    /// Single-use command in an exact working directory.
    CliApproval {
        /// Entire command being approved.
        command: String,
        /// Directory where it may run.
        working_directory: String,
    },
}
impl Purpose {
    /// Distinct standalone SSHSIG namespace.
    #[implements("FR-001-AC-3")]
    pub const fn namespace(&self) -> &'static str {
        match self {
            Self::EaApproval { .. } => "signet.ea-approval.v1",
            Self::ManualAttestation { .. } => "signet.manual-attestation.v1",
            Self::RelayInstruction { .. } => "signet.relay-instruction.v1",
            Self::CliApproval { .. } => "signet.cli-approval.v1",
        }
    }
    /// Whether acceptance consumes a nonce.
    pub const fn single_use(&self) -> bool {
        matches!(
            self,
            Self::RelayInstruction { .. } | Self::CliApproval { .. }
        )
    }
    fn parts(
        &self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        &str,
        &'static str,
        &str,
    ) {
        match self {
            Self::EaApproval {
                repository,
                record_id,
            } => (
                "ea_approval",
                "Approve",
                "Repository",
                repository,
                "Record",
                record_id,
            ),
            Self::ManualAttestation {
                criterion,
                record_id,
            } => (
                "manual_attestation",
                "Attest",
                "Criterion",
                criterion,
                "Record",
                record_id,
            ),
            Self::RelayInstruction {
                destination,
                instruction,
            } => (
                "relay_instruction",
                "Run",
                "Destination",
                destination,
                "Instruction",
                instruction,
            ),
            Self::CliApproval {
                command,
                working_directory,
            } => (
                "cli_approval",
                "Run",
                "Command",
                command,
                "Directory",
                working_directory,
            ),
        }
    }
}

/// Statement owned by Signet and shared by all request writers/readers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    /// Protocol version, exactly one.
    pub version: u32,
    /// Purpose-specific semantic action and target.
    pub purpose: Purpose,
    /// Expected verifier destination/domain.
    pub audience: String,
    /// SHA-256 of the object being approved.
    pub subject_digest: String,
    /// Claimed literal principal, checked against local trust.
    pub principal: String,
    /// Expected actual OpenSSH fingerprint.
    pub signer_fingerprint: String,
    /// Consumer request identifier.
    pub request_id: String,
    /// Required single-use nonce for relay and CLI.
    pub nonce: Option<String>,
    /// Claimed issuance time in Unix seconds, not a trusted timestamp.
    pub issued_at: u64,
    /// Exclusive acceptance deadline.
    pub expires_at: Option<u64>,
}
impl Statement {
    /// Validate all displayed and policy-bearing fields before rendering.
    #[implements("FR-001-AC-1", "FR-002-AC-1")]
    pub fn validate(&self) -> Result<()> {
        if self.version != 1
            || !is_digest(&self.subject_digest)
            || !is_fingerprint(&self.signer_fingerprint)
            || self.issued_at > MAX_TIME
            || self
                .expires_at
                .is_some_and(|v| v > MAX_TIME || v <= self.issued_at)
        {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "invalid statement version, digest, fingerprint or time",
            ));
        }
        for value in [&self.audience, &self.principal, &self.request_id] {
            validate_atom(value)?;
        }
        if let Some(nonce) = &self.nonce {
            validate_atom(nonce)?;
        }
        let (_, _, _, first, _, second) = self.purpose.parts();
        validate_text(first)?;
        validate_text(second)?;
        if self.purpose.single_use() && (self.nonce.is_none() || self.expires_at.is_none()) {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Request,
                "single-use requests require nonce and expiry",
            ));
        }
        Ok(())
    }
    /// Apply verifier-owned audience and clock to this statement.
    #[implements("FR-002-AC-1")]
    pub fn check_policy(&self, audience: &str, now: u64) -> Result<()> {
        self.validate()?;
        if self.audience != audience
            || now < self.issued_at
            || self.expires_at.is_some_and(|v| now >= v)
        {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Request,
                "audience or acceptance window does not match",
            ));
        }
        Ok(())
    }
}

/// Deterministic rendering profile, never a caller-supplied string.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Every field with unambiguous labels.
    FullV1,
    /// Complete action and target plus request code, at most 64 ASCII characters.
    Summary64V1,
    /// Unqualified macOS prompt budget; always refused.
    MacosPrompt,
    /// Unqualified Windows prompt budget; always refused.
    WindowsPrompt,
}
/// Signed renderer identity and digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayBinding {
    /// Renderer algorithm version, exactly one.
    pub renderer_version: u32,
    /// Profile re-rendered by the verifier.
    pub profile: Profile,
    /// SHA-256 of exact UTF-8 rendered bytes.
    pub text_digest: String,
}
/// File-routed signing request. Its canonical bytes are the signed payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// File protocol version, exactly one.
    pub version: u32,
    /// Semantic statement.
    pub statement: Statement,
    /// Deterministic renderer binding.
    pub binding: DisplayBinding,
}
impl Request {
    /// Derive a request from semantic fields; callers cannot pass display text.
    #[implements("FR-001-AC-5", "FR-006-AC-5")]
    pub fn new(statement: Statement, profile: Profile) -> Result<Self> {
        let text = render(&statement, profile)?;
        Ok(Self {
            version: 1,
            statement,
            binding: DisplayBinding {
                renderer_version: 1,
                profile,
                text_digest: digest(text.as_bytes()),
            },
        })
    }
    /// Re-render and check version/profile/digest before use.
    #[implements("FR-001-AC-5")]
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 || self.binding.renderer_version != 1 {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "unsupported request or renderer version",
            ));
        }
        let text = render(&self.statement, self.binding.profile)?;
        if digest(text.as_bytes()) != self.binding.text_digest {
            return Err(Error::new(
                ErrorCode::Signature,
                ErrorLayer::Request,
                "rendered text binding differs",
            ));
        }
        Ok(())
    }
    /// Exact JCS payload for signing or verification.
    #[implements("FR-001-AC-2", "FR-001-AC-5")]
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        canonical(self)
    }
}
/// File-routed response, with unchanged ASCII SSHSIG text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// Protocol version, exactly one.
    pub version: u32,
    /// Exact signed request.
    pub request: Request,
    /// OpenSSH signature, treated as opaque text.
    pub signature: String,
}
impl Response {
    /// Check structural bounds without parsing SSH formats.
    pub fn validate(&self) -> Result<()> {
        if self.version != 1
            || self.signature.is_empty()
            || self.signature.len() > 65536
            || !self.signature.is_ascii()
        {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "invalid response version or signature bounds",
            ));
        }
        self.request.validate()
    }
}

/// Render safely with the exact v1 golden format.
#[implements("FR-001-AC-4", "FR-001-AC-6")]
pub fn render(statement: &Statement, profile: Profile) -> Result<String> {
    statement.validate()?;
    let (kind, action, first_label, first, second_label, second) = statement.purpose.parts();
    match profile {
        Profile::FullV1 => Ok(format!(
            "SIGNET / v1\nPurpose: {kind}\nAction: {action}\n{first_label}: {first}\n{second_label}: {second}\nAudience: {}\nPrincipal: {}\nSigner: {}\nSubject: {}\nRequest: {}\nNonce: {}\nIssued: {}\nExpires: {}\n",
            statement.audience, statement.principal, statement.signer_fingerprint, statement.subject_digest,
            statement.request_id, statement.nonce.as_deref().unwrap_or("none"), statement.issued_at,
            statement.expires_at.map(|v| v.to_string()).unwrap_or_else(|| "none".into())
        )),
        Profile::Summary64V1 => {
            let quoted_first = serde_json::to_string(first).map_err(Error::json_at(ErrorLayer::Request))?;
            let quoted_second = serde_json::to_string(second).map_err(Error::json_at(ErrorLayer::Request))?;
            let target = match statement.purpose {
                Purpose::EaApproval { .. } | Purpose::ManualAttestation { .. } => format!("{quoted_first} record {quoted_second}"),
                Purpose::RelayInstruction { .. } => format!("{quoted_second} on {quoted_first}"),
                Purpose::CliApproval { .. } => format!("{quoted_first} in {quoted_second}"),
            };
            let hash = digest(&canonical(statement)?);
            let code = hash.get(7..15).ok_or_else(|| Error::new(ErrorCode::Invalid, ErrorLayer::Request, "digest code unavailable"))?;
            let text = format!("{action} {target} [{code}]");
            if text.len() > 64 { return Err(Error::new(ErrorCode::Invalid, ErrorLayer::Request, "essential meaning exceeds summary64 budget; select full-v1")); }
            Ok(text)
        }
        Profile::MacosPrompt | Profile::WindowsPrompt => Err(Error::new(ErrorCode::Unqualified, ErrorLayer::Request, "OS prompt profile has no qualified measurement")),
    }
}
/// Verified RFC8785 implementation, distinct from CLI kit's sorted JSON.
#[implements("FR-001-AC-2")]
pub fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_jcs::to_vec(value).map_err(Error::json_at(ErrorLayer::Request))
}
/// Lowercase SHA-256 digest with algorithm prefix.
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
/// Whether a digest has the exact wire spelling.
pub fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|v| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
/// Canonical OpenSSH SHA256 predicate, owned by the shared pure enrollment model.
pub use crate::authenticator::is_ssh_sha256_fingerprint as is_fingerprint;
/// Validate every user-visible string before terminal rendering.
#[implements("FR-001-AC-1")]
pub fn validate_text(text: &str) -> Result<()> {
    if text.is_empty()
        || text.len() > 256
        || text.trim() != text
        || !text.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "display fields must be 1..256 printable ASCII bytes without outer whitespace",
        ));
    }
    Ok(())
}
/// Validate a literal principal/audience/id, excluding wildcard policy syntax.
pub fn validate_atom(text: &str) -> Result<()> {
    validate_text(text)?;
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"@._:/+-".contains(&b))
    {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "identity fields require literal ASCII atoms",
        ));
    }
    Ok(())
}
/// Decode bounded typed JSON; derived structs reject duplicate/unknown fields.
#[implements("FR-001-AC-1", "FR-006-AC-5")]
pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], layer: ErrorLayer) -> Result<T> {
    if bytes.len() > MAX_INPUT {
        return Err(Error::new(
            ErrorCode::Oversized,
            layer,
            "input exceeds 1 MiB",
        ));
    }
    serde_json::from_slice(bytes).map_err(Error::json_at(layer))
}
