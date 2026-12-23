// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Strict shared wire types and deterministic rendering (FR-001, FR-002).
use std::collections::BTreeSet;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::grading::PurposeKind;
use crate::keys::{KeyList, KeyRole, KeyType, Keyed, Tier};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Largest exact integer accepted by the JCS statement protocol.
pub const MAX_TIME: u64 = 9_007_199_254_740_991;
/// File protocol input limit, in bytes.
pub const MAX_INPUT: usize = 1_048_576;
/// Largest signature text of one entry, in bytes.
pub const MAX_SIGNATURE: usize = 65_536;
/// Version of the statement, request, response and renderers.
pub const PROTOCOL_VERSION: u32 = 2;
/// Most named artifacts one release or package may bind.
pub const MAX_SUBJECTS: usize = 1_024;
/// Every namespace the allowed-signers line of an enrolled key permits. Signet
/// signs Requests only in the six purpose namespaces; the last entry is for the
/// Engineering Assurance second signature.
pub const NAMESPACES: [&str; 8] = [
    "git",
    "signet.ea-approval.v2",
    "signet.manual-attestation.v2",
    "signet.relay-instruction.v2",
    "signet.cli-approval.v2",
    "signet.release.v2",
    "signet.package.v2",
    "engineering-assurance-second-signature",
];

/// Exact consumer-supplied identity of one release artifact or bundle member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSubject {
    /// Literal name displayed to the signer.
    pub name: String,
    /// SHA-256 digest of the exact bytes of this subject.
    pub digest: String,
}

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
    /// The signed refusal of one [`Purpose::CliApproval`] request, only ever
    /// derived by [`Request::denial`].
    CliDenial {
        /// Command of the refused request.
        command: String,
        /// Working directory of the refused request.
        working_directory: String,
    },
    /// One Git release and the subjects covered by its manifest.
    Release {
        /// Literal full ref under `refs/tags/`.
        tag: String,
        /// SHA-256 digest of the release manifest.
        manifest_digest: String,
        /// Named artifacts in the order supplied by the caller.
        subjects: Vec<ArtifactSubject>,
    },
    /// One exported package and the subjects covered by its manifest.
    Package {
        /// Literal bundle identifier.
        bundle: String,
        /// SHA-256 digest of the package manifest.
        manifest_digest: String,
        /// Named bundle members in the order supplied by the caller.
        subjects: Vec<ArtifactSubject>,
    },
}
impl Purpose {
    /// Standalone SSHSIG namespace, distinct per purpose except that a denial
    /// shares the one of the approval it refuses.
    #[implements("FR-001-AC-3")]
    pub const fn namespace(&self) -> &'static str {
        let [_git, ea, manual, relay, cli, release, package, _second_signature] = NAMESPACES;
        match self {
            Self::EaApproval { .. } => ea,
            Self::ManualAttestation { .. } => manual,
            Self::RelayInstruction { .. } => relay,
            Self::CliApproval { .. } | Self::CliDenial { .. } => cli,
            Self::Release { .. } => release,
            Self::Package { .. } => package,
        }
    }
    /// The kind a verifier policy selects a rule by.
    #[implements("FR-016-AC-5")]
    pub const fn kind(&self) -> PurposeKind {
        match self {
            Self::EaApproval { .. } => PurposeKind::EaApproval,
            Self::ManualAttestation { .. } => PurposeKind::ManualAttestation,
            Self::RelayInstruction { .. } => PurposeKind::RelayInstruction,
            Self::CliApproval { .. } => PurposeKind::CliApproval,
            Self::CliDenial { .. } => PurposeKind::CliDenial,
            Self::Release { .. } => PurposeKind::Release,
            Self::Package { .. } => PurposeKind::Package,
        }
    }
    /// Whether acceptance consumes a nonce.
    pub const fn single_use(&self) -> bool {
        matches!(
            self,
            Self::RelayInstruction { .. } | Self::CliApproval { .. } | Self::CliDenial { .. }
        )
    }
    /// Action word, then the two field labels and values, in display order.
    #[implements("FR-001-AC-4")]
    fn parts(&self) -> (&'static str, &'static str, &str, &'static str, &str) {
        match self {
            Self::EaApproval {
                repository,
                record_id,
            } => ("Approve", "Repository", repository, "Record", record_id),
            Self::ManualAttestation {
                criterion,
                record_id,
            } => ("Attest", "Criterion", criterion, "Record", record_id),
            Self::RelayInstruction {
                destination,
                instruction,
            } => (
                "Run",
                "Destination",
                destination,
                "Instruction",
                instruction,
            ),
            Self::CliApproval {
                command,
                working_directory,
            } => ("Run", "Command", command, "Directory", working_directory),
            Self::CliDenial {
                command,
                working_directory,
            } => ("Deny", "Command", command, "Directory", working_directory),
            Self::Release {
                tag,
                manifest_digest,
                ..
            } => ("Release", "Tag", tag, "Manifest digest", manifest_digest),
            Self::Package {
                bundle,
                manifest_digest,
                ..
            } => (
                "Package",
                "Bundle",
                bundle,
                "Manifest digest",
                manifest_digest,
            ),
        }
    }

    #[implements("FR-001-AC-4", "FR-001-AC-8")]
    fn artifact_fields(&self) -> Option<(&str, &[ArtifactSubject])> {
        match self {
            Self::Release {
                manifest_digest,
                subjects,
                ..
            }
            | Self::Package {
                manifest_digest,
                subjects,
                ..
            } => Some((manifest_digest, subjects)),
            _ => None,
        }
    }

    #[implements("FR-001-AC-8")]
    fn check_artifacts(&self) -> Result<()> {
        let invalid = |message| Error::new(ErrorCode::Invalid, ErrorLayer::Request, message);
        if matches!(self, Self::Release { tag, .. } if !is_full_tag_ref(tag)) {
            return Err(invalid("release requires a literal ref under refs/tags/"));
        }
        let Some((manifest, subjects)) = self.artifact_fields() else {
            return Ok(());
        };
        if !is_digest(manifest) {
            return Err(invalid("invalid manifest digest"));
        }
        if !(1..=MAX_SUBJECTS).contains(&subjects.len()) {
            return Err(invalid("artifact subject count outside 1..1024"));
        }
        let mut names = BTreeSet::new();
        for subject in subjects {
            validate_text(&subject.name)?;
            if !is_digest(&subject.digest) || !names.insert(&subject.name) {
                return Err(invalid("invalid subject digest or repeated subject name"));
            }
        }
        Ok(())
    }
}

#[implements("FR-001-AC-8")]
pub(crate) fn is_full_tag_ref(tag: &str) -> bool {
    tag.strip_prefix("refs/tags/").is_some_and(|name| {
        !name.ends_with('.')
            && !name.contains("..")
            && !name.contains("@{")
            && !name.bytes().any(|byte| b" ~^:?*[\\".contains(&byte))
            && name
                .split('/')
                .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
    })
}

/// One key a statement asks to sign, as the requester read it from the
/// signer's public enrollment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignerKey {
    /// Part the key plays in the set.
    pub role: KeyRole,
    /// Key type of the key.
    pub key_type: KeyType,
    /// Canonical OpenSSH SHA256 fingerprint.
    pub fingerprint: String,
}
impl Keyed for SignerKey {
    fn role(&self) -> KeyRole {
        self.role
    }
}

/// The unchecked fields of a [`Statement`], used to build one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StatementFields {
    /// Protocol version, exactly two.
    pub version: u32,
    /// Purpose-specific semantic action and target.
    pub purpose: Purpose,
    /// Expected verifier destination/domain.
    pub audience: String,
    /// SHA-256 of the object being approved.
    pub subject_digest: String,
    /// Claimed literal principal, checked against local trust.
    pub principal: String,
    /// Every key that must sign, in signing order, the primary last.
    pub signers: Vec<SignerKey>,
    /// Consumer request identifier.
    pub request_id: String,
    /// Required single-use nonce for relay and CLI.
    pub nonce: Option<String>,
    /// Claimed issuance time in Unix seconds, not a trusted timestamp.
    pub issued_at: u64,
    /// Exclusive acceptance deadline.
    pub expires_at: Option<u64>,
}

/// Statement owned by Signet and shared by all request writers and readers. A
/// value is always valid: every route to one runs the same checks.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "StatementFields", into = "StatementFields")]
pub struct Statement(StatementFields);
impl TryFrom<StatementFields> for Statement {
    type Error = Error;
    #[implements("FR-001-AC-1", "FR-001-AC-8", "FR-002-AC-1")]
    fn try_from(fields: StatementFields) -> Result<Self> {
        let invalid = |message| Error::new(ErrorCode::Invalid, ErrorLayer::Request, message);
        if fields.version != PROTOCOL_VERSION {
            return Err(invalid("unsupported statement version"));
        }
        if !is_digest(&fields.subject_digest)
            || fields.issued_at > MAX_TIME
            || fields
                .expires_at
                .is_some_and(|v| v > MAX_TIME || v <= fields.issued_at)
        {
            return Err(invalid("invalid statement digest or time"));
        }
        check_signers(&fields.signers)?;
        for value in [&fields.audience, &fields.principal, &fields.request_id] {
            validate_atom(value)?;
        }
        if let Some(nonce) = &fields.nonce {
            validate_atom(nonce)?;
        }
        let (_, _, first, _, second) = fields.purpose.parts();
        validate_text(first)?;
        validate_text(second)?;
        fields.purpose.check_artifacts()?;
        if fields.purpose.single_use() && (fields.nonce.is_none() || fields.expires_at.is_none()) {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Request,
                "single-use requests require nonce and expiry",
            ));
        }
        Ok(Self(fields))
    }
}
impl From<Statement> for StatementFields {
    fn from(statement: Statement) -> Self {
        statement.0
    }
}
#[implements("FR-001-AC-1", "FR-015-AC-7")]
fn check_signers(signers: &[SignerKey]) -> Result<()> {
    let invalid = |message: String| Error::new(ErrorCode::Invalid, ErrorLayer::Request, message);
    KeyList::new(signers.iter().cloned()).map_err(|defect| invalid(defect.to_string()))?;
    if signers.iter().any(|signer| {
        !is_fingerprint(&signer.fingerprint) || signer.key_type.tier() == Tier::Rejected
    }) {
        return Err(invalid("signer key type or fingerprint refused".into()));
    }
    if let [first, second] = signers {
        if first.fingerprint == second.fingerprint {
            return Err(invalid("one fingerprint is listed twice".into()));
        }
    }
    Ok(())
}
impl Statement {
    /// The checked fields.
    pub const fn fields(&self) -> &StatementFields {
        &self.0
    }
    /// Decode a bare statement, keeping the code of the rule that refused it.
    #[implements("FR-001-AC-1", "FR-006-AC-5")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from(decode::<StatementFields>(bytes, ErrorLayer::Request)?)
    }
    /// Apply verifier-owned audience and clock to this statement.
    #[implements("FR-002-AC-1")]
    pub fn check_policy(&self, audience: &str, now: u64) -> Result<()> {
        if self.0.audience != audience
            || now < self.0.issued_at
            || self.0.expires_at.is_some_and(|v| now >= v)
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
    FullV2,
    /// Complete action and target plus request code, at most 64 ASCII characters.
    Summary64V2,
    /// Unqualified macOS prompt budget; always refused.
    MacosPrompt,
    /// Unqualified Windows prompt budget; always refused.
    WindowsPrompt,
}
/// Signed renderer identity and digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayBinding {
    /// Renderer algorithm version, exactly two.
    pub renderer_version: u32,
    /// Profile re-rendered by the verifier.
    pub profile: Profile,
    /// SHA-256 of exact UTF-8 rendered bytes.
    pub text_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestFields {
    version: u32,
    statement: StatementFields,
    binding: DisplayBinding,
}
/// File-routed signing request. Its canonical bytes are the signed payload. A
/// value's binding always matches its statement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "RequestFields")]
pub struct Request {
    version: u32,
    statement: Statement,
    binding: DisplayBinding,
}
impl TryFrom<RequestFields> for Request {
    type Error = Error;
    #[implements("FR-001-AC-1", "FR-001-AC-5")]
    fn try_from(fields: RequestFields) -> Result<Self> {
        let invalid = |message| Error::new(ErrorCode::Invalid, ErrorLayer::Request, message);
        if fields.version != PROTOCOL_VERSION || fields.binding.renderer_version != PROTOCOL_VERSION
        {
            return Err(invalid("unsupported request or renderer version"));
        }
        let statement = Statement::try_from(fields.statement)?;
        let text = render(&statement, fields.binding.profile)?;
        if digest(text.as_bytes()) != fields.binding.text_digest {
            return Err(invalid("rendered text binding differs"));
        }
        Ok(Self {
            version: fields.version,
            statement,
            binding: fields.binding,
        })
    }
}
impl Request {
    /// Derive a request from semantic fields; callers cannot pass display text.
    #[implements("FR-001-AC-5", "FR-006-AC-5")]
    pub fn new(statement: Statement, profile: Profile) -> Result<Self> {
        let text = render(&statement, profile)?;
        Ok(Self {
            version: PROTOCOL_VERSION,
            statement,
            binding: DisplayBinding {
                renderer_version: PROTOCOL_VERSION,
                profile,
                text_digest: digest(text.as_bytes()),
            },
        })
    }
    /// Decode a bare request, keeping the code of the rule that refused it.
    #[implements("FR-001-AC-1", "FR-006-AC-5")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from(decode::<RequestFields>(bytes, ErrorLayer::Request)?)
    }
    /// The signed statement.
    pub const fn statement(&self) -> &Statement {
        &self.statement
    }
    /// The renderer binding.
    pub const fn binding(&self) -> &DisplayBinding {
        &self.binding
    }
    /// The one Request whose signature denies this CLI approval request. It
    /// names the exact signing bytes it refuses and copies everything else, so
    /// both sides derive the same bytes.
    #[implements("FR-029-AC-1")]
    pub fn denial(&self) -> Result<Self> {
        let fields = self.statement.fields();
        let Purpose::CliApproval {
            command,
            working_directory,
        } = &fields.purpose
        else {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "only a CLI approval request has a denial",
            ));
        };
        let denied = Statement::try_from(StatementFields {
            purpose: Purpose::CliDenial {
                command: command.clone(),
                working_directory: working_directory.clone(),
            },
            subject_digest: digest(&self.signing_bytes()?),
            ..fields.clone()
        })?;
        Self::new(denied, Profile::FullV2)
    }
    /// Exact JCS payload for signing or verification.
    #[implements("FR-001-AC-2", "FR-001-AC-5")]
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        canonical(self)
    }
}

/// One signature of a response's set. It states no key type: the type is
/// observed from verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEntry {
    /// Part the signature claims to play.
    pub role: KeyRole,
    /// OpenSSH signature, treated as opaque text.
    pub signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseFields {
    version: u32,
    request: RequestFields,
    signatures: Vec<SignatureEntry>,
}
/// File-routed response carrying a signature set. A value's shape is checked;
/// which entries it must hold is decided at acceptance.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "ResponseFields")]
pub struct Response {
    version: u32,
    request: Request,
    signatures: Vec<SignatureEntry>,
}
impl TryFrom<ResponseFields> for Response {
    type Error = Error;
    fn try_from(fields: ResponseFields) -> Result<Self> {
        if fields.version != PROTOCOL_VERSION {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "unsupported response version",
            ));
        }
        Self::new(Request::try_from(fields.request)?, fields.signatures)
    }
}
impl Response {
    /// One or two entries of printable ASCII text.
    #[implements("FR-001-AC-1", "FR-006-AC-5")]
    pub fn new(request: Request, signatures: Vec<SignatureEntry>) -> Result<Self> {
        if !(1..=2).contains(&signatures.len())
            || signatures.iter().any(|entry| {
                entry.signature.is_empty()
                    || entry.signature.len() > MAX_SIGNATURE
                    || !entry
                        .signature
                        .bytes()
                        .all(|b| matches!(b, 0x20..=0x7e | b'\r' | b'\n'))
            })
        {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "invalid signature set shape or bounds",
            ));
        }
        Ok(Self {
            version: PROTOCOL_VERSION,
            request,
            signatures,
        })
    }
    /// Decode a bounded response, keeping the code of the rule that refused it.
    #[implements("FR-001-AC-1", "FR-006-AC-5")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from(decode::<ResponseFields>(bytes, ErrorLayer::Request)?)
    }
    /// The exact signed request.
    pub const fn request(&self) -> &Request {
        &self.request
    }
    /// Entries as the response lists them.
    pub fn signatures(&self) -> &[SignatureEntry] {
        &self.signatures
    }
}

/// Render safely with the exact v2 golden format.
#[implements("FR-001-AC-4", "FR-001-AC-6")]
pub fn render(statement: &Statement, profile: Profile) -> Result<String> {
    let fields = statement.fields();
    let (action, first_label, first, second_label, second) = fields.purpose.parts();
    let kind = fields.purpose.kind().as_str();
    let quote =
        |value: &str| serde_json::to_string(value).map_err(Error::json_at(ErrorLayer::Request));
    match profile {
        Profile::FullV2 => {
            let subjects = fields
                .purpose
                .artifact_fields()
                .map_or(&[][..], |(_, subjects)| subjects);
            let artifacts = subjects
                .iter()
                .map(|subject| {
                    Ok(format!(
                        "Artifact: {} {}\n",
                        quote(&subject.name)?,
                        subject.digest
                    ))
                })
                .collect::<Result<String>>()?;
            let signers = fields
                .signers
                .iter()
                .map(|signer| {
                    Ok(format!(
                        "Signer: {} {} {}\n",
                        wire_name(&signer.role)?,
                        wire_name(&signer.key_type)?,
                        signer.fingerprint
                    ))
                })
                .collect::<Result<String>>()?;
            Ok(format!(
                "SIGNET / v2\nPurpose: {kind}\nAction: {action}\n{first_label}: {first}\n{second_label}: {second}\n{artifacts}Audience: {}\nPrincipal: {}\n{signers}Subject: {}\nRequest: {}\nNonce: {}\nIssued: {}\nExpires: {}\n",
                fields.audience, fields.principal, fields.subject_digest, fields.request_id,
                fields.nonce.as_deref().unwrap_or("none"), fields.issued_at,
                fields.expires_at.map(|v| v.to_string()).unwrap_or_else(|| "none".into())
            ))
        }
        Profile::Summary64V2 => {
            let (first, second) = (quote(first)?, quote(second)?);
            let target = match fields.purpose {
                Purpose::EaApproval { .. } | Purpose::ManualAttestation { .. } => {
                    format!("{first} record {second}")
                }
                Purpose::RelayInstruction { .. } => format!("{second} on {first}"),
                Purpose::CliApproval { .. } | Purpose::CliDenial { .. } => {
                    format!("{first} in {second}")
                }
                Purpose::Release { .. } | Purpose::Package { .. } => first,
            };
            let hash = digest(&canonical(statement)?);
            let code = hash.get(7..15).ok_or_else(|| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "digest code unavailable",
                )
            })?;
            let text = format!("{action} {target} [{code}]");
            if text.len() > 64 {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "essential meaning exceeds summary64 budget; select full-v2",
                ));
            }
            Ok(text)
        }
        Profile::MacosPrompt | Profile::WindowsPrompt => Err(Error::new(
            ErrorCode::Unqualified,
            ErrorLayer::Request,
            "OS prompt profile has no qualified measurement",
        )),
    }
}
/// The name a unit enum value has on the wire.
fn wire_name(value: &impl Serialize) -> Result<String> {
    match serde_json::to_value(value).map_err(Error::json_at(ErrorLayer::Request))? {
        serde_json::Value::String(name) => Ok(name),
        _ => Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "value has no wire name",
        )),
    }
}
pub(crate) mod sealed {
    pub trait Sealed {}
}
/// A record with one canonical form, for [`canonical`].
///
/// Sealed, and implemented only for types that hold no floating-point number:
/// RFC 8785 has no form for NaN or an infinity, and the serializer writes a
/// nested one as `null`, so two different values would get the same bytes.
///
/// ```compile_fail,E0277
/// let _ = ix_signet::statement::canonical(&1.5_f64);
/// ```
///
/// [`serde_json::Value`] holds only finite numbers. `serde_json` turns a NaN or
/// an infinity into `null` when a caller builds the value, before Signet sees it.
pub trait Canonical: Serialize + sealed::Sealed {}
macro_rules! canonical_records {
    ($($record:ty),+ $(,)?) => {$(
        impl $crate::statement::sealed::Sealed for $record {}
        impl $crate::statement::Canonical for $record {}
    )+};
}
pub(crate) use canonical_records;
canonical_records!(Statement, Request, Response, serde_json::Value);
/// Verified RFC8785 implementation, distinct from CLI kit's sorted JSON.
#[implements("FR-001-AC-2")]
pub fn canonical<T: Canonical>(value: &T) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(value).map_err(Error::json_at(ErrorLayer::Request))
}
/// Lowercase SHA-256 digest with algorithm prefix.
pub fn digest(bytes: &[u8]) -> String {
    crate::grading::sha256_digest(bytes)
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
