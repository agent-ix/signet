// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! SSH certificates as evidence of who controls a key. `ssh-keygen` reads and
//! checks every certificate and revocation list; this module reads its listing
//! strictly and applies the organisation policy.
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ix_trace_rs::implements;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::evidence::{Binding, Credential, KeyOwnership, NonApproval, Outcome, Watched};
use super::policy::{AccountKind, CertificateAuthority, OrganisationPolicy};
use super::{canonical_line, ReceiverEnrollment};
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::{PublicEnrollment, PublicKey};
use crate::grading::PurposeKind;
use crate::keys::{self, KeyRole, KeyType, SignerMode, Tier};
use crate::openssh::OpenSsh;
use crate::session::{
    atomic_write, check_private, lock_file, read_bounded, read_private, write_new, FileLock,
};
use crate::statement::{canonical, decode, digest, is_digest, is_fingerprint, validate_atom};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Namespace an authority signs its revocation statement under. No Purpose has
/// it, and no enrolled key's signer line permits it.
pub const REVOCATION_NAMESPACE: &str = "signet.ca-revocations.v1";
/// The principal the authority key is checked as.
pub(crate) const AUTHORITY_PRINCIPAL: &str = "signet-ca";
/// The organisation policy's file in an authority directory.
pub const ORGANISATION_FILE: &str = "organisation.json";
const EXTENSION_SUFFIX: &str = "@agent-ix.dev";
const RECORD_VERSION: u32 = 1;
/// Longest certificate or public key line, in bytes.
const MAX_LINE: usize = 65_536;

type Evidence<T> = std::result::Result<T, NonApproval>;
fn invalid(reason: &'static str) -> NonApproval {
    NonApproval::new(Outcome::Invalid, reason)
}
/// A failure of the selected OpenSSH stays one; anything it said is invalid
/// evidence.
fn judged(reason: &'static str) -> impl Fn(Error) -> NonApproval {
    move |error| match error.layer {
        ErrorLayer::Tool => NonApproval::tool(error),
        _ => invalid(reason),
    }
}
fn refused(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Policy, message)
}

/// The wire name of a unit variant.
#[cfg(any(feature = "ca", test))]
pub(crate) fn wire_name<T: Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value).map_err(Error::json_at(ErrorLayer::Policy))? {
        serde_json::Value::String(name) => Ok(name),
        _ => Err(refused("value has no wire name")),
    }
}
fn from_wire<T: DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

/// What an authority states about a certified key beyond OpenSSH's own fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CertifiedIdentity {
    pub(crate) account_kind: AccountKind,
    pub(crate) declared_class: AuthenticatorClass,
    pub(crate) device: String,
    pub(crate) issuer: String,
    pub(crate) mode: SignerMode,
    pub(crate) role: KeyRole,
    pub(crate) subject: String,
}
/// Extension names without their suffix, in the order OpenSSH prints them.
const EXTENSIONS: [&str; 7] = [
    "signet-account-kind",
    "signet-class",
    "signet-device",
    "signet-issuer",
    "signet-mode",
    "signet-role",
    "signet-subject",
];
impl CertifiedIdentity {
    /// Name and value of every extension. Each value is a validated atom, so
    /// none can end a line or imitate another field.
    #[cfg(any(feature = "ca", test))]
    #[implements("FR-025-AC-1")]
    pub(crate) fn extensions(&self) -> Result<Vec<(String, String)>> {
        let values = [
            wire_name(&self.account_kind)?,
            wire_name(&self.declared_class)?,
            self.device.clone(),
            self.issuer.clone(),
            wire_name(&self.mode)?,
            wire_name(&self.role)?,
            self.subject.clone(),
        ];
        EXTENSIONS
            .iter()
            .zip(values)
            .map(|(name, value)| {
                validate_atom(&value).map_err(|error| error.at(ErrorLayer::Policy))?;
                Ok((format!("{name}{EXTENSION_SUFFIX}"), value))
            })
            .collect()
    }
    fn from_values(values: [String; 7]) -> Option<Self> {
        let [account_kind, class, device, issuer, mode, role, subject] = values;
        Some(Self {
            account_kind: from_wire(&account_kind)?,
            declared_class: from_wire(&class)?,
            device,
            issuer,
            mode: from_wire(&mode)?,
            role: from_wire(&role)?,
            subject,
        })
    }
}

/// Seconds since the epoch of `YYYY-MM-DDTHH:MM:SS` in UTC.
fn instant(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() != 19
        || [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
            .iter()
            .any(|&(at, byte)| bytes[at] != byte)
    {
        return None;
    }
    let number = |from: usize, to: usize| {
        let digits = text.get(from..to)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse::<u64>().ok())
            .flatten()
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days from the civil date, with years that begin in March.
    let shifted = if month <= 2 { year - 1 } else { year };
    let march_month = (month + 9) % 12;
    let day_of_year = (153 * march_month + 2) / 5 + day - 1;
    let days = 365 * shifted + shifted / 4 - shifted / 100 + shifted / 400 + day_of_year - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

/// One field of the listing: the line after its indentation and exact name.
fn field<'t>(line: Option<&'t str>, name: &str) -> Option<&'t str> {
    line?.strip_prefix("        ")?.strip_prefix(name)
}
/// The value of one unrecognized extension: hexadecimal bytes that hold a
/// length and an atom.
fn extension(line: Option<&str>, name: &str) -> Option<String> {
    let rest = line?
        .strip_prefix("                ")?
        .strip_prefix(name)?
        .strip_prefix(EXTENSION_SUFFIX)?
        .strip_prefix(" UNKNOWN OPTION: ")?;
    let (hex, length) = rest.strip_suffix(')')?.split_once(" (len ")?;
    if hex.len() % 2 != 0
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    let (prefix, value) = bytes.split_first_chunk::<4>()?;
    if length != bytes.len().to_string()
        || usize::try_from(u32::from_be_bytes(*prefix)).ok()? != value.len()
    {
        return None;
    }
    let value = String::from_utf8(value.to_vec()).ok()?;
    validate_atom(&value).ok()?;
    Some(value)
}

/// The facts of one certificate, read from `ssh-keygen -L`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Facts {
    key_type: KeyType,
    fingerprint: String,
    serial: u64,
    valid_from: u64,
    valid_until: u64,
    principal: String,
    identity: CertifiedIdentity,
}
/// The fingerprint of the signing authority. Its line comes before every value
/// a certificate's requester can influence.
#[implements("FR-025-AC-4")]
fn signing_authority(listing: &str) -> Option<&str> {
    let line = field(listing.lines().nth(3), "Signing CA: ")?;
    let (_, rest) = line.split_once(' ')?;
    let (fingerprint, _) = rest.split_once(" (using ")?;
    is_fingerprint(fingerprint).then_some(fingerprint)
}
impl Facts {
    /// Accept exactly one layout, line by line. Anything else is no certificate
    /// of a Signet authority.
    #[implements("FR-025-AC-4")]
    fn read(listing: &str) -> Option<Self> {
        let mut lines = listing.lines().skip(1);
        if !field(lines.next(), "Type: ")?.ends_with(" user certificate") {
            return None;
        }
        let (name, fingerprint) = field(lines.next(), "Public key: ")?.split_once(' ')?;
        if !name.ends_with("-CERT") || !is_fingerprint(fingerprint) {
            return None;
        }
        let key_type = KeyType::from_verify_name(name)?;
        signing_authority(listing)?;
        lines.next()?;
        let key_id = field(lines.next(), "Key ID: ")?;
        let serial = field(lines.next(), "Serial: ")?;
        if key_id != format!("\"signet-ca/{serial}\"") {
            return None;
        }
        let number = serial.parse::<u64>().ok()?;
        if number.to_string() != serial || number == 0 {
            return None;
        }
        let (from, until) = field(lines.next(), "Valid: from ")?.split_once(" to ")?;
        if !field(lines.next(), "Principals: ")?.is_empty() {
            return None;
        }
        let principal = lines.next()?.strip_prefix("                ")?;
        validate_atom(principal).ok()?;
        if field(lines.next(), "Critical Options: ")? != "(none)"
            || !field(lines.next(), "Extensions: ")?.is_empty()
        {
            return None;
        }
        let mut values: [String; 7] = Default::default();
        for (value, name) in values.iter_mut().zip(EXTENSIONS) {
            *value = extension(lines.next(), name)?;
        }
        if lines.next().is_some() {
            return None;
        }
        Some(Self {
            key_type,
            fingerprint: fingerprint.to_owned(),
            serial: number,
            valid_from: instant(from)?,
            valid_until: instant(until)?,
            principal: principal.to_owned(),
            identity: CertifiedIdentity::from_values(values)?,
        })
    }
}

/// One line without its end: printable ASCII only.
fn one_line(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_LINE
        && text.trim() == text
        && text.bytes().all(|b| (0x20..=0x7e).contains(&b))
}
/// The key type a public key line begins with, and its exact two fields.
pub(crate) fn key_fields(public_key: &str) -> Option<(KeyType, &str, &str)> {
    let (name, blob) = public_key.split_once(' ')?;
    if !one_line(public_key) || blob.contains(' ') {
        return None;
    }
    let key_type = KeyType::ALL
        .iter()
        .copied()
        .find(|key_type| key_type.public_names().contains(&name))?;
    Some((key_type, name, blob))
}

/// One certified key as it is handed over.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertifiedCredential {
    /// The certificate, one line.
    pub certificate: String,
    /// The certified key, one line without a comment.
    pub public_key: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertifiedKeysFields {
    version: u32,
    enrollment: PublicEnrollment,
    credentials: Vec<CertifiedCredential>,
}
/// A key set with its certificates. The enrollment in it is a claim, used to
/// name signers and compared with the certificates on every use.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "CertifiedKeysFields")]
pub struct CertifiedKeys {
    version: u32,
    enrollment: PublicEnrollment,
    credentials: Vec<CertifiedCredential>,
}
impl TryFrom<CertifiedKeysFields> for CertifiedKeys {
    type Error = Error;
    fn try_from(fields: CertifiedKeysFields) -> Result<Self> {
        if fields.version != RECORD_VERSION {
            return Err(refused("unsupported certified keys version"));
        }
        Self::new(fields.enrollment, fields.credentials)
    }
}
impl CertifiedKeys {
    /// Pair each claimed key with its certificate, in signing order.
    pub fn new(
        enrollment: PublicEnrollment,
        credentials: Vec<CertifiedCredential>,
    ) -> Result<Self> {
        let paired = enrollment.keys().iter().count() == credentials.len()
            && enrollment
                .keys()
                .iter()
                .zip(&credentials)
                .all(|(key, credential)| {
                    one_line(&credential.certificate)
                        && key_fields(&credential.public_key).is_some_and(|(_, name, blob)| {
                            canonical_line(enrollment.principal(), name, blob)
                                == key.allowed_signers_line
                        })
                });
        if !paired {
            return Err(refused("certificates do not pair with the claimed keys"));
        }
        Ok(Self {
            version: RECORD_VERSION,
            enrollment,
            credentials,
        })
    }
    /// Decode bounded strict JSON.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from(decode::<CertifiedKeysFields>(bytes, ErrorLayer::Policy)?)
    }
    /// The claimed keys.
    pub const fn enrollment(&self) -> &PublicEnrollment {
        &self.enrollment
    }
    /// One credential per key, in signing order.
    pub fn credentials(&self) -> &[CertifiedCredential] {
        &self.credentials
    }
}

/// What a certified policy directory stores: the keys, and where the receiver
/// keeps the policy and lists they are judged by.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertifiedRecord {
    version: u32,
    authority: PathBuf,
    keys: CertifiedKeys,
}
impl CertifiedRecord {
    pub(crate) fn new(authority: PathBuf, keys: CertifiedKeys) -> Self {
        Self {
            version: RECORD_VERSION,
            authority,
            keys,
        }
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let record: Self = decode(bytes, ErrorLayer::Policy)?;
        if record.version != RECORD_VERSION || !record.authority.is_absolute() {
            return Err(refused("unsupported certified policy record"));
        }
        Ok(record)
    }
    /// The receiver's authority directory.
    pub fn authority(&self) -> &Path {
        &self.authority
    }
    /// The certified keys.
    pub const fn keys(&self) -> &CertifiedKeys {
        &self.keys
    }
    /// Resolve the certificates again and turn them into trust for one purpose.
    /// `record` is the file this record was read from.
    #[implements("FR-014-AC-6", "FR-025-AC-7")]
    pub(crate) fn resolve(
        &self,
        record: Watched,
        purpose: PurposeKind,
        now: u64,
        tool: &OpenSsh,
    ) -> Evidence<ReceiverEnrollment> {
        let authorities = Certificates::open(&self.authority, tool)?;
        let mut bindings = authorities.resolve_set(&self.keys, now)?;
        for binding in &mut bindings {
            binding.watched.push(record.clone());
        }
        Binding::enrollment(
            &bindings,
            authorities.policy(),
            self.keys.enrollment.principal(),
            purpose,
        )
    }
}

/// The statement an authority signs about its revocation list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct RevocationStatement {
    pub(crate) version: u32,
    pub(crate) ca: String,
    pub(crate) number: u64,
    pub(crate) issued_at: u64,
    pub(crate) next_update: u64,
    pub(crate) krl_digest: String,
}
impl RevocationStatement {
    #[cfg(any(feature = "ca", test))]
    pub(crate) fn new(ca: &str, number: u64, issued_at: u64, next_update: u64, krl: &[u8]) -> Self {
        Self {
            version: RECORD_VERSION,
            ca: ca.to_owned(),
            number,
            issued_at,
            next_update,
            krl_digest: digest(krl),
        }
    }
    /// The bytes the authority signs.
    pub(crate) fn signing_bytes(&self) -> Result<Vec<u8>> {
        canonical(self).map_err(|error| error.at(ErrorLayer::Policy))
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RevocationFields {
    version: u32,
    ca: String,
    number: u64,
    issued_at: u64,
    next_update: u64,
    krl_digest: String,
    krl: String,
    signature: String,
}
/// A revocation list with the authority's signature. Until
/// [`RevocationList::verify`] it is a claim.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "RevocationFields", into = "RevocationFields")]
pub struct RevocationList {
    statement: RevocationStatement,
    krl: Vec<u8>,
    signature: String,
}
impl TryFrom<RevocationFields> for RevocationList {
    type Error = Error;
    #[implements("FR-025-AC-3")]
    fn try_from(fields: RevocationFields) -> Result<Self> {
        let krl = STANDARD
            .decode(&fields.krl)
            .map_err(|_| refused("the revocation list is not base64"))?;
        if fields.version != RECORD_VERSION
            || !is_fingerprint(&fields.ca)
            || fields.number == 0
            || fields.issued_at >= fields.next_update
            || !is_digest(&fields.krl_digest)
            || digest(&krl) != fields.krl_digest
        {
            return Err(refused("the revocation list statement does not hold"));
        }
        Ok(Self {
            statement: RevocationStatement {
                version: fields.version,
                ca: fields.ca,
                number: fields.number,
                issued_at: fields.issued_at,
                next_update: fields.next_update,
                krl_digest: fields.krl_digest,
            },
            krl,
            signature: fields.signature,
        })
    }
}
impl From<RevocationList> for RevocationFields {
    fn from(list: RevocationList) -> Self {
        let statement = list.statement;
        Self {
            version: statement.version,
            ca: statement.ca,
            number: statement.number,
            issued_at: statement.issued_at,
            next_update: statement.next_update,
            krl_digest: statement.krl_digest,
            krl: STANDARD.encode(&list.krl),
            signature: list.signature,
        }
    }
}
impl RevocationList {
    #[cfg(any(feature = "ca", test))]
    pub(crate) const fn new(
        statement: RevocationStatement,
        krl: Vec<u8>,
        signature: String,
    ) -> Self {
        Self {
            statement,
            krl,
            signature,
        }
    }
    /// Decode bounded strict JSON whose list has the stated digest.
    #[implements("FR-025-AC-3")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::try_from(decode::<RevocationFields>(bytes, ErrorLayer::Policy)?)
    }
    /// The file form.
    #[cfg(any(feature = "ca", test))]
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).map_err(Error::json_at(ErrorLayer::Policy))
    }
    /// Number of the list; it only rises.
    pub const fn number(&self) -> u64 {
        self.statement.number
    }
    /// First instant at which the list is too old to use.
    pub const fn next_update(&self) -> u64 {
        self.statement.next_update
    }
    /// Check the authority's signature over the statement.
    #[implements("FR-025-AC-3")]
    pub fn verify(
        &self,
        authority: &CertificateAuthority,
        fingerprint: &str,
        tool: &OpenSsh,
    ) -> std::result::Result<(), NonApproval> {
        let refused = || invalid("revocation_list_signature");
        if self.statement.ca != fingerprint {
            return Err(refused());
        }
        let payload = self.statement.signing_bytes().map_err(|_| refused())?;
        let signer = format!(
            "{AUTHORITY_PRINCIPAL} namespaces=\"{REVOCATION_NAMESPACE}\" {}\n",
            authority.public_key
        );
        let seen = tool
            .observe_raw(
                &payload,
                self.signature.as_bytes(),
                REVOCATION_NAMESPACE,
                AUTHORITY_PRINCIPAL,
                signer.as_bytes(),
            )
            .map_err(judged("revocation_list_signature"))?;
        if !seen.principal_trusted || seen.fingerprint.as_deref() != Some(fingerprint) {
            return Err(refused());
        }
        Ok(())
    }
    fn require_current(&self, at: u64) -> Evidence<()> {
        if at < self.statement.issued_at {
            return Err(invalid("revocation_list_from_the_future"));
        }
        if at >= self.statement.next_update {
            return Err(NonApproval::new(Outcome::Expired, "revocation_list"));
        }
        Ok(())
    }
}

/// A certificate read under a known authority, before time and revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Inspected {
    authority: usize,
    facts: Facts,
    key: PublicKey,
}
impl Inspected {
    /// What a renewed certificate must leave unchanged.
    #[implements("FR-014-AC-7")]
    pub(crate) fn same_identity(&self, other: &Self) -> bool {
        self.authority == other.authority
            && self.facts.principal == other.facts.principal
            && self.facts.identity == other.facts.identity
            && self.key == other.key
    }
    pub(crate) const fn valid_until(&self) -> u64 {
        self.facts.valid_until
    }
}

/// The ownership adapter for certificates: a receiver's authority directory and
/// the tool that reads certificates.
#[derive(Debug)]
pub struct Certificates<'a> {
    directory: PathBuf,
    policy: OrganisationPolicy,
    policy_file: Option<Watched>,
    /// Fingerprint of each authority key, in policy order.
    fingerprints: Vec<String>,
    /// Lists given by value, for judging a recorded decision.
    lists: Option<Vec<RevocationList>>,
    tool: &'a OpenSsh,
}
impl<'a> Certificates<'a> {
    /// Read the receiver's policy and the fingerprints of its authorities.
    #[implements("FR-025-AC-4")]
    pub fn open(directory: &Path, tool: &'a OpenSsh) -> std::result::Result<Self, NonApproval> {
        let unreadable = |_| invalid("organisation_policy");
        check_private(directory, true, ErrorLayer::Policy).map_err(unreadable)?;
        let (bytes, watched) =
            Watched::read(&directory.join(ORGANISATION_FILE)).map_err(unreadable)?;
        let policy = OrganisationPolicy::decode(&bytes).map_err(unreadable)?;
        let mut opened = Self::with(policy, None, tool)?;
        opened.directory = directory.to_owned();
        opened.policy_file = Some(watched);
        Ok(opened)
    }
    /// The same over captured evidence, reading nothing from a directory.
    #[implements("FR-019-AC-6")]
    pub(crate) fn captured(
        policy: OrganisationPolicy,
        list: RevocationList,
        tool: &'a OpenSsh,
    ) -> Evidence<Self> {
        Self::with(policy, Some(vec![list]), tool)
    }
    fn with(
        policy: OrganisationPolicy,
        lists: Option<Vec<RevocationList>>,
        tool: &'a OpenSsh,
    ) -> Evidence<Self> {
        let fingerprints = policy
            .authorities()
            .iter()
            .map(|authority| authority_fingerprint(&authority.public_key, tool))
            .collect::<Evidence<Vec<_>>>()?;
        Ok(Self {
            directory: PathBuf::new(),
            policy,
            policy_file: None,
            fingerprints,
            lists,
            tool,
        })
    }
    /// The organisation policy in force.
    pub const fn policy(&self) -> &OrganisationPolicy {
        &self.policy
    }
    /// The name of the authority a certificate was inspected under.
    pub(crate) fn authority_name(&self, inspected: &Inspected) -> &str {
        &self.policy.authorities()[inspected.authority].name
    }
    /// The position of the authority with this key.
    fn position(&self, fingerprint: &str) -> Option<usize> {
        self.fingerprints
            .iter()
            .position(|known| known == fingerprint)
    }
    /// Read one certificate and its key, and check everything that neither the
    /// clock nor a revocation can change.
    #[implements("FR-025-AC-4", "FR-025-AC-5", "FR-019-AC-3")]
    pub(crate) fn inspect(&self, credential: &CertifiedCredential) -> Evidence<Inspected> {
        let (named_type, name, blob) =
            key_fields(&credential.public_key).ok_or_else(|| invalid("public_key"))?;
        if !one_line(&credential.certificate) {
            return Err(invalid("certificate"));
        }
        // An older tool cannot read a newer key type; that is no defect of the
        // certificate.
        self.tool.recognize(named_type).map_err(NonApproval::tool)?;
        let files = CredentialFiles::write(credential)?;
        let (key_type, fingerprint) = self
            .tool
            .observe_public_key(&files.public_key)
            .map_err(judged("public_key"))?;
        let mut command = self.tool.command();
        command.args(["-L", "-f"]).arg(&files.certificate);
        let (exit, stdout, _) = self.tool.capture(command).map_err(NonApproval::tool)?;
        if exit != Some(0) {
            return Err(invalid("certificate"));
        }
        let listing = String::from_utf8(stdout).map_err(|_| invalid("certificate"))?;
        let authority = signing_authority(&listing)
            .and_then(|ca| self.position(ca))
            .ok_or_else(|| invalid("unknown_authority"))?;
        let facts = Facts::read(&listing).ok_or_else(|| invalid("certificate_layout"))?;
        if facts.key_type != *key_type.get() || facts.fingerprint != *fingerprint.get() {
            return Err(invalid("certificate_of_another_key"));
        }
        let policy = &self.policy.authorities()[authority];
        if facts.identity.issuer != policy.issuer {
            return Err(invalid("wrong_issuer"));
        }
        let life = facts.valid_until.checked_sub(facts.valid_from);
        if life.is_none_or(|life| life == 0 || life > policy.maximum_life_seconds) {
            return Err(invalid("certificate_life"));
        }
        let identity = &facts.identity;
        keys::admit(
            identity.mode,
            identity.declared_class,
            identity.role,
            Some(facts.key_type),
        )
        .map_err(|_| invalid("key_not_allowed"))?;
        let key = PublicKey {
            role: identity.role,
            mode: identity.mode,
            key_type: facts.key_type,
            declared_class: identity.declared_class,
            fingerprint: facts.fingerprint.clone(),
            allowed_signers_line: canonical_line(&facts.principal, name, blob),
        };
        Ok(Inspected {
            authority,
            facts,
            key,
        })
    }
    /// The authority's list, checked and current, with the file it came from.
    #[implements("FR-025-AC-3")]
    fn revocations(
        &self,
        authority: usize,
        at: u64,
    ) -> Evidence<(RevocationList, Option<Watched>)> {
        let fingerprint = &self.fingerprints[authority];
        let policy = &self.policy.authorities()[authority];
        let (list, watched) = match &self.lists {
            Some(lists) => {
                let list = lists
                    .iter()
                    .find(|list| list.statement.ca == *fingerprint)
                    .ok_or_else(|| invalid("no_revocation_list"))?;
                (list.clone(), None)
            }
            None => {
                let (bytes, watched) = Watched::read(&list_path(&self.directory, &policy.name))
                    .map_err(|_| invalid("no_revocation_list"))?;
                let list =
                    RevocationList::decode(&bytes).map_err(|_| invalid("revocation_list"))?;
                (list, Some(watched))
            }
        };
        list.verify(policy, fingerprint, self.tool)?;
        list.require_current(at)?;
        Ok((list, watched))
    }
    /// The list that a key set is judged by, for a record of the decision.
    #[implements("FR-019-AC-6")]
    pub(crate) fn current_list(&self, keys: &CertifiedKeys, at: u64) -> Evidence<RevocationList> {
        let credential = keys.credentials.first().ok_or_else(|| invalid("no_key"))?;
        let inspected = self.inspect(credential)?;
        Ok(self.revocations(inspected.authority, at)?.0)
    }
    /// Ask OpenSSH whether the list names the certificate or its plain key.
    #[implements("FR-025-AC-3")]
    fn require_unrevoked(
        &self,
        list: &RevocationList,
        credential: &CertifiedCredential,
    ) -> Evidence<()> {
        let files = CredentialFiles::write(credential)?;
        let krl = files.directory.path().join("krl");
        write_new(&krl, &list.krl, ErrorLayer::Tool).map_err(NonApproval::tool)?;
        let mut command = self.tool.command();
        command
            .args(["-Q", "-f"])
            .arg(&krl)
            .arg(&files.certificate)
            .arg(&files.public_key);
        match self.tool.capture(command).map_err(NonApproval::tool)?.0 {
            Some(0) => Ok(()),
            Some(1) => Err(invalid("revoked")),
            _ => Err(invalid("revocation_list")),
        }
    }
    fn bind(&self, credential: &CertifiedCredential, at: u64) -> Evidence<Binding> {
        let Inspected {
            authority,
            facts,
            key,
        } = self.inspect(credential)?;
        let identity = facts.identity;
        let person = self.policy.subject(&identity.issuer, &identity.subject)?;
        if person.account_kind != identity.account_kind {
            return Err(invalid("conflicting_account_kind"));
        }
        if person.principal != facts.principal {
            return Err(invalid("wrong_principal"));
        }
        if at < facts.valid_from {
            return Err(invalid("certificate_not_yet_valid"));
        }
        if at >= facts.valid_until {
            return Err(NonApproval::new(Outcome::Expired, "certificate"));
        }
        let (list, list_file) = self.revocations(authority, at)?;
        self.require_unrevoked(&list, credential)?;
        let evidence = canonical(&(
            &credential.certificate,
            &credential.public_key,
            &list.statement.krl_digest,
        ))
        .map_err(|_| invalid("certificate"))?;
        Ok(Binding {
            provider: self.policy.provider_of(&identity.issuer),
            subject: identity.subject,
            account_kind: identity.account_kind,
            principal: facts.principal,
            device: identity.device,
            key,
            credential_digest: digest(credential.certificate.as_bytes()),
            valid_from: facts.valid_from.max(list.statement.issued_at),
            valid_until: facts.valid_until.min(list.statement.next_update),
            evidence_digest: digest(&evidence),
            watched: self.policy_file.iter().cloned().chain(list_file).collect(),
        })
    }
    /// Resolve every key of a set and compare the result with the claim.
    #[implements("FR-014-AC-6", "FR-025-AC-6")]
    pub(crate) fn resolve_set(&self, keys: &CertifiedKeys, at: u64) -> Evidence<Vec<Binding>> {
        let bindings = keys
            .credentials
            .iter()
            .map(|credential| self.bind(credential, at))
            .collect::<Evidence<Vec<_>>>()?;
        let claimed = keys
            .enrollment
            .keys()
            .iter()
            .zip(&bindings)
            .all(|(key, binding)| {
                *key == binding.key && keys.enrollment.principal() == binding.principal
            });
        if !claimed {
            return Err(invalid("claimed_keys_differ"));
        }
        Ok(bindings)
    }
}
impl KeyOwnership for Certificates<'_> {
    #[implements("FR-019-AC-3", "FR-025-AC-4")]
    fn resolve(
        &self,
        credential: &Credential<'_>,
        at: u64,
        expected_subject: Option<&str>,
    ) -> std::result::Result<Binding, NonApproval> {
        let Credential::Certificate {
            certificate,
            public_key,
        } = *credential
        else {
            return Err(NonApproval::new(Outcome::Unsupported, "not_a_certificate"));
        };
        let binding = self.bind(
            &CertifiedCredential {
                certificate: certificate.to_owned(),
                public_key: public_key.to_owned(),
            },
            at,
        )?;
        if expected_subject.is_some_and(|subject| subject != binding.subject) {
            return Err(invalid("another_subject"));
        }
        Ok(binding)
    }
}

/// A certificate and its key as files for the tool.
struct CredentialFiles {
    directory: tempfile::TempDir,
    certificate: PathBuf,
    public_key: PathBuf,
}
impl CredentialFiles {
    fn write(credential: &CertifiedCredential) -> Evidence<Self> {
        let directory = tempfile::tempdir()
            .map_err(|error| NonApproval::tool(Error::io_at(ErrorLayer::Tool)(error)))?;
        let certificate = directory.path().join("certificate.pub");
        let public_key = directory.path().join("key.pub");
        for (path, line) in [
            (&certificate, &credential.certificate),
            (&public_key, &credential.public_key),
        ] {
            write_new(path, format!("{line}\n").as_bytes(), ErrorLayer::Tool)
                .map_err(NonApproval::tool)?;
        }
        Ok(Self {
            directory,
            certificate,
            public_key,
        })
    }
}

/// The fingerprint of an authority key, whose type must not be a rejected one.
pub(crate) fn authority_fingerprint(public_key: &str, tool: &OpenSsh) -> Evidence<String> {
    let directory = tempfile::tempdir()
        .map_err(|error| NonApproval::tool(Error::io_at(ErrorLayer::Tool)(error)))?;
    let path = directory.path().join("authority.pub");
    write_new(
        &path,
        format!("{public_key}\n").as_bytes(),
        ErrorLayer::Tool,
    )
    .map_err(NonApproval::tool)?;
    let (key_type, fingerprint) = tool
        .observe_public_key(&path)
        .map_err(judged("authority_key"))?;
    if key_type.get().tier() == Tier::Rejected {
        return Err(invalid("authority_key"));
    }
    Ok(fingerprint.get().clone())
}

fn list_path(directory: &Path, authority: &str) -> PathBuf {
    directory.join(format!("revocations-{authority}.json"))
}
fn directory_lock(directory: &Path) -> Result<FileLock> {
    lock_file(&directory.join("lock"), ErrorLayer::Policy)
}
/// The revocation list an authority directory now holds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InstalledRevocations {
    /// Name of the authority in the receiver's policy.
    pub authority: String,
    /// Number of the list.
    pub number: u64,
    /// First instant at which the list is too old to use.
    pub next_update: u64,
}
/// Install an authority's list in a receiver's authority directory. A list that
/// is not signed, not current or older than the installed one refuses.
#[implements("FR-025-AC-3")]
pub fn install_revocations(
    directory: &Path,
    file: &Path,
    tool: &OpenSsh,
    now: u64,
) -> Result<InstalledRevocations> {
    let authorities = Certificates::open(directory, tool)?;
    let bytes = read_bounded(file, ErrorLayer::Request)?;
    let list = RevocationList::decode(&bytes).map_err(|error| error.at(ErrorLayer::Request))?;
    let position = authorities
        .position(&list.statement.ca)
        .ok_or_else(|| invalid("unknown_authority"))?;
    let authority = &authorities.policy.authorities()[position];
    list.verify(authority, &authorities.fingerprints[position], tool)?;
    list.require_current(now)?;
    let report = InstalledRevocations {
        authority: authority.name.clone(),
        number: list.number(),
        next_update: list.next_update(),
    };
    let path = list_path(directory, &authority.name);
    let _lock = directory_lock(directory)?;
    if std::fs::symlink_metadata(&path).is_ok() {
        let installed = read_private(&path, ErrorLayer::Policy)
            .and_then(|bytes| RevocationList::decode(&bytes))
            .map_err(|_| {
                Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Policy,
                    "the installed revocation list is damaged; remove it by hand",
                )
            })?;
        if installed == list {
            return Ok(report);
        }
        if installed.number() >= list.number() {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Policy,
                "the revocation list is not newer than the installed one",
            ));
        }
    }
    atomic_write(&path, &bytes, ErrorLayer::Policy)?;
    Ok(report)
}
