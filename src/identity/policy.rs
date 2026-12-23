// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Whom a receiver trusts, and through what: one organisation policy that every
//! identity adapter is judged by.
use std::collections::BTreeSet;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use super::evidence::{NonApproval, Outcome};
use crate::authenticator::AuthenticatorClass;
use crate::grading::PurposeKind;
use crate::keys::{self, KeyRole, SignerMode};
use crate::statement::{canonical, decode, digest, validate_atom, validate_text};
use crate::{Error, ErrorCode, ErrorLayer, Result};

const POLICY_VERSION: u32 = 1;
/// Largest policy file, in bytes.
const MAX_POLICY: usize = 262_144;
/// Longest life a policy may give a certificate or an intake record.
const MAX_LIFE: u64 = 366 * 24 * 60 * 60;
/// The context class that states that nobody authenticated for this login.
const UNAUTHENTICATED: &str = "0";

fn refused(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Policy, message)
}

/// One provider as its organisation configured it. The issuer carries the
/// tenant, so equal subjects of two issuers are two people.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Provider {
    /// The organisation whose policy names the issuer.
    pub organisation: String,
    /// Exact issuer identifier.
    pub issuer: String,
}

/// Who or what an account belongs to.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    /// A person.
    Human,
    /// A bot, service or agent.
    Nonhuman,
    /// Nobody classified it.
    Unknown,
}
impl AccountKind {
    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Nonhuman => "nonhuman",
            Self::Unknown => "unknown",
        }
    }
}

/// What a provider is configured to answer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Resolve a key to a person.
    Ownership,
    /// Ask a person to approve on another device.
    Approval,
}
/// A nonempty set of capabilities.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "Vec<Capability>")]
pub struct Capabilities(Vec<Capability>);
impl TryFrom<Vec<Capability>> for Capabilities {
    type Error = Error;
    #[implements("FR-019-AC-1")]
    fn try_from(values: Vec<Capability>) -> Result<Self> {
        let repeated = values
            .iter()
            .enumerate()
            .any(|(index, value)| values[..index].contains(value));
        if values.is_empty() || repeated {
            return Err(refused("a provider needs each of its capabilities once"));
        }
        Ok(Self(values))
    }
}
impl Capabilities {
    /// Whether the provider may be asked for this.
    pub fn contains(&self, capability: Capability) -> bool {
        self.0.contains(&capability)
    }
}

/// A token signature algorithm a policy may allow. No symmetric algorithm has a
/// name here.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TokenAlgorithm {
    /// ECDSA P-256 with SHA-256.
    #[serde(rename = "ES256")]
    Es256,
    /// RSA PKCS #1 v1.5 with SHA-256.
    #[serde(rename = "RS256")]
    Rs256,
    /// RSA-PSS with SHA-256.
    #[serde(rename = "PS256")]
    Ps256,
    /// Ed25519.
    #[serde(rename = "EdDSA")]
    EdDsa,
}

/// How tokens of one issuer are judged.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPolicy {
    /// Exact issuer identifier.
    pub issuer: String,
    /// The client a token must be made for.
    pub audience: String,
    /// Allowed signature algorithms.
    pub algorithms: Vec<TokenAlgorithm>,
    /// The authentication context a login must state.
    pub acr: String,
    /// How long one intake proves ownership.
    pub freshness_seconds: u64,
    /// What the provider may be asked.
    pub capabilities: Capabilities,
}

/// One certificate authority and the login whose people it certifies.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateAuthority {
    /// Name of the authority; it names its revocation file.
    pub name: String,
    /// The issuer whose subjects it certifies.
    pub issuer: String,
    /// The authority's public key line, without a comment.
    pub public_key: String,
    /// Longest life of a certificate.
    pub maximum_life_seconds: u64,
}

/// One combination of facts a subject's key may have.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedKey {
    /// Part the key plays.
    pub role: KeyRole,
    /// Signer mode.
    pub mode: SignerMode,
    /// Declared authenticator class.
    pub declared_class: AuthenticatorClass,
}

/// One account, who classified it and what it may approve.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectPolicy {
    /// Exact issuer identifier.
    pub issuer: String,
    /// Stable subject identifier within the issuer.
    pub subject: String,
    /// The local principal it signs as.
    pub principal: String,
    /// The receiver's classification.
    pub account_kind: AccountKind,
    /// Who decided the classification.
    pub classified_by: String,
    /// What it may approve.
    pub purposes: Vec<PurposeKind>,
    /// Which keys it may use.
    pub keys: Vec<AllowedKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFields {
    version: u32,
    organisation: String,
    revision: u64,
    providers: Vec<ProviderPolicy>,
    authorities: Vec<CertificateAuthority>,
    subjects: Vec<SubjectPolicy>,
}
/// One immutable revision of an organisation's trust, checked as a whole.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "PolicyFields")]
pub struct OrganisationPolicy {
    version: u32,
    organisation: String,
    revision: u64,
    providers: Vec<ProviderPolicy>,
    authorities: Vec<CertificateAuthority>,
    subjects: Vec<SubjectPolicy>,
}

fn unique<T: Ord>(values: impl Iterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    let mut unique = true;
    for value in values {
        unique &= seen.insert(value);
    }
    unique
}
fn atom(text: &str) -> Result<()> {
    validate_atom(text).map_err(|error| error.at(ErrorLayer::Policy))
}
impl ProviderPolicy {
    #[implements("FR-022-AC-3")]
    fn check(&self) -> Result<()> {
        atom(&self.issuer)?;
        atom(&self.audience)?;
        atom(&self.acr)?;
        if self.acr == UNAUTHENTICATED {
            return Err(refused("acr 0 states that nobody authenticated"));
        }
        let repeated = self
            .algorithms
            .iter()
            .enumerate()
            .any(|(index, value)| self.algorithms[..index].contains(value));
        if self.algorithms.is_empty() || repeated {
            return Err(refused("a provider needs each of its algorithms once"));
        }
        if !(1..=MAX_LIFE).contains(&self.freshness_seconds) {
            return Err(refused("a freshness limit is 1 second to 366 days"));
        }
        Ok(())
    }
}
impl CertificateAuthority {
    fn check(&self) -> Result<()> {
        atom(&self.issuer)?;
        let name = self.name.as_bytes();
        if name.is_empty()
            || name.len() > 64
            || !name
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(refused(
                "an authority name is lower-case letters, digits and '-'",
            ));
        }
        let mut fields = self.public_key.split(' ');
        let shaped = matches!(
            (fields.next(), fields.next(), fields.next()),
            (Some(kind), Some(key), None) if !kind.is_empty() && !key.is_empty()
        );
        if !shaped
            || self.public_key.len() > 16_384
            || !self.public_key.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(refused(
                "an authority key is one public key line, no comment",
            ));
        }
        if !(1..=MAX_LIFE).contains(&self.maximum_life_seconds) {
            return Err(refused("a certificate life is 1 second to 366 days"));
        }
        Ok(())
    }
}
impl SubjectPolicy {
    fn check(&self) -> Result<()> {
        atom(&self.issuer)?;
        atom(&self.subject)?;
        atom(&self.principal)?;
        validate_text(&self.classified_by).map_err(|error| error.at(ErrorLayer::Policy))?;
        if self.purposes.is_empty() || !unique(self.purposes.iter().map(|kind| kind.as_str())) {
            return Err(refused("a subject needs each of its purposes once"));
        }
        // A combination no key type has would silently never match.
        let admitted = self
            .keys
            .iter()
            .all(|key| keys::admit(key.mode, key.declared_class, key.role, None).is_ok());
        if self.keys.is_empty() || !admitted {
            return Err(refused(
                "a subject's key names an impossible role, mode and class",
            ));
        }
        Ok(())
    }
    /// Whether the policy lists exactly this combination.
    #[implements("FR-025-AC-6")]
    pub fn allows(&self, role: KeyRole, mode: SignerMode, class: AuthenticatorClass) -> bool {
        self.keys
            .iter()
            .any(|key| key.role == role && key.mode == mode && key.declared_class == class)
    }
}
impl TryFrom<PolicyFields> for OrganisationPolicy {
    type Error = Error;
    #[implements("FR-019-AC-2", "FR-022-AC-3")]
    fn try_from(fields: PolicyFields) -> Result<Self> {
        if fields.version != POLICY_VERSION || fields.revision == 0 {
            return Err(refused(
                "unsupported organisation policy version or revision",
            ));
        }
        atom(&fields.organisation)?;
        fields
            .providers
            .iter()
            .try_for_each(ProviderPolicy::check)?;
        fields
            .authorities
            .iter()
            .try_for_each(CertificateAuthority::check)?;
        fields.subjects.iter().try_for_each(SubjectPolicy::check)?;
        let one_human = unique(
            fields
                .subjects
                .iter()
                .filter(|subject| subject.account_kind == AccountKind::Human)
                .flat_map(|subject| {
                    subject
                        .purposes
                        .iter()
                        .map(|purpose| (subject.principal.as_str(), purpose.as_str()))
                }),
        );
        if fields.subjects.is_empty()
            || !one_human
            || !unique(fields.providers.iter().map(|entry| entry.issuer.as_str()))
            || !unique(fields.authorities.iter().map(|entry| entry.name.as_str()))
            || !unique(
                fields
                    .authorities
                    .iter()
                    .map(|entry| entry.public_key.as_str()),
            )
            || !unique(
                fields
                    .subjects
                    .iter()
                    .map(|entry| (entry.issuer.as_str(), entry.subject.as_str())),
            )
        {
            return Err(refused(
                "an organisation policy names an issuer, authority, account or a principal's human twice",
            ));
        }
        Ok(Self {
            version: fields.version,
            organisation: fields.organisation,
            revision: fields.revision,
            providers: fields.providers,
            authorities: fields.authorities,
            subjects: fields.subjects,
        })
    }
}
impl OrganisationPolicy {
    /// Decode bounded strict JSON.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_POLICY {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Policy,
                "organisation policy exceeds 256 KiB",
            ));
        }
        Self::try_from(decode::<PolicyFields>(bytes, ErrorLayer::Policy)?)
    }
    /// Digest of the decoded meaning. It stands for the revision in records.
    pub fn digest(&self) -> Result<String> {
        canonical(self)
            .map(|bytes| digest(&bytes))
            .map_err(|error| error.at(ErrorLayer::Policy))
    }
    /// The organisation's name.
    pub fn organisation(&self) -> &str {
        &self.organisation
    }
    /// The revision the receiver numbered.
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// The certificate authorities.
    pub fn authorities(&self) -> &[CertificateAuthority] {
        &self.authorities
    }
    /// The accounts.
    pub fn subjects(&self) -> &[SubjectPolicy] {
        &self.subjects
    }
    /// One authority by its name.
    pub fn authority(&self, name: &str) -> Option<&CertificateAuthority> {
        self.authorities.iter().find(|entry| entry.name == name)
    }
    /// One provider by its exact issuer.
    pub fn provider(&self, issuer: &str) -> Option<&ProviderPolicy> {
        self.providers.iter().find(|entry| entry.issuer == issuer)
    }
    /// The identity of an issuer within this organisation.
    pub fn provider_of(&self, issuer: &str) -> Provider {
        Provider {
            organisation: self.organisation.clone(),
            issuer: issuer.to_owned(),
        }
    }
    /// The account with exactly this issuer and subject. Names and addresses are
    /// never compared.
    #[implements("FR-019-AC-2")]
    pub fn subject(
        &self,
        issuer: &str,
        subject: &str,
    ) -> std::result::Result<&SubjectPolicy, NonApproval> {
        self.subjects
            .iter()
            .find(|entry| entry.issuer == issuer && entry.subject == subject)
            .ok_or_else(|| NonApproval::new(Outcome::Invalid, "unknown_subject"))
    }
    /// The one human of `principal` for `purpose`, when it is this account.
    #[implements("FR-019-AC-2")]
    pub fn human(
        &self,
        issuer: &str,
        subject: &str,
        principal: &str,
        purpose: PurposeKind,
    ) -> std::result::Result<&SubjectPolicy, NonApproval> {
        let entry = self.subject(issuer, subject)?;
        if entry.account_kind != AccountKind::Human {
            return Err(NonApproval::new(Outcome::Invalid, "not_human"));
        }
        if entry.principal != principal {
            return Err(NonApproval::new(Outcome::Invalid, "wrong_principal"));
        }
        if !entry.purposes.contains(&purpose) {
            return Err(NonApproval::new(Outcome::Invalid, "purpose_not_allowed"));
        }
        Ok(entry)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ix_trace_rs::trace;
    use serde_json::{json, Value};

    use super::*;

    pub(crate) const ISSUER: &str = "https://login.example/realms/signet";
    pub(crate) const PERSON: &str = "0b9d6a52-6a8e-4d6e-9d0d-000000000001";

    /// A policy with one person, one bot, one provider and one authority.
    pub(crate) fn document() -> Value {
        json!({
            "version": 1,
            "organisation": "example",
            "revision": 1,
            "providers": [{
                "issuer": ISSUER,
                "audience": "signet-ca",
                "algorithms": ["ES256"],
                "acr": "1",
                "freshness_seconds": 86400,
                "capabilities": ["ownership"],
            }],
            "authorities": [{
                "name": "main",
                "issuer": ISSUER,
                "public_key": "ssh-ed25519 AAAA",
                "maximum_life_seconds": 2_592_000,
            }],
            "subjects": [
                {
                    "issuer": ISSUER,
                    "subject": PERSON,
                    "principal": "operator",
                    "account_kind": "human",
                    "classified_by": "staff register",
                    "purposes": ["cli_approval", "release"],
                    "keys": [
                        {"role": "primary", "mode": "software", "declared_class": "software"},
                        {"role": "primary", "mode": "yubikey_uv", "declared_class": "yubikey_fido2"},
                        {
                            "role": "primary",
                            "mode": "macos_native",
                            "declared_class": "macos_se_biometric",
                        },
                        {"role": "companion", "mode": "software", "declared_class": "software"},
                    ],
                },
                {
                    "issuer": ISSUER,
                    "subject": "service-1",
                    "principal": "operator",
                    "account_kind": "nonhuman",
                    "classified_by": "staff register",
                    "purposes": ["cli_approval"],
                    "keys": [
                        {"role": "primary", "mode": "software", "declared_class": "software"},
                    ],
                },
            ],
        })
    }
    fn load(document: &Value) -> Result<OrganisationPolicy> {
        OrganisationPolicy::decode(&serde_json::to_vec(document).unwrap())
    }
    pub(crate) fn policy() -> OrganisationPolicy {
        load(&document()).unwrap()
    }

    #[test]
    #[trace("FR-019-AC-1", "FR-019-AC-2", "FR-022-AC-1", "FR-022-AC-3")]
    fn a_policy_that_could_be_misread_does_not_load() {
        load(&document()).unwrap();
        let changes: [(&str, fn(&mut Value)); 15] = [
            ("no capability", |v| {
                v["providers"][0]["capabilities"] = json!([]);
            }),
            ("unauthenticated acr", |v| {
                v["providers"][0]["acr"] = json!("0");
            }),
            ("no acr", |v| v["providers"][0]["acr"] = json!("")),
            ("symmetric algorithm", |v| {
                v["providers"][0]["algorithms"] = json!(["HS256"]);
            }),
            ("algorithm none", |v| {
                v["providers"][0]["algorithms"] = json!(["none"]);
            }),
            ("no algorithm", |v| {
                v["providers"][0]["algorithms"] = json!([]);
            }),
            ("echo claim setting", |v| {
                v["providers"][0]["message_claim"] = json!("request_message");
            }),
            ("one issuer twice", |v| {
                let copy = v["providers"][0].clone();
                v["providers"].as_array_mut().unwrap().push(copy);
            }),
            ("one account twice", |v| {
                let copy = v["subjects"][0].clone();
                v["subjects"].as_array_mut().unwrap().push(copy);
            }),
            ("two humans for one principal", |v| {
                v["subjects"][1]["account_kind"] = json!("human");
            }),
            ("no account", |v| v["subjects"] = json!([])),
            ("impossible key", |v| {
                v["subjects"][0]["keys"][0]["mode"] = json!("yubikey_uv");
            }),
            ("authority name with a path", |v| {
                v["authorities"][0]["name"] = json!("../main");
            }),
            ("authority key with a comment", |v| {
                v["authorities"][0]["public_key"] = json!("ssh-ed25519 AAAA someone");
            }),
            ("version", |v| v["version"] = json!(2)),
        ];
        for (name, change) in changes {
            let mut changed = document();
            change(&mut changed);
            assert_eq!(
                load(&changed).expect_err(name).layer,
                ErrorLayer::Policy,
                "{name}"
            );
        }
    }

    #[test]
    #[trace("FR-019-AC-2")]
    fn only_the_exact_human_account_of_the_principal_and_purpose_is_found() {
        let policy = policy();
        let purpose = PurposeKind::CliApproval;
        let reason = |issuer, subject, principal, purpose| {
            policy
                .human(issuer, subject, principal, purpose)
                .map(|found| found.subject.clone())
                .map_err(|refused| refused.reasons().to_vec())
        };
        assert_eq!(
            reason(ISSUER, PERSON, "operator", purpose),
            Ok(PERSON.to_owned())
        );
        for (issuer, subject, principal, purpose, expected) in [
            (ISSUER, "service-1", "operator", purpose, "not_human"),
            (ISSUER, "operator", "operator", purpose, "unknown_subject"),
            (
                "https://login.example/realms/other",
                PERSON,
                "operator",
                purpose,
                "unknown_subject",
            ),
            (ISSUER, PERSON, "someone", purpose, "wrong_principal"),
            (
                ISSUER,
                PERSON,
                "operator",
                PurposeKind::EaApproval,
                "purpose_not_allowed",
            ),
        ] {
            assert_eq!(
                reason(issuer, subject, principal, purpose),
                Err(vec![expected])
            );
        }
    }
}
