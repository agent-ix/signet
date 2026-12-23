// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What an identity adapter returns about a key: a [`Binding`] or a
//! [`NonApproval`]. Neither is an approval; the verifier decides.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;

use super::policy::{AccountKind, OrganisationPolicy, Provider};
use super::ReceiverEnrollment;
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::{PublicEnrollment, PublicKey};
use crate::grading::PurposeKind;
use crate::keys::{KeyRole, SignerMode};
use crate::session::read_private;
use crate::statement::digest;
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Why an adapter returned no evidence. None of these approves, and none
/// selects another provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The provider has no such operation.
    Unsupported,
    /// The provider or tool could not be asked.
    Unavailable,
    /// More than one answer fits.
    Ambiguous,
    /// The evidence does not hold.
    Invalid,
    /// The person or the provider refused.
    Denied,
    /// The evidence or the request ended.
    Expired,
}
impl Outcome {
    /// Every outcome.
    pub const ALL: &'static [Self] = &[
        Self::Unsupported,
        Self::Unavailable,
        Self::Ambiguous,
        Self::Invalid,
        Self::Denied,
        Self::Expired,
    ];
    /// Stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Ambiguous => "ambiguous",
            Self::Invalid => "invalid",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// An outcome with the reasons it names. It holds no provider text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonApproval {
    outcome: Outcome,
    reasons: Vec<&'static str>,
    layer: ErrorLayer,
}
impl NonApproval {
    /// An outcome with one reason.
    pub fn new(outcome: Outcome, reason: &'static str) -> Self {
        Self::because(outcome, &[reason])
    }
    /// An outcome with every reason that applies.
    pub fn because(outcome: Outcome, reasons: &[&'static str]) -> Self {
        Self {
            outcome,
            reasons: reasons.to_vec(),
            layer: ErrorLayer::Policy,
        }
    }
    /// The selected OpenSSH could not answer.
    pub(crate) fn tool(_: Error) -> Self {
        Self {
            outcome: Outcome::Unavailable,
            reasons: vec!["tool"],
            layer: ErrorLayer::Tool,
        }
    }
    /// The outcome.
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }
    /// Stable reason names.
    pub fn reasons(&self) -> &[&'static str] {
        &self.reasons
    }
}
impl std::fmt::Display for NonApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.outcome.as_str(), self.reasons.join(", "))
    }
}
impl std::error::Error for NonApproval {}
impl From<NonApproval> for Error {
    #[implements("FR-014-AC-6")]
    fn from(refused: NonApproval) -> Self {
        let code = match (refused.layer, refused.outcome) {
            (ErrorLayer::Tool, _) | (_, Outcome::Unsupported) => ErrorCode::Unavailable,
            _ => ErrorCode::Policy,
        };
        Self::new(
            code,
            refused.layer,
            format!("identity evidence refused ({refused})"),
        )
    }
}

/// A file an answer depended on, as it was when it was read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Watched {
    path: PathBuf,
    digest: String,
}
impl Watched {
    /// Read a private file and remember its digest.
    pub(crate) fn read(path: &Path) -> Result<(Vec<u8>, Self)> {
        let bytes = read_private(path, ErrorLayer::Policy)?;
        let watched = Self {
            path: path.to_owned(),
            digest: digest(&bytes),
        };
        Ok((bytes, watched))
    }
    fn unchanged(&self) -> bool {
        read_private(&self.path, ErrorLayer::Policy)
            .is_ok_and(|bytes| digest(&bytes) == self.digest)
    }
}

/// Who controls one exact key, for a stated time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub(crate) provider: Provider,
    pub(crate) subject: String,
    pub(crate) account_kind: AccountKind,
    pub(crate) principal: String,
    pub(crate) device: String,
    pub(crate) key: PublicKey,
    pub(crate) credential_digest: String,
    pub(crate) valid_from: u64,
    pub(crate) valid_until: u64,
    pub(crate) evidence_digest: String,
    pub(crate) watched: Vec<Watched>,
}
impl Binding {
    /// The provider the evidence came from.
    pub const fn provider(&self) -> &Provider {
        &self.provider
    }
    /// Stable subject identifier.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// What the evidence says the account is.
    pub const fn account_kind(&self) -> AccountKind {
        self.account_kind
    }
    /// The local principal the evidence names.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// The device name. It decides nothing.
    pub fn device(&self) -> &str {
        &self.device
    }
    /// The key's public facts.
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }
    /// Part the key plays.
    pub const fn role(&self) -> KeyRole {
        self.key.role
    }
    /// The signer mode agreed when the key was enrolled.
    pub const fn mode(&self) -> SignerMode {
        self.key.mode
    }
    /// The class the person declared, when the evidence states one.
    pub const fn declared_class(&self) -> Option<AuthenticatorClass> {
        Some(self.key.declared_class)
    }
    /// Digest of the exact credential bytes.
    pub fn credential_digest(&self) -> &str {
        &self.credential_digest
    }
    /// First instant the evidence covers.
    pub const fn valid_from(&self) -> u64 {
        self.valid_from
    }
    /// First instant after the evidence ended.
    pub const fn valid_until(&self) -> u64 {
        self.valid_until
    }
    /// Digest of the evidence the answer rests on.
    pub fn evidence_digest(&self) -> &str {
        &self.evidence_digest
    }

    /// Turn the Bindings of one key set into receiver trust for one purpose. The
    /// result ends with the shortest Binding and names every file behind it.
    #[implements(
        "FR-019-AC-2",
        "FR-019-AC-3",
        "FR-025-AC-5",
        "FR-025-AC-6",
        "FR-025-AC-7"
    )]
    pub fn enrollment(
        bindings: &[Self],
        policy: &OrganisationPolicy,
        principal: &str,
        purpose: PurposeKind,
    ) -> std::result::Result<ReceiverEnrollment, NonApproval> {
        let invalid = |reason| NonApproval::new(Outcome::Invalid, reason);
        let first = bindings.first().ok_or_else(|| invalid("no_key"))?;
        if first.provider.organisation != policy.organisation() {
            return Err(invalid("wrong_organisation"));
        }
        let one_person = bindings.iter().all(|binding| {
            binding.provider == first.provider
                && binding.subject == first.subject
                && binding.principal == first.principal
                && binding.device == first.device
        });
        if !one_person {
            return Err(invalid("keys_of_two_identities"));
        }
        if bindings
            .iter()
            .any(|binding| binding.account_kind != AccountKind::Human)
        {
            return Err(invalid("not_human"));
        }
        if first.principal != principal {
            return Err(invalid("wrong_principal"));
        }
        let person = policy.human(&first.provider.issuer, &first.subject, principal, purpose)?;
        if !bindings.iter().all(|binding| {
            person.allows(
                binding.key.role,
                binding.key.mode,
                binding.key.declared_class,
            )
        }) {
            return Err(invalid("key_not_allowed"));
        }
        let public = PublicEnrollment::new(
            principal,
            bindings.iter().map(|binding| binding.key.clone()).collect(),
        )
        .map_err(|_| invalid("key_set"))?;
        let valid_from = bindings.iter().map(|b| b.valid_from).max().unwrap_or(0);
        let valid_until = bindings.iter().map(|b| b.valid_until).min().unwrap_or(0);
        let mut watched: Vec<Watched> = Vec::new();
        for file in bindings.iter().flat_map(|binding| &binding.watched) {
            if !watched.contains(file) {
                watched.push(file.clone());
            }
        }
        ReceiverEnrollment::resolved(
            &public,
            Resolved {
                purpose,
                valid_from,
                valid_until,
                watched,
            },
        )
        .map_err(|_| invalid("key_set"))
    }
}

/// The limits of trust that came from Bindings.
#[derive(Clone, Debug)]
pub(crate) struct Resolved {
    pub(crate) purpose: PurposeKind,
    pub(crate) valid_from: u64,
    pub(crate) valid_until: u64,
    pub(crate) watched: Vec<Watched>,
}
/// Where receiver trust came from, and so when it ends.
#[derive(Clone, Debug)]
pub(crate) enum Basis {
    /// The receiver's own policy directory or an enrollment it selected.
    Stored,
    /// Identity evidence.
    Resolved(Resolved),
    /// A record of an earlier decision. It can be judged and never consumed.
    Recorded {
        /// The purpose decided then.
        purpose: PurposeKind,
        /// The instant of the decision.
        at: u64,
    },
}
fn ended(message: &'static str) -> Error {
    Error::new(ErrorCode::Policy, ErrorLayer::Policy, message)
}
impl Basis {
    /// Refuse another purpose, and an instant the trust does not cover.
    #[implements("FR-025-AC-7", "FR-017-AC-6")]
    pub(crate) fn require_current(&self, purpose: PurposeKind, now: u64) -> Result<()> {
        let (for_purpose, covers) = match self {
            Self::Stored => return Ok(()),
            Self::Resolved(limits) => (
                limits.purpose,
                (limits.valid_from..limits.valid_until).contains(&now),
            ),
            Self::Recorded { purpose, at } => (*purpose, *at == now),
        };
        if for_purpose != purpose {
            return Err(ended(
                "the approver's keys were resolved for another purpose",
            ));
        }
        if !covers {
            return Err(ended("the evidence for the approver's keys is not current"));
        }
        Ok(())
    }
    /// The check of the commit: still current, and every file unchanged.
    #[implements("FR-025-AC-7", "FR-002-AC-5", "FR-019-AC-6")]
    pub(crate) fn require_committable(&self, purpose: PurposeKind, now: u64) -> Result<()> {
        self.require_current(purpose, now)?;
        match self {
            Self::Stored => Ok(()),
            Self::Resolved(limits) if limits.watched.iter().all(Watched::unchanged) => Ok(()),
            Self::Resolved(_) => Err(ended(
                "the evidence for the approver's keys changed; resolve it again",
            )),
            Self::Recorded { .. } => Err(ended("a recorded decision accepts nothing")),
        }
    }
}

/// What a caller holds about one key.
#[derive(Clone, Copy, Debug)]
pub enum Credential<'a> {
    /// A plain public key line.
    Key {
        /// Key type name and key, one line.
        public_key: &'a str,
    },
    /// A certificate, and the public key line it cannot yield itself.
    Certificate {
        /// The certificate, one line.
        certificate: &'a str,
        /// The certified key, one line.
        public_key: &'a str,
    },
}

/// An adapter that says who controls a key.
pub trait KeyOwnership {
    /// Resolve one exact credential at the receiver's instant.
    fn resolve(
        &self,
        credential: &Credential<'_>,
        at: u64,
        expected_subject: Option<&str>,
    ) -> std::result::Result<Binding, NonApproval>;
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::super::policy::tests::{policy, ISSUER, PERSON};
    use super::*;
    use crate::identity::canonical_line;
    use crate::keys::KeyType;
    use crate::session::{private_dir, write_new};

    fn key(role: KeyRole, mode: SignerMode, filler: &str) -> PublicKey {
        let (key_type, declared_class) = match (role, mode) {
            (KeyRole::Companion, _) => (KeyType::COMPANION, AuthenticatorClass::Software),
            (KeyRole::Primary, SignerMode::Software) => {
                (KeyType::Ed25519, AuthenticatorClass::Software)
            }
            (KeyRole::Primary, SignerMode::MacosNative) => {
                (KeyType::EcdsaSk, AuthenticatorClass::MacosSeBiometric)
            }
            (KeyRole::Primary, _) => (KeyType::Ed25519Sk, AuthenticatorClass::YubikeyFido2),
        };
        PublicKey {
            role,
            mode,
            key_type,
            declared_class,
            fingerprint: format!("SHA256:{}A", filler.repeat(42)),
            allowed_signers_line: canonical_line("operator", key_type.public_names()[0], "AAAA"),
        }
    }
    fn binding(key: PublicKey) -> Binding {
        Binding {
            provider: policy().provider_of(ISSUER),
            subject: PERSON.into(),
            account_kind: AccountKind::Human,
            principal: "operator".into(),
            device: "laptop-1".into(),
            key,
            credential_digest: digest(b"credential"),
            valid_from: 100,
            valid_until: 200,
            evidence_digest: digest(b"evidence"),
            watched: Vec::new(),
        }
    }
    fn enroll(bindings: &[Binding]) -> std::result::Result<ReceiverEnrollment, NonApproval> {
        Binding::enrollment(bindings, &policy(), "operator", PurposeKind::CliApproval)
    }

    #[test]
    #[trace("FR-025-AC-6", "FR-025-AC-5", "FR-019-AC-2")]
    fn a_key_set_is_one_identity_in_signing_order_under_the_companion_rules() {
        let primary = || binding(key(KeyRole::Primary, SignerMode::YubikeyUv, "a"));
        let companion = || binding(key(KeyRole::Companion, SignerMode::Software, "b"));
        let set = enroll(&[companion(), primary()]).unwrap();
        assert_eq!(set.principal(), "operator");
        assert_eq!(set.primary_mode(), SignerMode::YubikeyUv);

        let changed = |change: fn(&mut Binding)| {
            let mut other = companion();
            change(&mut other);
            other
        };
        for (set, reason) in [
            (vec![], "no_key"),
            (vec![primary(), companion()], "key_set"),
            (vec![companion()], "key_set"),
            (
                vec![changed(|b| b.subject = "other".into()), primary()],
                "keys_of_two_identities",
            ),
            (
                vec![changed(|b| b.device = "other".into()), primary()],
                "keys_of_two_identities",
            ),
            (
                vec![
                    changed(|b| b.provider.issuer = "https://other.example".into()),
                    primary(),
                ],
                "keys_of_two_identities",
            ),
            (
                vec![
                    changed(|b| b.account_kind = AccountKind::Nonhuman),
                    primary(),
                ],
                "not_human",
            ),
            (
                vec![binding(key(
                    KeyRole::Primary,
                    SignerMode::YubikeyTouch,
                    "a",
                ))],
                "key_not_allowed",
            ),
            (
                vec![binding(key(KeyRole::Primary, SignerMode::MacosNative, "a"))],
                "key_set",
            ),
        ] {
            assert_eq!(enroll(&set).unwrap_err().reasons(), [reason]);
        }
        let other_purpose =
            Binding::enrollment(&[primary()], &policy(), "operator", PurposeKind::EaApproval);
        assert_eq!(
            other_purpose.unwrap_err().reasons(),
            ["purpose_not_allowed"]
        );
    }

    #[test]
    #[trace("FR-025-AC-7", "FR-002-AC-5")]
    fn resolved_trust_covers_one_purpose_the_shortest_interval_and_unchanged_files() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("authority");
        private_dir(&home, ErrorLayer::Policy).unwrap();
        let list = home.join("list");
        write_new(&list, b"one", ErrorLayer::Policy).unwrap();
        let mut companion = binding(key(KeyRole::Companion, SignerMode::Software, "b"));
        companion.valid_from = 120;
        companion.watched = vec![Watched::read(&list).unwrap().1];
        let mut primary = binding(key(KeyRole::Primary, SignerMode::YubikeyUv, "a"));
        primary.valid_until = 180;
        let set = enroll(&[companion, primary]).unwrap();

        let kind = PurposeKind::CliApproval;
        for (purpose, now, holds) in [
            (kind, 119, false),
            (kind, 120, true),
            (kind, 179, true),
            (kind, 180, false),
            (PurposeKind::Release, 150, false),
        ] {
            assert_eq!(set.require_current(purpose, now).is_ok(), holds, "{now}");
            assert_eq!(
                set.require_committable(purpose, now).is_ok(),
                holds,
                "{now}"
            );
        }
        crate::session::atomic_write(&list, b"two", ErrorLayer::Policy).unwrap();
        set.require_current(kind, 150).unwrap();
        let refused = set.require_committable(kind, 150).unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Policy, ErrorLayer::Policy)
        );
    }

    #[test]
    #[trace("FR-014-AC-6")]
    fn no_refusal_looks_like_a_bad_signature_or_a_replay() {
        for &outcome in Outcome::ALL {
            let error = Error::from(NonApproval::new(outcome, "reason"));
            assert_eq!(error.layer, ErrorLayer::Policy);
            assert!(matches!(
                error.code,
                ErrorCode::Policy | ErrorCode::Unavailable
            ));
        }
        let tool = NonApproval::tool(ended("any"));
        assert_eq!(Error::from(tool).layer, ErrorLayer::Tool);
    }
}
