// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! A provider that plays back what a test tells it: a fixed clock, a fixture
//! key, scripted Bindings and scripted poll results. It has no network client,
//! and no policy can name it.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use ix_trace_rs::implements;
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

use super::evidence::{Binding, Credential, KeyOwnership, NonApproval, Outcome};
use super::key_enrollment::public_key_line;
use super::policy::{AccountKind, Provider};
use super::push::{Polled, PushApproval, PushProfile, PushRequest, Started, TransactionDetails};
use super::token::{KeySet, Secret};
use crate::acceptance::ReceiverClock;
use crate::enrollment::PublicKey;
use crate::statement::digest;
use crate::Result;

type Evidence<T> = std::result::Result<T, NonApproval>;

/// Where the scripted key set claims to come from.
pub const KEYS_SOURCE: &str = "scripted://keys";
const KEY_ID: &str = "scripted-1";

/// An Ed25519 key from its seed.
pub fn ed25519(seed: [u8; 32]) -> EncodingKey {
    // RFC 8410: a fixed prefix, then the seed.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend(seed);
    EncodingKey::from_ed_der(&der)
}

/// A clock that shows the instant a test set.
#[derive(Debug)]
pub struct ScriptedClock(AtomicU64);
impl ScriptedClock {
    /// A clock at `now`.
    pub const fn new(now: u64) -> Self {
        Self(AtomicU64::new(now))
    }
    /// Move the clock.
    pub fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
}
impl ReceiverClock for ScriptedClock {
    fn now(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

/// The scripted provider: both adapters over one fixture key.
pub struct ScriptedProvider {
    key: EncodingKey,
    profile: PushProfile,
    bindings: Vec<Binding>,
    answers: RefCell<VecDeque<Evidence<Polled>>>,
    sent: RefCell<Vec<(String, TransactionDetails)>>,
    polls: Cell<usize>,
}
impl std::fmt::Debug for ScriptedProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScriptedProvider")
    }
}
impl ScriptedProvider {
    /// A provider whose key is derived from one byte.
    #[implements("FR-019-AC-7")]
    pub fn new(seed: u8) -> Self {
        Self {
            key: ed25519([seed; 32]),
            profile: PushProfile::SCRIPTED,
            bindings: Vec::new(),
            answers: RefCell::default(),
            sent: RefCell::default(),
            polls: Cell::new(0),
        }
    }
    /// The same provider judged by another profile.
    #[must_use]
    pub fn with_profile(mut self, profile: PushProfile) -> Self {
        self.profile = profile;
        self
    }
    /// The public key set.
    pub fn keys(&self) -> KeySet {
        let mut key = Jwk::from_encoding_key(&self.key, Algorithm::EdDSA)
            .expect("a fixture key has a public half");
        key.common.key_id = Some(KEY_ID.into());
        key.common.public_key_use = Some(PublicKeyUse::Signature);
        KeySet::decode(json!({ "keys": [key] }).to_string().as_bytes())
            .expect("a fixture key set decodes")
    }
    /// Sign claims as an ID token.
    pub fn sign(&self, claims: &Value) -> Secret {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(KEY_ID.into());
        Secret::new(encode(&header, claims, &self.key).expect("a fixture token encodes"))
    }
    /// The claims of a person's approval of this request, signed at `at` and
    /// ending at `ends`.
    pub fn approval(request: &PushRequest, audience: &str, at: u64, ends: u64) -> Value {
        json!({
            "iss": request.provider().issuer,
            "aud": audience,
            "azp": audience,
            "typ": "ID",
            "sub": request.subject(),
            "iat": at,
            "exp": ends,
            "signet_roles": ["signet-human"],
            "amr": ["user", "hwk"],
            "transaction_consent": "approved",
            "approved_message": request.message(),
            "authorization_details": [request.details()],
        })
    }
    /// Answer the next poll with a token over these claims.
    pub fn answer(&self, claims: &Value) {
        self.script(Ok(Polled::Token {
            token: self.sign(claims),
            keys: self.keys(),
            keys_source: KEYS_SOURCE.into(),
        }));
    }
    /// Answer the next poll like this.
    pub fn script(&self, answer: Evidence<Polled>) {
        self.answers.borrow_mut().push_back(answer);
    }
    /// The text and details of every request that was sent.
    pub fn sent(&self) -> Vec<(String, TransactionDetails)> {
        self.sent.borrow().clone()
    }
    /// How many polls reached the provider.
    pub fn polls(&self) -> usize {
        self.polls.get()
    }
    /// State that `subject` controls `key` from `from` until `until`.
    pub fn own(
        &mut self,
        provider: Provider,
        subject: &str,
        account_kind: AccountKind,
        key: &PublicKey,
        from: u64,
        until: u64,
    ) {
        let line = public_key_line(key).unwrap_or_default();
        self.bindings.push(Binding {
            provider,
            subject: subject.to_owned(),
            account_kind,
            principal: "operator".into(),
            device: "fixture".into(),
            key: key.clone(),
            credential_digest: digest(line.as_bytes()),
            valid_from: from,
            valid_until: until,
            evidence_digest: digest(subject.as_bytes()),
            watched: Vec::new(),
        });
    }
}
impl KeyOwnership for ScriptedProvider {
    #[implements("FR-019-AC-7")]
    fn resolve(
        &self,
        credential: &Credential<'_>,
        at: u64,
        expected_subject: Option<&str>,
    ) -> Evidence<Binding> {
        let invalid = |reason| NonApproval::new(Outcome::Invalid, reason);
        let Credential::Key { public_key } = *credential else {
            return Err(NonApproval::new(Outcome::Unsupported, "not_a_plain_key"));
        };
        let mut found = self
            .bindings
            .iter()
            .filter(|binding| public_key_line(&binding.key) == Some(public_key));
        let binding = match (found.next(), found.next()) {
            (Some(binding), None) => binding,
            (None, _) => return Err(invalid("unknown_key")),
            (Some(_), Some(_)) => {
                return Err(NonApproval::new(Outcome::Ambiguous, "two_accounts"));
            }
        };
        if expected_subject.is_some_and(|subject| subject != binding.subject) {
            return Err(invalid("another_subject"));
        }
        if at < binding.valid_from {
            return Err(invalid("not_yet_valid"));
        }
        if at >= binding.valid_until {
            return Err(NonApproval::new(Outcome::Expired, "binding"));
        }
        Ok(binding.clone())
    }
}
impl PushApproval for ScriptedProvider {
    fn profile(&self) -> &PushProfile {
        &self.profile
    }
    #[implements("FR-019-AC-7")]
    fn start(&self, request: &PushRequest) -> Evidence<Started> {
        self.sent
            .borrow_mut()
            .push((request.message().to_owned(), request.details().clone()));
        Ok(Started {
            handle: Secret::new(format!("handle-{}", request.digest())),
            expires_in: 300,
            interval: None,
        })
    }
    fn poll(&self, _: &Secret) -> Evidence<Polled> {
        self.polls.set(self.polls.get() + 1);
        self.answers
            .borrow_mut()
            .pop_front()
            .unwrap_or(Ok(Polled::Pending))
    }
}
