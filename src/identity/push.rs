// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Approval of one exact request on a person's device, stated by the provider's
//! signature. A provider qualifies through a [`PushProfile`] in this file; no
//! configuration can add one.
use std::fmt;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::evidence::{NonApproval, Outcome};
use super::policy::{AccountKind, Capability, OrganisationPolicy, Provider};
use super::token::{verified_claims, KeySet, Secret};
use crate::acceptance::{window_open, Approved, ReceiverClock};
use crate::grading::PurposeKind;
use crate::replay::ReplayStore;
use crate::statement::{canonical, digest, render, Profile, Request, Statement};
use crate::Result;

type Evidence<T> = std::result::Result<T, NonApproval>;

const DETAILS_TYPE: &str = "signet_approval";
/// Why Keycloak 26.8.4 cannot carry an approval: its binding message is short
/// and allows no space or bracket, its backchannel grant drops details without
/// an error, and its token repeats only what the client wrote.
const KEYCLOAK_REASONS: &[&str] = &[
    "message_not_representable",
    "details_not_carried",
    "no_independent_echo",
];

fn invalid(reason: &'static str) -> NonApproval {
    NonApproval::new(Outcome::Invalid, reason)
}

/// The structured half of a push: what the provider must sign besides the text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionDetails {
    #[serde(rename = "type")]
    kind: String,
    statement_digest: String,
    purpose: PurposeKind,
    audience: String,
    nonce: String,
}

/// One request to one person through one provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushRequest {
    provider: Provider,
    subject: String,
    request: Request,
    message: String,
    details: TransactionDetails,
    digest: String,
}
impl PushRequest {
    /// Render the statement and derive its details. A caller passes no text.
    #[implements("FR-019-AC-4")]
    pub fn new(statement: Statement, provider: Provider, subject: &str) -> Evidence<Self> {
        let unusable = |_| invalid("statement");
        let fields = statement.fields();
        let Some(nonce) = fields.nonce.clone().filter(|_| fields.expires_at.is_some()) else {
            return Err(invalid("no_nonce_or_expiry"));
        };
        let message = render(&statement, Profile::Summary64V2)
            .map_err(|_| NonApproval::new(Outcome::Unsupported, "message_not_representable"))?;
        let details = TransactionDetails {
            kind: DETAILS_TYPE.into(),
            statement_digest: digest(&canonical(&statement).map_err(unusable)?),
            purpose: fields.purpose.kind(),
            audience: fields.audience.clone(),
            nonce,
        };
        let request = Request::new(statement, Profile::Summary64V2).map_err(unusable)?;
        let digest = digest(&request.signing_bytes().map_err(unusable)?);
        Ok(Self {
            provider,
            subject: subject.to_owned(),
            request,
            message,
            details,
            digest,
        })
    }
    /// The provider that is asked.
    pub const fn provider(&self) -> &Provider {
        &self.provider
    }
    /// The one subject that may approve.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// The exact request.
    pub const fn request(&self) -> &Request {
        &self.request
    }
    /// The text the device shows.
    pub fn message(&self) -> &str {
        &self.message
    }
    /// The structured details.
    pub const fn details(&self) -> &TransactionDetails {
        &self.details
    }
    /// Digest of the exact request.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// The signed claims by which a provider states what a person approved.
#[derive(Clone, Copy, Debug)]
struct Echo {
    /// The text the device showed.
    message: &'static str,
    /// The details the device showed.
    details: &'static str,
    /// The claim and the value that state consent to this transaction.
    consent: (&'static str, &'static str),
    /// Authentication methods the token must state.
    methods: &'static [&'static str],
}
#[derive(Clone, Copy, Debug)]
enum Form {
    /// The provider cannot carry an approval, for each of these reasons.
    Refused(&'static [&'static str]),
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    Qualified(Echo),
}
/// What a provider's signed token can state about an approval.
#[derive(Clone, Copy, Debug)]
pub struct PushProfile(Form);
impl PushProfile {
    /// Keycloak signs nothing about an approval that its client did not write.
    pub const KEYCLOAK: Self = Self(Form::Refused(KEYCLOAK_REASONS));
    /// The scripted provider of the tests.
    #[cfg(any(test, feature = "test-support"))]
    pub const SCRIPTED: Self = Self(Form::Qualified(Echo {
        message: "approved_message",
        details: "authorization_details",
        consent: ("transaction_consent", "approved"),
        methods: &["user", "hwk"],
    }));
    #[implements("FR-023-AC-1", "FR-019-AC-5")]
    fn echo(&self) -> Evidence<&Echo> {
        match &self.0 {
            Form::Qualified(echo) => Ok(echo),
            Form::Refused(reasons) => Err(NonApproval::because(Outcome::Unsupported, reasons)),
        }
    }
    /// Refuse a provider that cannot carry an approval.
    pub(crate) fn require_qualified(&self) -> Evidence<()> {
        self.echo().map(|_| ())
    }
}

/// What a provider answered when a push started.
#[derive(Debug)]
pub struct Started {
    /// The provider's opaque request handle.
    pub handle: Secret,
    /// Seconds until the provider forgets the request.
    pub expires_in: u64,
    /// Least seconds between two polls, when the provider states one.
    pub interval: Option<u64>,
}
/// What a provider answered to one poll.
#[derive(Debug)]
pub enum Polled {
    /// Nobody has answered.
    Pending,
    /// Nobody has answered, and the polls come too fast.
    SlowDown,
    /// A token, and the keys of the issuer as the receiver fetched them.
    Token {
        /// The original signed token.
        token: Secret,
        /// The issuer's key set.
        keys: KeySet,
        /// Where the key set was read.
        keys_source: String,
    },
}
/// An adapter that asks a person through a provider. It only carries messages;
/// the timing and the judgement are the same for every adapter.
pub trait PushApproval {
    /// What this provider can sign.
    fn profile(&self) -> &PushProfile;
    /// Send one request. Called at most once for a request.
    fn start(&self, request: &PushRequest) -> Evidence<Started>;
    /// Ask once whether the request was answered.
    fn poll(&self, handle: &Secret) -> Evidence<Polled>;
}

/// Keycloak's place among the push adapters. It refuses every request, so there
/// is no client for its backchannel endpoint.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeycloakPush;
fn keycloak_refuses() -> NonApproval {
    NonApproval::because(Outcome::Unsupported, KEYCLOAK_REASONS)
}
impl PushApproval for KeycloakPush {
    fn profile(&self) -> &PushProfile {
        &PushProfile::KEYCLOAK
    }
    #[implements("FR-023-AC-1")]
    fn start(&self, _: &PushRequest) -> Evidence<Started> {
        Err(keycloak_refuses())
    }
    fn poll(&self, _: &Secret) -> Evidence<Polled> {
        Err(keycloak_refuses())
    }
}

/// What a provider signed about one approval. An absent claim stays absent.
#[derive(Clone, Eq, PartialEq)]
pub struct Proof {
    token: Secret,
    keys: KeySet,
    keys_source: String,
    provider: Provider,
    subject: String,
    account_kind: AccountKind,
    audience: String,
    issued_at: u64,
    expires_at: u64,
    consent: bool,
    methods: Option<Vec<String>>,
    message: Option<String>,
    details: Option<Value>,
}
impl fmt::Debug for Proof {
    #[implements("FR-022-AC-5")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proof")
            .field("provider", &self.provider)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
impl Proof {
    /// Map the claims of a token that verifies now. Nothing is taken from the
    /// request that was sent.
    #[implements("FR-019-AC-5", "FR-023-AC-2")]
    pub fn read(
        token: Secret,
        keys: KeySet,
        keys_source: &str,
        profile: &PushProfile,
        policy: &OrganisationPolicy,
        issuer: &str,
        now: u64,
    ) -> Evidence<Self> {
        let echo = profile.echo()?;
        let provider = policy
            .provider(issuer)
            .ok_or_else(|| invalid("unknown_issuer"))?;
        let claims = verified_claims(&token, &keys, provider, now)?;
        let texts = |value: &Value| {
            value
                .as_array()?
                .iter()
                .map(|entry| entry.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        };
        Ok(Self {
            provider: policy.provider_of(issuer),
            subject: claims.subject()?.to_owned(),
            account_kind: if claims.states_human() {
                AccountKind::Human
            } else {
                AccountKind::Unknown
            },
            audience: provider.audience.clone(),
            issued_at: claims.instant("iat").ok_or_else(|| invalid("token_time"))?,
            expires_at: claims.instant("exp").ok_or_else(|| invalid("token_time"))?,
            consent: claims.text(echo.consent.0) == Some(echo.consent.1),
            methods: claims.value("amr").and_then(texts),
            message: claims.text(echo.message).map(str::to_owned),
            details: claims.value(echo.details).cloned(),
            token,
            keys,
            keys_source: keys_source.to_owned(),
        })
    }
    /// The provider that signed.
    pub const fn provider(&self) -> &Provider {
        &self.provider
    }
    /// Stable subject identifier.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// What the provider signed about the account.
    pub const fn account_kind(&self) -> AccountKind {
        self.account_kind
    }
    /// The client the token is for.
    pub fn audience(&self) -> &str {
        &self.audience
    }
    /// When the provider signed.
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }
    /// First instant after the token ended.
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
    /// The signed authentication methods, when present.
    pub fn methods(&self) -> Option<&[String]> {
        self.methods.as_deref()
    }
    /// The signed text, when present.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
    /// The signed details, when present.
    pub const fn details(&self) -> Option<&Value> {
        self.details.as_ref()
    }
    /// The signed evidence, for a record of the decision.
    pub(crate) const fn evidence(&self) -> (&Secret, &KeySet, &String) {
        (&self.token, &self.keys, &self.keys_source)
    }
}

/// The receiver's side of one evaluation.
#[derive(Clone, Copy, Debug)]
pub struct PushReceiver<'a> {
    /// The organisation policy in force.
    pub policy: &'a OrganisationPolicy,
    /// The receiver's own audience.
    pub audience: &'a str,
    /// The profile of the adapter that brought the proof.
    pub profile: &'a PushProfile,
}

/// A request a person approved through a provider. Only [`evaluate`] makes one.
#[derive(Debug)]
pub(crate) struct Evaluated<'a> {
    request: &'a PushRequest,
    token_ends: u64,
}
impl Evaluated<'_> {
    pub(crate) const fn statement(&self) -> &Statement {
        self.request.request.statement()
    }
    /// First instant at which the token no longer supports the approval.
    pub(crate) const fn token_ends(&self) -> u64 {
        self.token_ends
    }
}

/// Judge a proof against the request it must answer.
#[implements("FR-019-AC-2", "FR-019-AC-4", "FR-019-AC-5", "FR-023-AC-2")]
pub(crate) fn evaluate<'a>(
    request: &'a PushRequest,
    proof: &Proof,
    receiver: PushReceiver<'_>,
    now: u64,
) -> Evidence<Evaluated<'a>> {
    let PushReceiver {
        policy,
        audience,
        profile,
    } = receiver;
    let echo = profile.echo()?;
    let fields = request.request.statement().fields();
    if fields.audience != audience {
        return Err(invalid("wrong_audience"));
    }
    if !window_open(request.request.statement(), now) {
        return Err(NonApproval::new(Outcome::Expired, "request"));
    }
    if policy.provider_of(&request.provider.issuer) != request.provider
        || proof.provider != request.provider
    {
        return Err(invalid("wrong_provider"));
    }
    let provider = policy
        .provider(&request.provider.issuer)
        .ok_or_else(|| invalid("unknown_issuer"))?;
    if !provider.capabilities.contains(Capability::Approval) {
        return Err(NonApproval::new(Outcome::Unsupported, "approval"));
    }
    // Everything the proof says is read again from its signed bytes.
    let signed = Proof::read(
        proof.token.clone(),
        proof.keys.clone(),
        &proof.keys_source,
        profile,
        policy,
        &request.provider.issuer,
        now,
    )?;
    if signed != *proof {
        return Err(invalid("proof_differs_from_its_token"));
    }
    if signed.subject != request.subject {
        return Err(invalid("another_subject"));
    }
    policy.human(
        &request.provider.issuer,
        &signed.subject,
        &fields.principal,
        fields.purpose.kind(),
    )?;
    if signed.account_kind != AccountKind::Human {
        return Err(invalid("not_human"));
    }
    if !signed.consent {
        return Err(invalid("no_consent"));
    }
    let methods = signed.methods.unwrap_or_default();
    if !echo
        .methods
        .iter()
        .all(|needed| methods.iter().any(|method| method == needed))
    {
        return Err(invalid("authentication_method"));
    }
    if signed.message.as_deref() != Some(request.message.as_str()) {
        return Err(invalid("message_not_echoed"));
    }
    let details = signed
        .details
        .and_then(|details| serde_json::from_value::<[TransactionDetails; 1]>(details).ok());
    if details.as_ref() != Some(std::array::from_ref(&request.details)) {
        return Err(invalid("details_not_echoed"));
    }
    Ok(Evaluated {
        request,
        token_ends: signed.expires_at,
    })
}

/// A request accepted once, on a provider's signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedPush {
    subject: String,
    principal: String,
    request_digest: String,
    accepted_at: u64,
}
impl AcceptedPush {
    /// The person's stable subject identifier.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// The local principal.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// Digest of the exact request.
    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }
    /// Receiver time of the judgement.
    pub const fn accepted_at(&self) -> u64 {
        self.accepted_at
    }
}
/// Judge a proof and consume the request's nonce once.
#[implements("FR-019-AC-5", "FR-002-AC-2")]
pub fn accept(
    request: &PushRequest,
    proof: &Proof,
    receiver: PushReceiver<'_>,
    clock: &dyn ReceiverClock,
    replay: &ReplayStore,
) -> Result<AcceptedPush> {
    let accepted_at = clock.now()?;
    let evaluated = evaluate(request, proof, receiver, accepted_at)?;
    replay.consume(&Approved::by_push(&evaluated), clock)?;
    Ok(AcceptedPush {
        subject: request.subject.clone(),
        principal: request.request.statement().fields().principal.clone(),
        request_digest: request.digest.clone(),
        accepted_at,
    })
}
