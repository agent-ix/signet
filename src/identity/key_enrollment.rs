// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Enrollment of exact keys through one login. The verifier issues a challenge
//! for keys it already expects; the login's nonce and a signature by every key
//! cover one statement about them. A login alone never selects a key.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::evidence::{Binding, Credential, KeyOwnership, NonApproval, Outcome, Watched};
use super::policy::{AccountKind, Capability, OrganisationPolicy, SubjectPolicy};
use super::token::{verified_login, KeySet, Login, Secret};
use crate::acceptance::ReceiverClock;
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::{PublicEnrollment, PublicKey};
use crate::keys::{self, required_flags, KeyRole, SignerMode};
use crate::openssh::OpenSsh;
use crate::session::{atomic_write, check_private, lock_file, read_private, write_new, FileLock};
use crate::statement::{canonical, decode, digest, is_fingerprint, validate_atom};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Namespace of the signatures over a [`KeyBinding`]. It belongs to no Purpose,
/// so such a signature approves nothing.
pub const ENROLLMENT_NAMESPACE: &str = "signet.key-enrollment.v1";
/// How long a challenge is open, in seconds.
pub const CHALLENGE_SECONDS: u64 = 600;
const VERSION: u32 = 1;
const LEDGER: &str = "ledger.json";
/// Most challenges open at once.
const MAX_OPEN: usize = 256;

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)
}
fn refused(message: &'static str) -> Error {
    Error::new(ErrorCode::Policy, ErrorLayer::Policy, message)
}
fn other_keys() -> Error {
    Error::new(
        ErrorCode::Identity,
        ErrorLayer::Identity,
        "the keys are not the ones this challenge is for",
    )
}

/// One key a verifier expects, from a channel other than the login.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedKey {
    /// Part the key plays.
    pub role: KeyRole,
    /// Signer mode.
    pub mode: SignerMode,
    /// Declared authenticator class.
    pub declared_class: AuthenticatorClass,
    /// Canonical OpenSSH SHA256 fingerprint.
    pub fingerprint: String,
}
impl ExpectedKey {
    fn of(key: &PublicKey) -> Self {
        Self {
            role: key.role,
            mode: key.mode,
            declared_class: key.declared_class,
            fingerprint: key.fingerprint.clone(),
        }
    }
}

/// A one-time question for exact keys of one principal on one device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentChallenge {
    version: u32,
    /// Who enrolls: a certificate authority or the receiver itself.
    pub authority: String,
    /// The issuer to log in at.
    pub issuer: String,
    /// The login client.
    pub audience: String,
    /// The authentication context the login must state.
    pub acr: String,
    /// The principal the keys will sign as.
    pub principal: String,
    /// Name of the device.
    pub device: String,
    /// 32 random bytes in lower-case hexadecimal.
    pub challenge: String,
    /// First instant of the challenge.
    pub issued_at: u64,
    /// First instant after it.
    pub expires_at: u64,
    /// The expected keys in signing order.
    pub keys: Vec<ExpectedKey>,
    /// The enrollment the keys were copied from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renews: Option<u64>,
}
impl EnrollmentChallenge {
    /// Decode and check a challenge file.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let challenge: Self = decode(bytes, ErrorLayer::Request)?;
        challenge.check()?;
        Ok(challenge)
    }
    #[implements("FR-024-AC-2")]
    fn check(&self) -> Result<()> {
        for text in [
            &self.authority,
            &self.issuer,
            &self.audience,
            &self.acr,
            &self.principal,
            &self.device,
        ] {
            validate_atom(text)?;
        }
        let random = self.challenge.len() == 64
            && self
                .challenge
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if self.version != VERSION
            || !random
            || self.issued_at.checked_add(CHALLENGE_SECONDS) != Some(self.expires_at)
            || !(1..=2).contains(&self.keys.len())
            || self.keys.iter().any(|key| {
                !is_fingerprint(&key.fingerprint)
                    || keys::admit(key.mode, key.declared_class, key.role, None).is_err()
            })
        {
            return Err(invalid("the enrollment challenge is not well formed"));
        }
        Ok(())
    }
    fn open_at(&self, now: u64) -> bool {
        (self.issued_at..self.expires_at).contains(&now)
    }
}

/// The statement one login and every key are bound to.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBinding {
    version: u32,
    authority: String,
    issuer: String,
    principal: String,
    device: String,
    challenge: String,
    issued_at: u64,
    expires_at: u64,
    keys: Vec<PublicKey>,
}
impl KeyBinding {
    /// Answer a challenge with the person's own keys, which must be the expected
    /// ones.
    #[implements("FR-024-AC-1", "FR-024-AC-2")]
    pub fn new(challenge: &EnrollmentChallenge, enrollment: &PublicEnrollment) -> Result<Self> {
        let binding = Self {
            version: VERSION,
            authority: challenge.authority.clone(),
            issuer: challenge.issuer.clone(),
            principal: enrollment.principal().to_owned(),
            device: challenge.device.clone(),
            challenge: challenge.challenge.clone(),
            issued_at: challenge.issued_at,
            expires_at: challenge.expires_at,
            keys: enrollment.keys().iter().cloned().collect(),
        };
        binding.require_answers(challenge)?;
        Ok(binding)
    }
    /// The principal the keys sign for.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// The name of the device.
    pub fn device(&self) -> &str {
        &self.device
    }
    /// The issuer of the login.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The keys in signing order.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
    /// The bytes every key signs.
    #[implements("FR-024-AC-1")]
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        canonical(self)
    }
    /// The nonce of the login.
    #[implements("FR-024-AC-1")]
    pub fn nonce(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(self.signing_bytes()?)))
    }
    /// The keys as an enrollment, under the rules of every other one.
    #[implements("FR-024-AC-2")]
    fn enrollment(&self) -> Result<PublicEnrollment> {
        PublicEnrollment::new(&self.principal, self.keys.clone())
            .map_err(|error| error.at(ErrorLayer::Request))
    }
    /// Every field and key equals what the challenge asked for.
    #[implements("FR-024-AC-2")]
    fn require_answers(&self, challenge: &EnrollmentChallenge) -> Result<()> {
        self.enrollment()?;
        if self.version != VERSION
            || self.authority != challenge.authority
            || self.issuer != challenge.issuer
            || self.principal != challenge.principal
            || self.device != challenge.device
            || self.challenge != challenge.challenge
            || self.issued_at != challenge.issued_at
            || self.expires_at != challenge.expires_at
        {
            return Err(refused("the statement does not answer this challenge"));
        }
        if !self
            .keys
            .iter()
            .map(ExpectedKey::of)
            .eq(challenge.keys.iter().cloned())
        {
            return Err(other_keys());
        }
        Ok(())
    }
}

/// What the person's side sends back. It has no field for a provider's keys.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRequest {
    /// The signed statement.
    pub binding: KeyBinding,
    /// The token of the login that carried its nonce.
    pub id_token: Secret,
    /// One SSHSIG per key, in signing order.
    pub signatures: Vec<String>,
}
impl EnrollmentRequest {
    /// Decode bounded strict JSON.
    #[implements("FR-024-AC-4")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode(bytes, ErrorLayer::Request)
    }
}

/// The public key line of an allowed-signers line: its last two fields.
pub(crate) fn public_key_line(key: &PublicKey) -> Option<&str> {
    let (rest, _) = key.allowed_signers_line.rsplit_once(' ')?;
    let start = rest.rfind(' ')? + 1;
    key.allowed_signers_line.get(start..)
}

/// Check one request in every respect but whether its challenge is still
/// unused. `now` decides, so an archive judges at the recorded instant.
#[implements("FR-024-AC-1", "FR-024-AC-2", "FR-024-AC-3", "FR-019-AC-3")]
pub(crate) fn verify_request<'p>(
    request: &EnrollmentRequest,
    challenge: &EnrollmentChallenge,
    keys: &KeySet,
    policy: &'p OrganisationPolicy,
    now: u64,
    tool: &OpenSsh,
) -> Result<&'p SubjectPolicy> {
    let binding = &request.binding;
    if !challenge.open_at(now) {
        return Err(refused("the enrollment challenge is not open"));
    }
    binding.require_answers(challenge)?;
    let invalid_evidence = |reason| NonApproval::new(Outcome::Invalid, reason);
    let provider = policy
        .provider(&binding.issuer)
        .ok_or_else(|| invalid_evidence("unknown_issuer"))?;
    if !provider.capabilities.contains(Capability::Ownership) {
        return Err(NonApproval::new(Outcome::Unsupported, "ownership").into());
    }
    let nonce = binding.nonce()?;
    let login = Login {
        nonce: &nonce,
        asked_at: challenge.issued_at,
    };
    let claims = verified_login(&request.id_token, keys, provider, login, now)?;
    let person = policy.subject(&binding.issuer, claims.subject()?)?;
    if person.account_kind != AccountKind::Human || !claims.states_human() {
        return Err(invalid_evidence("not_human").into());
    }
    if person.principal != binding.principal {
        return Err(invalid_evidence("wrong_principal").into());
    }
    if binding
        .keys
        .iter()
        .any(|key| !person.allows(key.role, key.mode, key.declared_class))
    {
        return Err(invalid_evidence("key_not_allowed").into());
    }
    if request.signatures.len() != binding.keys.len() {
        return Err(invalid("each key needs one signature"));
    }
    let payload = binding.signing_bytes()?;
    for (key, signature) in binding.keys.iter().zip(&request.signatures) {
        require_possession(key, &binding.principal, &payload, signature, tool)?;
    }
    Ok(person)
}
/// The key itself signed the statement, with the flags its mode requires.
#[implements("FR-024-AC-1")]
fn require_possession(
    key: &PublicKey,
    principal: &str,
    payload: &[u8],
    signature: &str,
    tool: &OpenSsh,
) -> Result<()> {
    let line = public_key_line(key).ok_or_else(|| invalid("the signer line holds no key"))?;
    let signer = format!("{principal} namespaces=\"{ENROLLMENT_NAMESPACE}\" {line}\n");
    let recognized = tool.recognize(key.key_type)?;
    let seen = tool.verify_raw(
        payload,
        signature.as_bytes(),
        ENROLLMENT_NAMESPACE,
        principal,
        &key.fingerprint,
        &recognized,
        signer.as_bytes(),
    )?;
    if !seen.signature_valid
        || !seen.principal_trusted
        || !required_flags(key.role, key.mode).satisfied_by(seen.trust_flags)
    {
        return Err(Error::new(
            ErrorCode::Signature,
            ErrorLayer::Request,
            "a key did not sign the enrollment statement as its mode requires",
        ));
    }
    Ok(())
}

/// How far an enrollment came.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentState {
    /// The request was verified and its challenge consumed.
    Taken,
    /// Everything the enrollment was for exists.
    Completed,
    /// Withdrawn. Its keys never enroll again.
    Revoked,
}
/// The verified request of one enrollment and the evidence it was judged by.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeRecord {
    version: u32,
    number: u64,
    state: EnrollmentState,
    accepted_at: u64,
    subject: String,
    /// The policy in force at intake.
    policy: OrganisationPolicy,
    challenge: EnrollmentChallenge,
    request: EnrollmentRequest,
    provider_keys: KeySet,
}
impl IntakeRecord {
    /// Number of the enrollment.
    pub const fn number(&self) -> u64 {
        self.number
    }
    /// How far it came.
    pub const fn state(&self) -> EnrollmentState {
        self.state
    }
    /// The instant of the verification.
    pub const fn accepted_at(&self) -> u64 {
        self.accepted_at
    }
    /// The person's stable subject.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// The enrolled keys and what they were bound to.
    pub const fn binding(&self) -> &KeyBinding {
        &self.request.binding
    }
    /// Judge the captured evidence again at the instant it was accepted, and
    /// return the Binding of each key in signing order.
    #[implements("FR-019-AC-6")]
    pub(crate) fn verify_again(
        &self,
        policy: &OrganisationPolicy,
        tool: &OpenSsh,
    ) -> Result<Vec<Binding>> {
        let person = verify_request(
            &self.request,
            &self.challenge,
            &self.provider_keys,
            &self.policy,
            self.accepted_at,
            tool,
        )?;
        if person.subject != self.subject || self.state != EnrollmentState::Completed {
            return Err(refused("the intake record does not match its evidence"));
        }
        (0..self.binding().keys.len())
            .map(|position| Ok(self.bind(policy, position, Vec::new())?))
            .collect()
    }
    /// The Binding of one enrolled key.
    fn bind(
        &self,
        policy: &OrganisationPolicy,
        position: usize,
        watched: Vec<Watched>,
    ) -> std::result::Result<Binding, NonApproval> {
        let binding = &self.request.binding;
        let missing = || NonApproval::new(Outcome::Invalid, "unknown_key");
        let key = binding.keys.get(position).ok_or_else(missing)?;
        let line = public_key_line(key).ok_or_else(missing)?;
        let person = policy.subject(&binding.issuer, &self.subject)?;
        let provider = policy
            .provider(&binding.issuer)
            .ok_or_else(|| NonApproval::new(Outcome::Invalid, "unknown_issuer"))?;
        let evidence = canonical(&self.request).map_err(|_| missing())?;
        Ok(Binding {
            provider: policy.provider_of(&binding.issuer),
            subject: self.subject.clone(),
            account_kind: person.account_kind,
            principal: binding.principal.clone(),
            device: binding.device.clone(),
            key: key.clone(),
            credential_digest: digest(line.as_bytes()),
            valid_from: self.accepted_at,
            valid_until: self.accepted_at.saturating_add(provider.freshness_seconds),
            evidence_digest: digest(&evidence),
            watched,
        })
    }
}

/// Numbers that only rise, and the challenges nobody answered yet.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    version: u32,
    last_enrollment: u64,
    last_revocation_list: u64,
    open: Vec<EnrollmentChallenge>,
}

/// A verifier's private directory of enrollments, under its organisation
/// policy. A certificate authority and a receiver that enrolls keys for itself
/// use the same one.
#[derive(Debug)]
pub struct Enrollments {
    directory: PathBuf,
    authority: String,
    policy: OrganisationPolicy,
    policy_file: Watched,
}
impl Enrollments {
    /// Open the directory. It holds the organisation policy; everything else is
    /// created as needed. `authority` names this verifier in its challenges.
    pub fn open(directory: &Path, authority: &str) -> Result<Self> {
        validate_atom(authority)?;
        check_private(directory, true, ErrorLayer::Policy)?;
        let (bytes, policy_file) =
            Watched::read(&directory.join(super::certificate::ORGANISATION_FILE))?;
        Ok(Self {
            directory: directory.to_owned(),
            authority: authority.to_owned(),
            policy: OrganisationPolicy::decode(&bytes)?,
            policy_file,
        })
    }
    /// The organisation policy in force.
    pub const fn policy(&self) -> &OrganisationPolicy {
        &self.policy
    }
    fn lock(&self) -> Result<FileLock> {
        lock_file(&self.directory.join("lock"), ErrorLayer::Policy)
    }
    fn record_path(&self, number: u64) -> PathBuf {
        self.directory.join(format!("enrollment-{number}.json"))
    }
    /// The ledger. Missing beside existing records it is damage, never a fresh
    /// start: a fresh one would give out used numbers.
    #[implements("FR-025-AC-8")]
    fn ledger(&self) -> Result<Ledger> {
        let path = self.directory.join(LEDGER);
        if std::fs::symlink_metadata(&path).is_err() {
            let used = std::fs::read_dir(&self.directory)
                .map_err(Error::io_at(ErrorLayer::Policy))?
                .flatten()
                .any(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("enrollment-")
                });
            if used {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Policy,
                    "the enrollment ledger is missing; restore it",
                ));
            }
            return Ok(Ledger {
                version: VERSION,
                last_enrollment: 0,
                last_revocation_list: 0,
                open: Vec::new(),
            });
        }
        let ledger: Ledger = decode(
            &read_private(&path, ErrorLayer::Policy)?,
            ErrorLayer::Policy,
        )?;
        if ledger.version != VERSION {
            return Err(refused("unsupported enrollment ledger version"));
        }
        Ok(ledger)
    }
    fn write_ledger(&self, ledger: &Ledger) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(ledger).map_err(Error::json_at(ErrorLayer::Policy))?;
        atomic_write(&self.directory.join(LEDGER), &bytes, ErrorLayer::Policy)
    }
    /// One enrollment. A number that was given out without a record belongs to
    /// an intake that stopped; it certified nothing.
    fn stored(&self, number: u64) -> Result<Option<(IntakeRecord, Watched)>> {
        let path = self.record_path(number);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::io_at(ErrorLayer::Policy)(error)),
            Ok(_) => {}
        }
        let (bytes, watched) = Watched::read(&path)?;
        let record: IntakeRecord = decode(&bytes, ErrorLayer::Policy)?;
        if record.version != VERSION || record.number != number {
            return Err(refused(
                "the enrollment record is not the one of its number",
            ));
        }
        Ok(Some((record, watched)))
    }
    /// One enrollment by its number.
    pub fn record(&self, number: u64) -> Result<IntakeRecord> {
        self.stored(number)?
            .map(|(record, _)| record)
            .ok_or_else(|| refused("there is no enrollment with this number"))
    }
    /// Every enrollment, the newest first.
    fn records(&self, ledger: &Ledger) -> Result<Vec<(IntakeRecord, Watched)>> {
        (1..=ledger.last_enrollment)
            .rev()
            .filter_map(|number| self.stored(number).transpose())
            .collect()
    }
    /// Every withdrawn enrollment, for a revocation list.
    #[cfg(any(feature = "ca", test))]
    #[implements("FR-025-AC-3")]
    pub(crate) fn revoked(&self) -> Result<Vec<IntakeRecord>> {
        Ok(self
            .records(&self.ledger()?)?
            .into_iter()
            .map(|(record, _)| record)
            .filter(|record| record.state == EnrollmentState::Revoked)
            .collect())
    }
    /// Take the next number of a revocation list. A list that is then not
    /// written leaves a gap, which no receiver minds.
    #[cfg(any(feature = "ca", test))]
    #[implements("FR-025-AC-3")]
    pub(crate) fn next_revocation_list(&self) -> Result<u64> {
        let _lock = self.lock()?;
        let mut ledger = self.ledger()?;
        ledger.last_revocation_list += 1;
        self.write_ledger(&ledger)?;
        Ok(ledger.last_revocation_list)
    }

    /// Ask for exact keys of one principal. The caller obtained the fingerprints
    /// over a channel other than the login.
    #[implements("FR-024-AC-2")]
    pub fn challenge(
        &self,
        issuer: &str,
        principal: &str,
        device: &str,
        keys: Vec<ExpectedKey>,
        now: u64,
    ) -> Result<EnrollmentChallenge> {
        self.ask(issuer, principal, device, keys, None, now)
    }
    /// Ask again for the keys of a completed enrollment. No fingerprint is
    /// needed: the keys are the ones on record.
    #[implements("FR-024-AC-5", "FR-025-AC-2")]
    pub fn renew(&self, number: u64, now: u64) -> Result<EnrollmentChallenge> {
        let record = self.record(number)?;
        if record.state != EnrollmentState::Completed {
            return Err(refused(
                "only a completed enrollment that is not revoked renews",
            ));
        }
        let binding = record.binding();
        self.ask(
            &binding.issuer,
            &binding.principal,
            &binding.device,
            binding.keys.iter().map(ExpectedKey::of).collect(),
            Some(number),
            now,
        )
    }
    fn ask(
        &self,
        issuer: &str,
        principal: &str,
        device: &str,
        keys: Vec<ExpectedKey>,
        renews: Option<u64>,
        now: u64,
    ) -> Result<EnrollmentChallenge> {
        let provider = self
            .policy
            .provider(issuer)
            .ok_or_else(|| refused("the organisation policy has no such login provider"))?;
        let known = self.policy.subjects().iter().any(|person| {
            person.issuer == issuer
                && person.principal == principal
                && person.account_kind == AccountKind::Human
                && keys
                    .iter()
                    .all(|key| person.allows(key.role, key.mode, key.declared_class))
        });
        if !known {
            return Err(refused(
                "the organisation policy lets no person of this name use such keys",
            ));
        }
        let mut random = [0_u8; 32];
        getrandom::fill(&mut random).map_err(|_| {
            Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "the system gave no random bytes",
            )
        })?;
        let challenge = EnrollmentChallenge {
            version: VERSION,
            authority: self.authority.clone(),
            issuer: issuer.to_owned(),
            audience: provider.audience.clone(),
            acr: provider.acr.clone(),
            principal: principal.to_owned(),
            device: device.to_owned(),
            challenge: random.iter().map(|byte| format!("{byte:02x}")).collect(),
            issued_at: now,
            expires_at: now.saturating_add(CHALLENGE_SECONDS),
            keys,
            renews,
        };
        challenge.check()?;
        let _lock = self.lock()?;
        let mut ledger = self.ledger()?;
        self.require_unrevoked(&ledger, &challenge.keys)?;
        ledger.open.retain(|open| open.expires_at > now);
        if ledger.open.len() >= MAX_OPEN {
            return Err(refused("too many enrollment challenges are open"));
        }
        ledger.open.push(challenge.clone());
        self.write_ledger(&ledger)?;
        Ok(challenge)
    }
    /// A withdrawn key never enrolls again: a revocation list names the key
    /// itself, so a new certificate for it would be worthless.
    #[implements("FR-024-AC-5", "FR-025-AC-2")]
    fn require_unrevoked(&self, ledger: &Ledger, keys: &[ExpectedKey]) -> Result<()> {
        let revoked: BTreeSet<String> = self
            .records(ledger)?
            .into_iter()
            .filter(|(record, _)| record.state == EnrollmentState::Revoked)
            .flat_map(|(record, _)| record.request.binding.keys)
            .map(|key| key.fingerprint)
            .collect();
        if keys.iter().any(|key| revoked.contains(&key.fingerprint)) {
            return Err(refused("a key of this enrollment is revoked"));
        }
        Ok(())
    }
    /// The open challenge a request answers.
    #[implements("FR-024-AC-2")]
    fn answered(&self, ledger: &Ledger, binding: &KeyBinding) -> Result<EnrollmentChallenge> {
        ledger
            .open
            .iter()
            .find(|open| open.challenge == binding.challenge)
            .cloned()
            .ok_or_else(|| refused("the enrollment challenge is unknown or used"))
    }

    /// Verify a request and consume its challenge, once. `keys` is what this
    /// verifier fetched from the configured issuer.
    #[implements("FR-024-AC-2", "FR-024-AC-4", "FR-024-AC-5", "FR-025-AC-8")]
    pub fn take(
        &self,
        request: EnrollmentRequest,
        keys: KeySet,
        clock: &dyn ReceiverClock,
        tool: &OpenSsh,
    ) -> Result<IntakeRecord> {
        let challenge = self.answered(&self.ledger()?, &request.binding)?;
        let person = verify_request(
            &request,
            &challenge,
            &keys,
            &self.policy,
            clock.now()?,
            tool,
        )?;
        if let Some(number) = challenge.renews {
            if self.record(number)?.subject != person.subject {
                return Err(refused(
                    "the login is of another person than the enrollment",
                ));
            }
        }
        let _lock = self.lock()?;
        let mut ledger = self.ledger()?;
        let accepted_at = clock.now()?;
        if self.answered(&ledger, &request.binding)? != challenge || !challenge.open_at(accepted_at)
        {
            return Err(refused("the enrollment challenge is not open"));
        }
        self.require_unrevoked(&ledger, &challenge.keys)?;
        // The number is spent with the challenge, before anything is made of it.
        ledger
            .open
            .retain(|open| open.challenge != challenge.challenge);
        ledger.last_enrollment += 1;
        self.write_ledger(&ledger)?;
        let record = IntakeRecord {
            version: VERSION,
            number: ledger.last_enrollment,
            state: EnrollmentState::Taken,
            accepted_at,
            subject: person.subject.clone(),
            policy: self.policy.clone(),
            challenge,
            request,
            provider_keys: keys,
        };
        write_new(
            &self.record_path(record.number),
            &serde_json::to_vec_pretty(&record).map_err(Error::json_at(ErrorLayer::Policy))?,
            ErrorLayer::Policy,
        )?;
        Ok(record)
    }
    fn advance(
        &self,
        number: u64,
        admitted: &[EnrollmentState],
        state: EnrollmentState,
    ) -> Result<IntakeRecord> {
        let _lock = self.lock()?;
        let mut record = self.record(number)?;
        if !admitted.contains(&record.state) {
            return Err(refused("the enrollment is not in a state for this"));
        }
        record.state = state;
        atomic_write(
            &self.record_path(number),
            &serde_json::to_vec_pretty(&record).map_err(Error::json_at(ErrorLayer::Policy))?,
            ErrorLayer::Policy,
        )?;
        Ok(record)
    }
    /// Mark an enrollment whose purpose is fulfilled. Only then its keys prove
    /// ownership here, and only then it renews.
    pub fn complete(&self, number: u64) -> Result<IntakeRecord> {
        self.advance(
            number,
            &[EnrollmentState::Taken],
            EnrollmentState::Completed,
        )
    }
    /// Withdraw an enrollment and its keys. One that stopped half way can be
    /// withdrawn too, because a certificate may exist.
    #[implements("FR-025-AC-3", "FR-024-AC-4")]
    pub fn revoke(&self, number: u64) -> Result<IntakeRecord> {
        self.advance(
            number,
            &[
                EnrollmentState::Taken,
                EnrollmentState::Completed,
                EnrollmentState::Revoked,
            ],
            EnrollmentState::Revoked,
        )
    }
}

/// The ownership adapter of a receiver that enrolled the keys itself. It reads
/// the intake record and never judges the login again.
#[derive(Debug)]
pub struct EnrollmentEvidence(Enrollments);
impl EnrollmentEvidence {
    /// Read the receiver's own enrollments.
    pub const fn new(enrollments: Enrollments) -> Self {
        Self(enrollments)
    }
    /// The organisation policy in force.
    pub const fn policy(&self) -> &OrganisationPolicy {
        self.0.policy()
    }
    /// Resolve every key of one enrollment, which must still be the newest of
    /// each of its keys.
    #[implements("FR-024-AC-4", "FR-025-AC-6")]
    pub(crate) fn resolve_set(
        &self,
        number: u64,
        at: u64,
    ) -> std::result::Result<(IntakeRecord, Vec<Binding>), NonApproval> {
        let invalid = |reason| NonApproval::new(Outcome::Invalid, reason);
        let record = self
            .0
            .record(number)
            .map_err(|_| invalid("unknown_enrollment"))?;
        let bindings = record
            .binding()
            .keys
            .iter()
            .enumerate()
            .map(|(position, key)| {
                let public_key = public_key_line(key).ok_or_else(|| invalid("unknown_key"))?;
                let binding = self.resolve(&Credential::Key { public_key }, at, None)?;
                let own = record.bind(self.policy(), position, Vec::new())?;
                if binding.evidence_digest != own.evidence_digest {
                    return Err(invalid("a_newer_enrollment"));
                }
                Ok(binding)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((record, bindings))
    }
}
impl KeyOwnership for EnrollmentEvidence {
    #[implements("FR-019-AC-3", "FR-024-AC-4")]
    fn resolve(
        &self,
        credential: &Credential<'_>,
        at: u64,
        expected_subject: Option<&str>,
    ) -> std::result::Result<Binding, NonApproval> {
        let invalid = |reason| NonApproval::new(Outcome::Invalid, reason);
        let Credential::Key { public_key } = *credential else {
            return Err(NonApproval::new(Outcome::Unsupported, "not_a_plain_key"));
        };
        let store = &self.0;
        let records = store
            .ledger()
            .and_then(|ledger| store.records(&ledger))
            .map_err(|_| NonApproval::new(Outcome::Unavailable, "enrollment_store"))?;
        let mut found = None;
        for (record, file) in records {
            let position = record
                .binding()
                .keys
                .iter()
                .position(|key| public_key_line(key) == Some(public_key));
            let Some(position) = position else { continue };
            match record.state {
                EnrollmentState::Revoked => return Err(invalid("revoked")),
                EnrollmentState::Completed if found.is_none() => {
                    found = Some((record, file, position));
                }
                EnrollmentState::Completed | EnrollmentState::Taken => {}
            }
        }
        let (record, file, position) = found.ok_or_else(|| invalid("unknown_key"))?;
        let binding = record.bind(
            store.policy(),
            position,
            vec![store.policy_file.clone(), file],
        )?;
        if expected_subject.is_some_and(|subject| subject != binding.subject) {
            return Err(invalid("another_subject"));
        }
        if at < binding.valid_from {
            return Err(invalid("enrollment_not_yet_valid"));
        }
        if at >= binding.valid_until {
            return Err(NonApproval::new(Outcome::Expired, "enrollment"));
        }
        Ok(binding)
    }
}

#[cfg(all(test, unix))]
mod tests;
