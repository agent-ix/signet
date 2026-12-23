// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Receiving a signature set and reaching a verdict on it.
//!
//! Audience, clock, enrollment, verifier policy, signature provider and replay
//! store are the receiver's. Nothing in the response chooses any of them.
use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

use ix_trace_rs::implements;
use serde::Serialize;

use crate::capability::Recognized;
use crate::grading::{
    AppliedPolicy, EnrolledRole, Grade, Graded, ProviderObservation, PurposeKind, RoleEvidence,
    RoleInput, SignatureObservation, grade,
};
use crate::identity::ReceiverEnrollment;
use crate::keys::{KeyList, KeyRole, KeyType, SignerMode, Tier, required_flags};
use crate::openssh::{CheckRecord, Flags, OpenSsh, Verification};
use crate::replay::ReplayStore;
use crate::statement::{Response, SignatureEntry, Statement};
use crate::{Error, ErrorCode, ErrorLayer, Machine, Result, UndeclaredTransition};

pub mod policy;
pub use policy::{PolicySources, SelectedPolicy};

/// The exact receiver- and statement-derived inputs for one present signature.
pub struct SignatureInput<'a> {
    /// Canonical Request signing bytes.
    pub payload: &'a [u8],
    /// Exact signature bytes from the Response entry.
    pub signature: &'a [u8],
    /// Signet purpose namespace.
    pub namespace: &'a str,
    /// Receiver-enrolled principal.
    pub principal: &'a str,
    /// Receiver-enrolled role.
    pub role: KeyRole,
    /// Receiver-enrolled key type.
    pub key_type: KeyType,
    /// Receiver-enrolled fingerprint.
    pub fingerprint: &'a str,
    /// Exact receiver-snapshotted allowed-signers bytes.
    pub allowed_signers: &'a [u8],
}

/// Receiver-selected Response context that is checked before any signature
/// provider call.
#[derive(Clone, Copy)]
pub struct ExpectedContext<'a> {
    /// The exact purpose kind the receiver expects.
    pub purpose: PurposeKind,
    /// The exact audience the receiver expects.
    pub audience: &'a str,
    /// The exact subject digest the receiver expects.
    pub subject_digest: &'a str,
}

/// Receiver-selected in-process verifier for one signature set.
///
/// Implementations receive only the exact signing bytes and receiver trust
/// snapshot. Signet owns response admission, role comparisons, required flags,
/// and grading; providers return observations and cannot return a grade.
pub trait SignatureProvider {
    /// Refuse before any signature observation when this provider does not
    /// support an enrolled key type.
    fn supports(&self, key_type: KeyType) -> Result<()>;

    /// Verify one signature and return independent cryptographic and trust
    /// observations.
    fn observe(&self, input: SignatureInput<'_>) -> Result<ProviderObservation>;
}

/// The receiver's clock, in Unix seconds.
pub trait ReceiverClock {
    /// The current instant.
    fn now(&self) -> Result<u64>;
}
/// The system clock of the receiving host.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;
impl ReceiverClock for SystemClock {
    fn now(&self) -> Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| {
                Error::new(
                    ErrorCode::Policy,
                    ErrorLayer::Replay,
                    "system clock precedes epoch",
                )
            })
    }
}

/// States of one verification of one response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptanceState {
    /// A strict bounded response was decoded.
    Received,
    /// Statement, audience, policy and, when consuming, the window hold.
    Admitted,
    /// The set's shape and the enrolled key types hold.
    Observing,
    /// One observation per enrolled role and one grade.
    Graded,
    /// Approved, and a single-use nonce is durably consumed.
    Accepted,
    /// Nothing is consumed.
    Refused,
}
impl AcceptanceState {
    /// Every state.
    pub const ALL: &'static [Self] = &[
        Self::Received,
        Self::Admitted,
        Self::Observing,
        Self::Graded,
        Self::Accepted,
        Self::Refused,
    ];
    const fn name(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Admitted => "admitted",
            Self::Observing => "observing",
            Self::Graded => "graded",
            Self::Accepted => "accepted",
            Self::Refused => "refused",
        }
    }
}
/// Operations of the acceptance machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptanceStep {
    /// `admit`.
    Admit,
    /// `open_set`.
    OpenSet,
    /// `observe_signature`.
    Observe,
    /// `grade`.
    Grade,
    /// `accept`.
    Accept,
    /// `refuse`.
    Refuse,
}
impl AcceptanceStep {
    /// Every operation.
    pub const ALL: &'static [Self] = &[
        Self::Admit,
        Self::OpenSet,
        Self::Observe,
        Self::Grade,
        Self::Accept,
        Self::Refuse,
    ];
    const fn name(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::OpenSet => "open_set",
            Self::Observe => "observe_signature",
            Self::Grade => "grade",
            Self::Accept => "accept",
            Self::Refuse => "refuse",
        }
    }
}
/// The one transition function of the acceptance machine.
#[implements("FR-013-AC-5", "FR-017-AC-5")]
pub fn next(
    state: AcceptanceState,
    step: AcceptanceStep,
) -> std::result::Result<AcceptanceState, UndeclaredTransition> {
    use AcceptanceState as State;
    use AcceptanceStep as Step;
    let undeclared = UndeclaredTransition {
        machine: Machine::Acceptance,
        state: state.name(),
        event: step.name(),
    };
    match state {
        State::Received => match step {
            Step::Admit => Ok(State::Admitted),
            Step::Refuse => Ok(State::Refused),
            Step::OpenSet | Step::Observe | Step::Grade | Step::Accept => Err(undeclared),
        },
        State::Admitted => match step {
            Step::OpenSet => Ok(State::Observing),
            Step::Refuse => Ok(State::Refused),
            Step::Admit | Step::Observe | Step::Grade | Step::Accept => Err(undeclared),
        },
        State::Observing => match step {
            Step::Observe => Ok(State::Observing),
            Step::Grade => Ok(State::Graded),
            Step::Refuse => Ok(State::Refused),
            Step::Admit | Step::OpenSet | Step::Accept => Err(undeclared),
        },
        State::Graded => match step {
            Step::Accept => Ok(State::Accepted),
            Step::Refuse => Ok(State::Refused),
            Step::Admit | Step::OpenSet | Step::Observe | Step::Grade => Err(undeclared),
        },
        State::Accepted | State::Refused => Err(undeclared),
    }
}

/// The result of acceptance or re-evaluation of one response. Only this module
/// builds one.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AcceptanceVerdict {
    grade: Grade,
    tier: Option<Tier>,
    policy: AppliedPolicy,
    grade_after_cut_over: Option<Grade>,
    signatures: Vec<SignatureObservation>,
    display_digest_bound: bool,
    window_open: bool,
    helper_enrollment_trusted: bool,
    trusted_display: bool,
    accepted: bool,
    /// The receiver's own enrolled mode, named by a presence refusal.
    #[serde(skip)]
    primary_mode: SignerMode,
}
impl AcceptanceVerdict {
    /// The graded verdict.
    pub const fn grade(&self) -> Grade {
        self.grade
    }
    /// Highest tier among valid signatures.
    pub const fn tier(&self) -> Option<Tier> {
        self.tier
    }
    /// The policy and rule that graded.
    pub const fn policy(&self) -> &AppliedPolicy {
        &self.policy
    }
    /// The grade with a deferred requirement applied.
    pub const fn grade_after_cut_over(&self) -> Option<Grade> {
        self.grade_after_cut_over
    }
    /// One observation per enrolled role, in signing order.
    pub fn signatures(&self) -> &[SignatureObservation] {
        &self.signatures
    }
    /// The display digest the signatures cover matched the request.
    pub const fn display_digest_bound(&self) -> bool {
        self.display_digest_bound
    }
    /// The signer's display was a qualified trusted display.
    pub const fn trusted_display(&self) -> bool {
        self.trusted_display
    }
    /// The request window was open by the receiver clock.
    pub const fn window_open(&self) -> bool {
        self.window_open
    }
    /// Approved and, for a single-use purpose, its nonce consumed.
    pub const fn accepted(&self) -> bool {
        self.accepted
    }
    /// The code and layer acceptance reports for a set that is not approved.
    #[implements("FR-017-AC-5")]
    pub fn refusal(&self) -> Option<Error> {
        let (code, layer, message) = match self.grade {
            Grade::Approved => return None,
            Grade::InvalidSignature => (
                ErrorCode::Signature,
                ErrorLayer::Request,
                "a signature does not verify",
            ),
            Grade::Incomplete => (
                ErrorCode::Signature,
                ErrorLayer::Request,
                "an enrolled role has no signature",
            ),
            Grade::KeyTypeMismatch => (
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "a signature's key type is not the enrolled one",
            ),
            Grade::Untrusted => (
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "a signature is not by the enrolled signer",
            ),
            Grade::PresenceMissing => return Some(self.presence_refusal()),
            Grade::WeakAlgorithm => (
                ErrorCode::Algorithm,
                ErrorLayer::Policy,
                "a key type is not accepted by the rule",
            ),
            Grade::BelowPolicy => (
                ErrorCode::Algorithm,
                ErrorLayer::Policy,
                "the set is below the minimum tier",
            ),
            Grade::PostQuantumMissing => (
                ErrorCode::Algorithm,
                ErrorLayer::Policy,
                "the rule requires a post-quantum signature",
            ),
        };
        Some(Error::new(code, layer, message))
    }
    /// The refusal of the primary's observed flags.
    fn presence_refusal(&self) -> Error {
        let flags = self
            .signatures
            .iter()
            .find(|signature| signature.role == KeyRole::Primary)
            .map(|signature| signature.flags)
            .unwrap_or_default();
        presence_refusal(self.primary_mode, flags)
    }
}

/// Name the enrolled mode, what it requires and what the primary's trust run
/// reported.
#[implements("FR-003-AC-14")]
pub(crate) fn presence_refusal(primary_mode: SignerMode, flags: Flags) -> Error {
    let mode = primary_mode.as_str();
    let required = required_flags(KeyRole::Primary, primary_mode);
    let required = match (required.user_present, required.user_verified) {
        (true, true) => "UP and UV",
        (true, false) => "UP",
        (false, true) => "UV",
        (false, false) => "none",
    };
    let observed = match (flags.user_present(), flags.user_verified()) {
        (Some(up), Some(uv)) => {
            let flag = |set| if set { "set" } else { "clear" };
            format!("UP {}, UV {}", flag(up), flag(uv))
        }
        _ => "unknown".to_owned(),
    };
    let mut refused = Error::new(
        ErrorCode::Presence,
        ErrorLayer::Device,
        format!(
            "a required presence flag is missing: mode {mode} requires {required}, \
                 observed {observed}"
        ),
    );
    for (key, value) in [
        ("mode", mode),
        ("required_flags", required),
        ("observed_flags", observed.as_str()),
    ] {
        refused.context.insert(key.into(), value.into());
    }
    refused
}

/// An approved statement: the authority to consume its nonce. Only a graded
/// approval builds one.
#[derive(Debug)]
pub(crate) struct Approved<'a> {
    statement: &'a Statement,
    support: Support<'a>,
}
/// What an approval rests on until its commit.
#[derive(Debug)]
enum Support<'a> {
    Signatures(&'a ReceiverEnrollment),
    /// A provider's token, and the first instant after it ended.
    #[cfg(feature = "identity")]
    Push(u64),
}
impl<'a> Approved<'a> {
    /// A statement whose signature set was graded approved under `enrollment`.
    const fn by_signatures(statement: &'a Statement, enrollment: &'a ReceiverEnrollment) -> Self {
        Self {
            statement,
            support: Support::Signatures(enrollment),
        }
    }
    /// A statement a person approved through a provider.
    #[cfg(feature = "identity")]
    pub(crate) const fn by_push(evaluated: &'a crate::identity::push::Evaluated<'a>) -> Self {
        Self {
            statement: evaluated.statement(),
            support: Support::Push(evaluated.token_ends()),
        }
    }
    pub(crate) const fn statement(&self) -> &Statement {
        self.statement
    }
    /// Whether the commit consumes the nonce. A push always does.
    #[implements("FR-019-AC-5")]
    pub(crate) const fn single_use(&self) -> bool {
        match self.support {
            Support::Signatures(_) => self.statement.fields().purpose.single_use(),
            #[cfg(feature = "identity")]
            Support::Push(_) => true,
        }
    }
    /// Whether the trust behind the approval still holds at the commit.
    #[implements("FR-002-AC-5", "FR-025-AC-7")]
    pub(crate) fn require_committable(&self, now: u64) -> Result<()> {
        match self.support {
            Support::Signatures(enrollment) => {
                enrollment.require_committable(self.statement.fields().purpose.kind(), now)
            }
            #[cfg(feature = "identity")]
            Support::Push(ends) if now < ends => Ok(()),
            #[cfg(feature = "identity")]
            Support::Push(_) => Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Policy,
                "the provider's token ended before the commit",
            )),
        }
    }
}

/// Whether the statement's window is open at `now`.
pub(crate) fn window_open(statement: &Statement, now: u64) -> bool {
    let fields = statement.fields();
    now >= fields.issued_at && fields.expires_at.is_none_or(|end| now < end)
}

/// What the observation of a set produced.
pub(crate) struct Observed {
    pub(crate) verdict: AcceptanceVerdict,
}

struct Receiver<'a> {
    enrollment: &'a ReceiverEnrollment,
    policy: &'a SelectedPolicy,
    audience: &'a str,
    expected_context: Option<ExpectedContext<'a>>,
    provider: &'a dyn SignatureProvider,
}

struct OpenSshProvider<'a> {
    tool: &'a OpenSsh,
    recognized: RefCell<Vec<Recognized>>,
}
impl SignatureProvider for OpenSshProvider<'_> {
    #[implements("FR-017-AC-8", "FR-020-AC-3")]
    fn supports(&self, key_type: KeyType) -> Result<()> {
        self.recognized
            .borrow_mut()
            .push(self.tool.recognize(key_type)?);
        Ok(())
    }

    #[implements("FR-003-AC-6", "FR-003-AC-11", "FR-003-AC-14", "FR-020-AC-2")]
    fn observe(&self, input: SignatureInput<'_>) -> Result<ProviderObservation> {
        let cached = self.recognized.borrow();
        let recognized = cached
            .iter()
            .find(|recognized| recognized.key_type() == input.key_type)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Unavailable,
                    ErrorLayer::Tool,
                    "key type was not preflighted by the selected tool",
                )
            })?;
        let verification = self.tool.verify_raw(
            input.payload,
            input.signature,
            input.namespace,
            input.principal,
            input.fingerprint,
            recognized,
            input.allowed_signers,
        )?;
        Ok(open_ssh_observation(verification, input.namespace))
    }
}

#[implements(
    "FR-003-AC-2",
    "FR-003-AC-4",
    "FR-003-AC-11",
    "FR-003-AC-14",
    "FR-020-AC-2"
)]
fn open_ssh_observation(verification: Verification, namespace: &str) -> ProviderObservation {
    let record = (verification.check_exit == Some(0))
        .then(|| CheckRecord::parse(verification.check_stdout.as_bytes(), namespace))
        .flatten();
    let (observed_key_type, fingerprint) = record.as_ref().map_or((None, None), |record| {
        (
            Some(*record.key_type().get()),
            Some(record.fingerprint().get().clone()),
        )
    });
    ProviderObservation {
        signature_valid: verification.signature_valid,
        principal_trusted: verification.principal_trusted,
        observed_key_type,
        fingerprint,
        flags: verification.trust_flags,
    }
}

/// An entry for each role must be enrolled, unrepeated and in signing order.
#[implements("FR-017-AC-2")]
fn entries<'a>(
    response: &'a Response,
    enrollment: &ReceiverEnrollment,
) -> Result<Vec<(EnrolledRole, Option<&'a SignatureEntry>)>> {
    let mut remaining = response.signatures().iter().peekable();
    let paired = enrollment
        .roles()
        .iter()
        .map(|role| {
            (
                role.clone(),
                remaining.next_if(|entry| entry.role == role.role),
            )
        })
        .collect();
    if remaining.next().is_some() {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "signature roles are not the enrolled roles once each in signing order",
        ));
    }
    Ok(paired)
}

/// Run admission, the set shape, every observation and the grade.
#[implements(
    "FR-017-AC-1",
    "FR-017-AC-2",
    "FR-017-AC-3",
    "FR-017-AC-8",
    "FR-003-AC-4",
    "FR-003-AC-12",
    "FR-003-AC-13",
    "FR-016-AC-10",
    "FR-001-AC-5",
    "FR-020-AC-2",
    "FR-020-AC-3",
    "FR-020-AC-4",
    "FR-020-AC-7"
)]
fn observe_set(
    state: &mut AcceptanceState,
    response: &Response,
    receiver: &Receiver<'_>,
    consuming: bool,
    now: u64,
) -> Result<Observed> {
    let statement = response.request().statement();
    let fields = statement.fields();
    let open = window_open(statement, now);
    let context_matches = receiver.expected_context.as_ref().is_none_or(|expected| {
        fields.purpose.kind() == expected.purpose
            && fields.subject_digest == expected.subject_digest
    });
    let principal_matches =
        receiver.expected_context.is_none() || fields.principal == receiver.enrollment.principal();
    if fields.audience != receiver.audience
        || !context_matches
        || !principal_matches
        || (consuming && !open)
    {
        let (code, layer, message) = if !principal_matches {
            (
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "request principal does not match receiver enrollment",
            )
        } else {
            (
                ErrorCode::Policy,
                ErrorLayer::Request,
                "receiver context or acceptance window does not match",
            )
        };
        return Err(Error::new(code, layer, message));
    }
    receiver
        .enrollment
        .require_current(fields.purpose.kind(), now)?;
    *state = next(*state, AcceptanceStep::Admit)?;

    // The shape is checked before any command runs.
    let paired = entries(response, receiver.enrollment)?;
    for (role, _) in &paired {
        receiver.provider.supports(role.key_type)?;
    }
    *state = next(*state, AcceptanceStep::OpenSet)?;

    let payload = response.request().signing_bytes()?;
    let namespace = fields.purpose.namespace();
    let mut inputs = Vec::new();
    for (enrolled, entry) in paired {
        let evidence = match entry {
            None => RoleEvidence::ABSENT,
            Some(entry) => {
                crate::native::check(
                    receiver.enrollment.primary_mode(),
                    entry.role,
                    &payload,
                    namespace,
                    entry.signature.as_bytes(),
                )?;
                RoleEvidence::from_provider(receiver.provider.observe(SignatureInput {
                    payload: &payload,
                    signature: entry.signature.as_bytes(),
                    namespace,
                    principal: if receiver.expected_context.is_some() {
                        receiver.enrollment.principal()
                    } else {
                        &fields.principal
                    },
                    role: enrolled.role,
                    key_type: enrolled.key_type,
                    fingerprint: &enrolled.fingerprint,
                    allowed_signers: receiver.enrollment.allowed_signers(),
                })?)
            }
        };
        inputs.push(RoleInput { enrolled, evidence });
        *state = next(*state, AcceptanceStep::Observe)?;
    }

    let set = KeyList::new(inputs)
        .map_err(|defect| Error::new(ErrorCode::Policy, ErrorLayer::Policy, defect.to_string()))?;
    let applied = receiver
        .policy
        .policy()
        .rule_in_force(Some(fields.purpose.kind()), now);
    let Graded {
        grade,
        tier,
        grade_after_cut_over,
        signatures,
    } = grade(&set, &applied.in_force);
    *state = next(*state, AcceptanceStep::Grade)?;
    Ok(Observed {
        verdict: AcceptanceVerdict {
            grade,
            tier,
            policy: AppliedPolicy::new(
                receiver.policy.source(),
                receiver.policy.digest().to_owned(),
                &applied,
            ),
            grade_after_cut_over,
            signatures,
            display_digest_bound: true,
            window_open: open,
            helper_enrollment_trusted: false,
            trusted_display: false,
            accepted: false,
            primary_mode: receiver.enrollment.primary_mode(),
        },
    })
}

/// Verify a response and, when its grade is approved, consume its nonce.
///
/// A set that is not approved returns a verdict with `accepted` false; its
/// [`AcceptanceVerdict::refusal`] names the code and layer.
#[implements("FR-002-AC-1", "FR-002-AC-2", "FR-017-AC-5", "FR-017-AC-9")]
pub fn accept(
    response: &Response,
    receiver: &ReceiverEnrollment,
    policy: &SelectedPolicy,
    audience: &str,
    clock: &dyn ReceiverClock,
    tool: &OpenSsh,
    replay: &ReplayStore,
) -> Result<AcceptanceVerdict> {
    let mut state = AcceptanceState::Received;
    let provider = OpenSshProvider {
        tool,
        recognized: RefCell::new(Vec::new()),
    };
    let receiver = Receiver {
        enrollment: receiver,
        policy,
        audience,
        expected_context: None,
        provider: &provider,
    };
    let observed = observe_set(&mut state, response, &receiver, true, clock.now()?)?;
    let mut verdict = observed.verdict;
    if verdict.grade != Grade::Approved {
        next(state, AcceptanceStep::Refuse)?;
        return Ok(verdict);
    }
    replay.consume(
        &Approved::by_signatures(response.request().statement(), receiver.enrollment),
        clock,
    )?;
    next(state, AcceptanceStep::Accept)?;
    verdict.accepted = true;
    Ok(verdict)
}

/// Grade a response again under the receiver's current enrollment and rule. It
/// needs no open window, has no replay store to touch and accepts nothing.
#[implements("FR-017-AC-6", "FR-017-AC-7", "FR-002-AC-3")]
pub fn reevaluate(
    response: &Response,
    receiver: &ReceiverEnrollment,
    policy: &SelectedPolicy,
    audience: &str,
    clock: &dyn ReceiverClock,
    tool: &OpenSsh,
) -> Result<AcceptanceVerdict> {
    let provider = OpenSshProvider {
        tool,
        recognized: RefCell::new(Vec::new()),
    };
    Ok(inspect_with(response, receiver, policy, audience, None, clock, &provider)?.verdict)
}

/// Re-evaluate a response using a receiver-selected in-process signature
/// provider. Signet retains response admission, receiver identity comparisons,
/// required-flag checks and grading. No replay store is read or written.
#[implements(
    "FR-020-AC-1",
    "FR-020-AC-2",
    "FR-020-AC-3",
    "FR-020-AC-5",
    "FR-020-AC-6",
    "FR-020-AC-7"
)]
pub fn reevaluate_with(
    response: &Response,
    receiver: &ReceiverEnrollment,
    policy: &SelectedPolicy,
    expected_context: ExpectedContext<'_>,
    clock: &dyn ReceiverClock,
    provider: &dyn SignatureProvider,
) -> Result<AcceptanceVerdict> {
    Ok(inspect_with(
        response,
        receiver,
        policy,
        expected_context.audience,
        Some(expected_context),
        clock,
        provider,
    )?
    .verdict)
}

pub(crate) fn inspect(
    response: &Response,
    receiver: &ReceiverEnrollment,
    policy: &SelectedPolicy,
    audience: &str,
    clock: &dyn ReceiverClock,
    tool: &OpenSsh,
) -> Result<Observed> {
    let provider = OpenSshProvider {
        tool,
        recognized: RefCell::new(Vec::new()),
    };
    inspect_with(response, receiver, policy, audience, None, clock, &provider)
}

#[implements("FR-020-AC-2", "FR-020-AC-5", "FR-020-AC-7")]
fn inspect_with(
    response: &Response,
    receiver: &ReceiverEnrollment,
    policy: &SelectedPolicy,
    audience: &str,
    expected_context: Option<ExpectedContext<'_>>,
    clock: &dyn ReceiverClock,
    provider: &dyn SignatureProvider,
) -> Result<Observed> {
    let mut state = AcceptanceState::Received;
    let receiver = Receiver {
        enrollment: receiver,
        policy,
        audience,
        expected_context,
        provider,
    };
    observe_set(&mut state, response, &receiver, false, clock.now()?)
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::{AcceptanceVerdict, SelectedPolicy, open_ssh_observation};
    use crate::authenticator::AuthenticatorClass;
    use crate::grading::{AppliedPolicy, Grade, SignatureObservation};
    use crate::keys::{KeyRole, KeyType, SignerMode};
    use crate::openssh::{Flags, Verification};
    use crate::{ErrorCode, ErrorLayer};

    #[test]
    #[trace("FR-003-AC-2", "FR-003-AC-4", "FR-003-AC-14", "FR-020-AC-2")]
    fn open_ssh_adapter_keeps_known_trust_flags_when_enrolled_fingerprint_fails() {
        let fingerprint = format!("SHA256:{}A", "A".repeat(42));
        let verification = Verification {
            signature_valid: true,
            principal_trusted: false,
            fingerprint: Some(fingerprint.clone()),
            flags: Flags::default(),
            trust_flags: Flags { raw: Some(0x05) },
            check_exit: Some(0),
            check_stdout: format!("Good \"ns\" signature with ED25519 key {fingerprint}\n"),
            check_stderr: String::new(),
            verify_exit: Some(0),
            verify_stdout: String::new(),
            verify_stderr: String::new(),
        };
        let observation = open_ssh_observation(verification, "ns");
        assert!(observation.signature_valid);
        assert!(!observation.principal_trusted);
        assert_eq!(observation.observed_key_type, Some(KeyType::Ed25519));
        assert_eq!(
            observation.fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(observation.flags.raw, Some(0x05));
    }

    #[test]
    #[trace("FR-017-AC-5", "FR-013-AC-7", "FR-003-AC-14")]
    fn each_grade_names_its_own_refusal_code_and_layer() {
        let policy = SelectedPolicy::built_in().unwrap();
        let applied = policy.policy().rule_in_force(None, 1);
        let mut verdict = AcceptanceVerdict {
            grade: Grade::Approved,
            tier: None,
            policy: AppliedPolicy::new(policy.source(), policy.digest().to_owned(), &applied),
            grade_after_cut_over: None,
            signatures: Vec::new(),
            display_digest_bound: true,
            window_open: true,
            helper_enrollment_trusted: false,
            trusted_display: false,
            accepted: false,
            primary_mode: SignerMode::YubikeyUv,
        };
        assert!(verdict.refusal().is_none());
        for (grade, code, layer) in [
            (
                Grade::InvalidSignature,
                ErrorCode::Signature,
                ErrorLayer::Request,
            ),
            (
                Grade::KeyTypeMismatch,
                ErrorCode::Identity,
                ErrorLayer::Identity,
            ),
            (Grade::Untrusted, ErrorCode::Identity, ErrorLayer::Policy),
            (
                Grade::PresenceMissing,
                ErrorCode::Presence,
                ErrorLayer::Device,
            ),
            (Grade::Incomplete, ErrorCode::Signature, ErrorLayer::Request),
            (
                Grade::WeakAlgorithm,
                ErrorCode::Algorithm,
                ErrorLayer::Policy,
            ),
            (Grade::BelowPolicy, ErrorCode::Algorithm, ErrorLayer::Policy),
            (
                Grade::PostQuantumMissing,
                ErrorCode::Algorithm,
                ErrorLayer::Policy,
            ),
        ] {
            verdict.grade = grade;
            let refused = verdict.refusal().unwrap();
            assert_eq!((refused.code, refused.layer), (code, layer), "{grade:?}");
        }
    }

    fn primary_with(flags: Option<u8>) -> SignatureObservation {
        let flags = Flags { raw: flags };
        SignatureObservation {
            role: KeyRole::Primary,
            present: true,
            signature_valid: true,
            principal_trusted: true,
            fingerprint: None,
            observed_key_type: Some(KeyType::Ed25519Sk),
            enrolled_key_type: KeyType::Ed25519Sk,
            key_type_matches: true,
            tier: None,
            type_accepted: true,
            flags,
            user_present: flags.user_present(),
            user_verified: flags.user_verified(),
            required_flags_met: false,
            declared_class: AuthenticatorClass::YubikeyFido2,
        }
    }

    #[test]
    #[trace("FR-003-AC-14")]
    fn a_presence_refusal_names_the_mode_and_the_required_and_observed_flags() {
        let policy = SelectedPolicy::built_in().unwrap();
        let applied = policy.policy().rule_in_force(None, 1);
        for (mode, raw, named, required, observed) in [
            (
                SignerMode::YubikeyTouch,
                Some(0x04),
                "yubikey_touch",
                "UP",
                "UP clear, UV set",
            ),
            (
                SignerMode::YubikeyUv,
                Some(0x01),
                "yubikey_uv",
                "UP and UV",
                "UP set, UV clear",
            ),
            (
                SignerMode::MacosNative,
                None,
                "macos_native",
                "UP",
                "unknown",
            ),
        ] {
            let refused = AcceptanceVerdict {
                grade: Grade::PresenceMissing,
                tier: None,
                policy: AppliedPolicy::new(policy.source(), policy.digest().to_owned(), &applied),
                grade_after_cut_over: None,
                signatures: vec![primary_with(raw)],
                display_digest_bound: true,
                window_open: true,
                helper_enrollment_trusted: false,
                trusted_display: false,
                accepted: false,
                primary_mode: mode,
            }
            .refusal()
            .unwrap();
            assert_eq!(
                (refused.code, refused.layer),
                (ErrorCode::Presence, ErrorLayer::Device)
            );
            assert_eq!(refused.context["mode"], named);
            assert_eq!(refused.context["required_flags"], required);
            assert_eq!(refused.context["observed_flags"], observed);
            assert!(refused.message.ends_with(&format!(
                "mode {named} requires {required}, observed {observed}"
            )));
        }
    }
}
