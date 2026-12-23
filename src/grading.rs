// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Verifier policy, algorithm rules and the grading of signature sets.
//!
//! Part of the pure observation baseline: grading reads no clock, file or
//! process. Another verifier shares [`AlgorithmRule`], its deferral and
//! [`RuleInForce::judge`]; [`grade`] adds Signet's identity checks.
use std::fmt;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize, Serializer};

use crate::authenticator::AuthenticatorClass;
use crate::keys::{KeyList, KeyRole, KeyType, Keyed, RequiredFlags, Tier};
use crate::openssh::{successful_fingerprint, CheckRecord, Flags};

#[cfg(feature = "policy")]
mod document;
#[cfg(feature = "policy")]
pub use document::{sha256_digest, AppliedPolicy, PolicySource};

/// Largest integer every JSON reader holds exactly.
const MAX_INSTANT: u64 = 9_007_199_254_740_991;

/// Why a verifier policy refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDefect {
    /// Larger than [`VerifierPolicy::MAX_BYTES`].
    Oversized,
    /// Not the strict JSON form: syntax, type, unknown or repeated field.
    Document,
    /// A version other than 1.
    Version,
    /// A rule accepts no key type.
    EmptyAcceptedList,
    /// A rule lists a key type twice.
    RepeatedKeyType,
    /// A rule accepts a key type of the rejected tier.
    RejectedKeyType,
    /// A minimum tier other than classical_256 or classical_384.
    MinimumTier,
    /// No accepted key type reaches the minimum tier.
    MinimumTierUnreachable,
    /// Post-quantum is required and no accepted key type is post-quantum.
    PostQuantumUnreachable,
    /// Two purpose rules name one purpose kind.
    RepeatedPurpose,
    /// A cut-over outside 0..9007199254740991.
    CutOverRange,
    /// A cut-over in a policy that requires post-quantum nowhere.
    CutOverWithoutPostQuantum,
}
impl fmt::Display for PolicyDefect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Oversized => "verifier policy exceeds 64 KiB",
            Self::Document => "verifier policy is not the strict JSON form",
            Self::Version => "verifier policy version is not 1",
            Self::EmptyAcceptedList => "a rule accepts no key type",
            Self::RepeatedKeyType => "a rule lists a key type twice",
            Self::RejectedKeyType => "a rule accepts a key type of the rejected tier",
            Self::MinimumTier => "a minimum tier is not classical_256 or classical_384",
            Self::MinimumTierUnreachable => "no accepted key type reaches the minimum tier",
            Self::PostQuantumUnreachable => "post-quantum is required and none is accepted",
            Self::RepeatedPurpose => "two purpose rules name one purpose kind",
            Self::CutOverRange => "cut_over is out of range",
            Self::CutOverWithoutPostQuantum => "cut_over is set and no rule requires post-quantum",
        })
    }
}
impl std::error::Error for PolicyDefect {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleWire {
    accepted_key_types: Vec<KeyType>,
    minimum_tier: Tier,
    require_post_quantum: bool,
}
/// What one approval must meet. A rule no signature set could meet refuses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "RuleWire")]
pub struct AlgorithmRule {
    accepted_key_types: Vec<KeyType>,
    minimum_tier: Tier,
    require_post_quantum: bool,
}
impl TryFrom<RuleWire> for AlgorithmRule {
    type Error = PolicyDefect;
    fn try_from(wire: RuleWire) -> Result<Self, PolicyDefect> {
        Self::new(
            wire.accepted_key_types,
            wire.minimum_tier,
            wire.require_post_quantum,
        )
    }
}
impl AlgorithmRule {
    /// Check one rule.
    #[implements("FR-016-AC-2")]
    pub fn new(
        accepted_key_types: Vec<KeyType>,
        minimum_tier: Tier,
        require_post_quantum: bool,
    ) -> Result<Self, PolicyDefect> {
        if accepted_key_types.is_empty() {
            return Err(PolicyDefect::EmptyAcceptedList);
        }
        for (index, key_type) in accepted_key_types.iter().enumerate() {
            if accepted_key_types[..index].contains(key_type) {
                return Err(PolicyDefect::RepeatedKeyType);
            }
            if key_type.tier() == Tier::Rejected {
                return Err(PolicyDefect::RejectedKeyType);
            }
        }
        match minimum_tier {
            Tier::Classical256 | Tier::Classical384 => {}
            Tier::Rejected | Tier::PostQuantumDual => return Err(PolicyDefect::MinimumTier),
        }
        if !accepted_key_types
            .iter()
            .any(|key_type| key_type.tier() >= minimum_tier)
        {
            return Err(PolicyDefect::MinimumTierUnreachable);
        }
        if require_post_quantum
            && !accepted_key_types
                .iter()
                .any(|key_type| key_type.tier() == Tier::PostQuantumDual)
        {
            return Err(PolicyDefect::PostQuantumUnreachable);
        }
        Ok(Self {
            accepted_key_types,
            minimum_tier,
            require_post_quantum,
        })
    }
    /// Every key type the built-in default accepts.
    fn built_in() -> Self {
        Self {
            accepted_key_types: KeyType::ALL
                .iter()
                .copied()
                .filter(|key_type| key_type.tier() != Tier::Rejected)
                .collect(),
            minimum_tier: Tier::Classical256,
            require_post_quantum: false,
        }
    }
    /// Accepted key types, in the order the rule lists them.
    pub fn accepted_key_types(&self) -> &[KeyType] {
        &self.accepted_key_types
    }
    /// Lowest set tier the rule accepts.
    pub const fn minimum_tier(&self) -> Tier {
        self.minimum_tier
    }
    /// Whether a post-quantum signature is required.
    pub const fn require_post_quantum(&self) -> bool {
        self.require_post_quantum
    }
    fn accepts(&self, key_type: KeyType) -> bool {
        self.accepted_key_types.contains(&key_type)
    }
    /// This rule as it applies at `evaluated_at`: before a cut-over, and only
    /// then, its post-quantum requirement is deferred.
    #[implements("FR-016-AC-7")]
    pub fn in_force(&self, cut_over: Option<u64>, evaluated_at: u64) -> RuleInForce {
        let post_quantum_deferred =
            self.require_post_quantum && cut_over.is_some_and(|instant| evaluated_at < instant);
        RuleInForce {
            rule: self.clone(),
            post_quantum_deferred,
        }
    }
}

/// A rule with its deferral decided for one instant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleInForce {
    rule: AlgorithmRule,
    post_quantum_deferred: bool,
}

/// What a verifier knows about the strength of one valid signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StrengthInput {
    /// The observed SSH key type; it must be in the accepted list.
    Ssh(KeyType),
    /// A tier the verifier's own specification fixes for its evidence; the
    /// accepted list does not apply.
    FixedTier(Tier),
}
impl StrengthInput {
    const fn tier(self) -> Tier {
        match self {
            Self::Ssh(key_type) => key_type.tier(),
            Self::FixedTier(tier) => tier,
        }
    }
}

/// Whether a set of valid signatures is strong enough for a rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StrengthOutcome {
    /// The rule is met.
    Met,
    /// A signature's key type is not accepted, or a tier is rejected.
    WeakAlgorithm,
    /// The set tier is below the minimum.
    BelowPolicy,
    /// Post-quantum is required and absent.
    PostQuantumMissing,
}

/// The strength judgment of one set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Strength {
    /// Outcome under the rule in force.
    pub outcome: StrengthOutcome,
    /// Highest tier among the signatures; none when there is none.
    pub tier: Option<Tier>,
    /// The outcome with the deferred requirement applied; present exactly when
    /// the requirement is deferred.
    pub outcome_after_cut_over: Option<StrengthOutcome>,
}

impl RuleInForce {
    /// The rule.
    pub const fn rule(&self) -> &AlgorithmRule {
        &self.rule
    }
    /// Whether the rule's post-quantum requirement is not applied yet.
    pub const fn post_quantum_deferred(&self) -> bool {
        self.post_quantum_deferred
    }
    /// Judge the valid signatures of one set: the one definition of the three
    /// algorithm grades and the set tier.
    #[implements("FR-016-AC-6", "FR-016-AC-7", "FR-016-AC-9")]
    pub fn judge(&self, valid: &[StrengthInput]) -> Strength {
        let tier = valid.iter().map(|input| input.tier()).max();
        let outcome = |require_post_quantum: bool| {
            let weak = valid.iter().any(|input| {
                input.tier() == Tier::Rejected
                    || matches!(input, StrengthInput::Ssh(key_type) if !self.rule.accepts(*key_type))
            });
            if weak {
                StrengthOutcome::WeakAlgorithm
            } else if tier.is_none_or(|tier| tier < self.rule.minimum_tier) {
                StrengthOutcome::BelowPolicy
            } else if require_post_quantum && tier != Some(Tier::PostQuantumDual) {
                StrengthOutcome::PostQuantumMissing
            } else {
                StrengthOutcome::Met
            }
        };
        Strength {
            outcome: outcome(self.rule.require_post_quantum && !self.post_quantum_deferred),
            tier,
            outcome_after_cut_over: self.post_quantum_deferred.then(|| outcome(true)),
        }
    }
}

/// The signed purpose kinds a purpose rule can name.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PurposeKind {
    /// EA approval.
    EaApproval,
    /// Human attestation.
    ManualAttestation,
    /// Relay instruction.
    RelayInstruction,
    /// Command approval.
    CliApproval,
    /// Refusal of a command approval. No policy file can name it, because the
    /// command approval rule applies to it.
    #[serde(skip_deserializing)]
    CliDenial,
    /// Release artifacts and manifest.
    Release,
    /// Exported package and manifest.
    Package,
}
impl PurposeKind {
    /// Stable wire name.
    #[implements("FR-001-AC-4")]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EaApproval => "ea_approval",
            Self::ManualAttestation => "manual_attestation",
            Self::RelayInstruction => "relay_instruction",
            Self::CliApproval => "cli_approval",
            Self::CliDenial => "cli_denial",
            Self::Release => "release",
            Self::Package => "package",
        }
    }
    /// The kind whose purpose rule applies to this one.
    #[implements("FR-029-AC-4")]
    const fn ruled_as(self) -> Self {
        match self {
            Self::CliDenial => Self::CliApproval,
            Self::EaApproval
            | Self::ManualAttestation
            | Self::RelayInstruction
            | Self::CliApproval
            | Self::Release
            | Self::Package => self,
        }
    }
}

/// A rule that replaces the default rule, whole, for one purpose kind.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PurposeRule {
    /// Purpose kind it applies to.
    pub purpose: PurposeKind,
    /// The replacing rule.
    pub rule: AlgorithmRule,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurposeRuleWire {
    purpose: PurposeKind,
    rule: RuleWire,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyWire {
    version: u64,
    default_rule: RuleWire,
    #[serde(default)]
    purpose_rules: Vec<PurposeRuleWire>,
    #[serde(default)]
    cut_over: Option<u64>,
}

/// The receiver's algorithm policy, from trusted local configuration only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "PolicyWire")]
pub struct VerifierPolicy {
    version: u64,
    default_rule: AlgorithmRule,
    purpose_rules: Vec<PurposeRule>,
    cut_over: Option<u64>,
    #[serde(skip)]
    built_in: bool,
}
impl TryFrom<PolicyWire> for VerifierPolicy {
    type Error = PolicyDefect;
    #[implements("FR-016-AC-2")]
    fn try_from(wire: PolicyWire) -> Result<Self, PolicyDefect> {
        if wire.version != 1 {
            return Err(PolicyDefect::Version);
        }
        let default_rule = AlgorithmRule::try_from(wire.default_rule)?;
        let mut purpose_rules: Vec<PurposeRule> = Vec::new();
        for entry in wire.purpose_rules {
            if purpose_rules
                .iter()
                .any(|rule| rule.purpose == entry.purpose)
            {
                return Err(PolicyDefect::RepeatedPurpose);
            }
            purpose_rules.push(PurposeRule {
                purpose: entry.purpose,
                rule: AlgorithmRule::try_from(entry.rule)?,
            });
        }
        if let Some(instant) = wire.cut_over {
            if instant > MAX_INSTANT {
                return Err(PolicyDefect::CutOverRange);
            }
            if !default_rule.require_post_quantum
                && !purpose_rules
                    .iter()
                    .any(|entry| entry.rule.require_post_quantum)
            {
                return Err(PolicyDefect::CutOverWithoutPostQuantum);
            }
        }
        Ok(Self {
            version: wire.version,
            default_rule,
            purpose_rules,
            cut_over: wire.cut_over,
            built_in: false,
        })
    }
}
impl VerifierPolicy {
    /// Most bytes a policy document may have.
    pub const MAX_BYTES: usize = 65_536;
    /// Check a document's length before reading it.
    #[implements("FR-016-AC-2")]
    pub const fn check_len(length: usize) -> Result<(), PolicyDefect> {
        if length > Self::MAX_BYTES {
            Err(PolicyDefect::Oversized)
        } else {
            Ok(())
        }
    }
    /// The policy that applies when the receiver selects none.
    #[implements("FR-016-AC-4")]
    pub fn built_in() -> Self {
        Self {
            version: 1,
            default_rule: AlgorithmRule::built_in(),
            purpose_rules: Vec::new(),
            cut_over: None,
            built_in: true,
        }
    }
    /// The rule for a purpose kind at an instant the caller supplies.
    #[implements("FR-016-AC-5", "FR-016-AC-8", "FR-029-AC-4")]
    pub fn rule_in_force(&self, purpose: Option<PurposeKind>, evaluated_at: u64) -> AppliedRule {
        let purpose = purpose.map(PurposeKind::ruled_as);
        let replacing = self
            .purpose_rules
            .iter()
            .find(|entry| Some(entry.purpose) == purpose);
        let (name, rule) = match replacing {
            Some(entry) => (RuleName::Purpose(entry.purpose), &entry.rule),
            None if self.built_in => (RuleName::BuiltInDefault, &self.default_rule),
            None => (RuleName::ConfiguredDefault, &self.default_rule),
        };
        AppliedRule {
            name,
            evaluated_at,
            in_force: rule.in_force(self.cut_over, evaluated_at),
        }
    }
}

/// Which rule of a policy applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleName {
    /// The default rule of the built-in policy.
    BuiltInDefault,
    /// The default rule of a selected policy.
    ConfiguredDefault,
    /// The purpose rule of this kind.
    Purpose(PurposeKind),
}
impl RuleName {
    /// Stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltInDefault => "built_in_default",
            Self::ConfiguredDefault => "configured_default",
            Self::Purpose(kind) => kind.as_str(),
        }
    }
}
impl Serialize for RuleName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The rule in force, which one it is and the instant it was chosen for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedRule {
    /// Which rule.
    pub name: RuleName,
    /// The instant the caller gave.
    pub evaluated_at: u64,
    /// The rule and its deferral.
    pub in_force: RuleInForce,
}

/// The graded verdict; the first value, in this order, whose condition holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    /// A signature fails OpenSSH cryptography.
    InvalidSignature,
    /// A valid signature's key type is absent or not the enrolled one.
    KeyTypeMismatch,
    /// A valid signature is not by the enrolled key of its role.
    Untrusted,
    /// The primary signature lacks a required flag.
    PresenceMissing,
    /// An enrolled role has no signature.
    Incomplete,
    /// A key type the rule does not accept.
    WeakAlgorithm,
    /// The set tier is below the rule's minimum.
    BelowPolicy,
    /// Post-quantum is required and absent.
    PostQuantumMissing,
    /// None of the above.
    Approved,
}
impl Grade {
    /// Every grade, in the order that decides.
    pub const ALL: &'static [Self] = &[
        Self::InvalidSignature,
        Self::KeyTypeMismatch,
        Self::Untrusted,
        Self::PresenceMissing,
        Self::Incomplete,
        Self::WeakAlgorithm,
        Self::BelowPolicy,
        Self::PostQuantumMissing,
        Self::Approved,
    ];
    const fn of(outcome: StrengthOutcome) -> Self {
        match outcome {
            StrengthOutcome::Met => Self::Approved,
            StrengthOutcome::WeakAlgorithm => Self::WeakAlgorithm,
            StrengthOutcome::BelowPolicy => Self::BelowPolicy,
            StrengthOutcome::PostQuantumMissing => Self::PostQuantumMissing,
        }
    }
}

/// What the receiver's own enrollment says about one role. These are declared
/// facts; nothing here comes from the signature set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrolledRole {
    /// The role.
    pub role: KeyRole,
    /// Enrolled key type.
    pub key_type: KeyType,
    /// Allowed-signers principal.
    pub principal: String,
    /// Enrolled fingerprint.
    pub fingerprint: String,
    /// Flags the primary's mode promises; none for a companion.
    pub required_flags: RequiredFlags,
    /// Declared authenticator class.
    pub declared_class: AuthenticatorClass,
}

/// Exit and output of one `ssh-keygen -Y` run.
#[derive(Clone, Copy, Debug)]
pub struct RunOutput<'run> {
    /// Exit status; none when a signal ended the run.
    pub exit: Option<i32>,
    /// Standard output.
    pub stdout: &'run [u8],
    /// Diagnostics.
    pub stderr: &'run [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Observation {
    signature_valid: bool,
    record: Option<(KeyType, String)>,
    trusted_fingerprint: Option<String>,
    flags: Flags,
}

/// What verification observed for one role. A present signature's values come
/// from either the OpenSSH output reader or a structured provider observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleEvidence(Option<Observation>);
impl RoleEvidence {
    /// The set held no signature for the role.
    pub const ABSENT: Self = Self(None);
    /// Read the `-Y check-novalidate` run and the `-Y verify` trust run of one
    /// signature. The check run states validity, key type and fingerprint; the
    /// trust run states trust and flags only.
    #[implements("FR-003-AC-1", "FR-003-AC-11", "FR-003-AC-14", "FR-017-AC-3")]
    pub fn observed(
        check: RunOutput<'_>,
        trust: RunOutput<'_>,
        namespace: &str,
        principal: &str,
    ) -> Self {
        let signature_valid = check.exit == Some(0);
        let trusted = trust.exit == Some(0);
        Self(Some(Observation {
            signature_valid,
            record: signature_valid
                .then(|| CheckRecord::parse(check.stdout, namespace))
                .flatten()
                .map(|record| (*record.key_type().get(), record.fingerprint().get().clone())),
            trusted_fingerprint: trusted
                .then(|| successful_fingerprint(trust.stdout, principal, namespace))
                .flatten(),
            flags: if trusted {
                Flags::from_verify_stderr(trust.stderr)
            } else {
                Flags::default()
            },
        }))
    }

    /// Use structured facts returned by a receiver-selected signature provider.
    ///
    /// A key type and fingerprint are present only when the provider parsed a
    /// unique successful check record. Trust and flags remain separate facts.
    #[implements("FR-020-AC-2", "FR-020-AC-4", "FR-020-AC-6")]
    pub fn from_provider(observation: ProviderObservation) -> Self {
        let record = if observation.signature_valid {
            match (observation.observed_key_type, observation.fingerprint) {
                (Some(key_type), Some(fingerprint)) => Some((key_type, fingerprint)),
                _ => None,
            }
        } else {
            None
        };
        let trusted_fingerprint = observation
            .principal_trusted
            .then(|| record.as_ref().map(|(_, fingerprint)| fingerprint.clone()))
            .flatten();
        Self(Some(Observation {
            signature_valid: observation.signature_valid,
            record,
            trusted_fingerprint,
            flags: observation.flags,
        }))
    }
}

/// The independent facts an in-process verifier observes for one SSHSIG.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderObservation {
    /// Cryptographic verification over the exact payload and namespace.
    pub signature_valid: bool,
    /// The allowed-signers snapshot accepted the receiver principal and key.
    pub principal_trusted: bool,
    /// Key type parsed from a unique successful cryptographic record.
    pub observed_key_type: Option<KeyType>,
    /// Fingerprint parsed from that same successful record.
    pub fingerprint: Option<String>,
    /// Flags from the successful trust verification, or unknown otherwise.
    pub flags: Flags,
}

/// One enrolled role with what was observed for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleInput {
    /// The receiver's enrollment of the role.
    pub enrolled: EnrolledRole,
    /// The observation.
    pub evidence: RoleEvidence,
}
impl Keyed for EnrolledRole {
    fn role(&self) -> KeyRole {
        self.role
    }
}
impl Keyed for RoleInput {
    fn role(&self) -> KeyRole {
        self.enrolled.role
    }
}

/// What verification observed for one enrolled role.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SignatureObservation {
    /// The role.
    pub role: KeyRole,
    /// The set held a signature for this role.
    pub present: bool,
    /// The check run succeeded.
    pub signature_valid: bool,
    /// Trust run succeeded for the enrolled key, matching the check record.
    pub principal_trusted: bool,
    /// Fingerprint of the check record.
    pub fingerprint: Option<String>,
    /// Key type of the check record.
    pub observed_key_type: Option<KeyType>,
    /// Enrolled key type.
    pub enrolled_key_type: KeyType,
    /// Observed and enrolled key types are equal.
    pub key_type_matches: bool,
    /// Tier of the observed key type.
    pub tier: Option<Tier>,
    /// The observed key type is in the rule's accepted list.
    pub type_accepted: bool,
    /// Flags of the successful trust run; unknown otherwise.
    pub flags: Flags,
    /// Observed user presence.
    pub user_present: Option<bool>,
    /// Observed user verification.
    pub user_verified: Option<bool>,
    /// Every required flag was observed.
    pub required_flags_met: bool,
    /// Declared by the receiver's enrollment, never observed.
    pub declared_class: AuthenticatorClass,
}
impl SignatureObservation {
    /// The facts of one role alone, as one signing step reads them. The
    /// algorithm rule decides no fact here.
    #[cfg(feature = "runtime")]
    pub(crate) fn of_step(input: &RoleInput) -> Self {
        Self::new(
            input,
            VerifierPolicy::built_in()
                .rule_in_force(None, 0)
                .in_force
                .rule(),
        )
    }
    fn new(input: &RoleInput, rule: &AlgorithmRule) -> Self {
        let enrolled = &input.enrolled;
        let observed = input.evidence.0.as_ref();
        let record = observed.and_then(|observation| observation.record.as_ref());
        let fingerprint = record.map(|(_, fingerprint)| fingerprint.clone());
        let key_type = record.map(|(key_type, _)| *key_type);
        let flags = observed.map_or_else(Flags::default, |observation| observation.flags);
        let principal_trusted = observed.is_some_and(|observation| {
            fingerprint.as_ref() == Some(&enrolled.fingerprint)
                && observation.trusted_fingerprint == fingerprint
        });
        Self {
            role: enrolled.role,
            present: observed.is_some(),
            signature_valid: observed.is_some_and(|observation| observation.signature_valid),
            principal_trusted,
            fingerprint,
            observed_key_type: key_type,
            enrolled_key_type: enrolled.key_type,
            key_type_matches: key_type == Some(enrolled.key_type),
            tier: key_type.map(KeyType::tier),
            type_accepted: key_type.is_some_and(|key_type| rule.accepts(key_type)),
            flags,
            user_present: flags.user_present(),
            user_verified: flags.user_verified(),
            required_flags_met: enrolled.required_flags.satisfied_by(flags),
            declared_class: enrolled.declared_class,
        }
    }
}

/// The grade of one set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Graded {
    /// The verdict.
    pub grade: Grade,
    /// Highest tier among valid signatures; none when none is valid.
    pub tier: Option<Tier>,
    /// The grade with the deferred requirement applied; present exactly when it
    /// is deferred.
    pub grade_after_cut_over: Option<Grade>,
    /// One observation per enrolled role, in signing order.
    pub signatures: Vec<SignatureObservation>,
}

/// Grade one signature set. The list pairs each enrolled role with its evidence,
/// so a missing, doubled or misordered role cannot be represented.
#[implements("FR-017-AC-1", "FR-017-AC-4", "FR-016-AC-6", "FR-013-AC-7")]
pub fn grade(set: &KeyList<RoleInput>, rule: &RuleInForce) -> Graded {
    let signatures: Vec<_> = set
        .iter()
        .map(|input| SignatureObservation::new(input, rule.rule()))
        .collect();
    let valid: Vec<_> = signatures
        .iter()
        .filter(|signature| signature.signature_valid)
        .filter_map(|signature| signature.observed_key_type.map(StrengthInput::Ssh))
        .collect();
    let strength = rule.judge(&valid);
    let any = |condition: fn(&SignatureObservation) -> bool| signatures.iter().any(condition);
    let identity = if any(|s| s.present && !s.signature_valid) {
        Some(Grade::InvalidSignature)
    } else if any(|s| s.present && !s.key_type_matches) {
        Some(Grade::KeyTypeMismatch)
    } else if any(|s| s.present && !s.principal_trusted) {
        Some(Grade::Untrusted)
    } else if any(|s| s.present && !s.required_flags_met) {
        Some(Grade::PresenceMissing)
    } else if any(|s| !s.present) {
        Some(Grade::Incomplete)
    } else {
        None
    };
    Graded {
        grade: identity.unwrap_or_else(|| Grade::of(strength.outcome)),
        tier: strength.tier,
        grade_after_cut_over: strength
            .outcome_after_cut_over
            .map(|after| identity.unwrap_or_else(|| Grade::of(after))),
        signatures,
    }
}
