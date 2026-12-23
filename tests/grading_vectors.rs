// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Grading against the version 2 golden vectors. Uses only the pure baseline,
//! and every observation is read from OpenSSH record and flag lines.
use ix_signet::authenticator::{
    AuthenticatorClass, AuthenticatorEnrollment, AuthenticatorEnrollmentEntry, EnrollmentDefect,
    AUTHENTICATOR_ENROLLMENT_PROTOCOL,
};
use ix_signet::grading::{
    grade, AlgorithmRule, EnrolledRole, Grade, Graded, PolicyDefect, PurposeKind, RoleEvidence,
    RoleInput, RuleName, RunOutput, StrengthInput, StrengthOutcome, VerifierPolicy,
};
use ix_signet::keys::{required_flags, KeyList, KeyListDefect, KeyRole, KeyType, SignerMode, Tier};
use ix_trace_rs::trace;
use serde_json::{json, Value};

const NAMESPACE: &str = "ns";
const PRINCIPAL: &str = "operator";
const UP: u8 = 0x01;
const UP_UV: u8 = 0x05;

fn fingerprint(key: char) -> String {
    format!("SHA256:{}A", key.to_string().repeat(42))
}
fn companion() -> EnrolledRole {
    EnrolledRole {
        role: KeyRole::Companion,
        key_type: KeyType::Mldsa44Ed25519,
        principal: PRINCIPAL.into(),
        fingerprint: fingerprint('C'),
        required_flags: required_flags(KeyRole::Companion, SignerMode::Software),
        declared_class: AuthenticatorClass::Software,
    }
}
fn primary(key_type: KeyType, mode: SignerMode) -> EnrolledRole {
    EnrolledRole {
        role: KeyRole::Primary,
        key_type,
        principal: PRINCIPAL.into(),
        fingerprint: fingerprint('P'),
        required_flags: required_flags(KeyRole::Primary, mode),
        declared_class: if mode == SignerMode::MacosNative {
            AuthenticatorClass::MacosSeBiometric
        } else {
            AuthenticatorClass::YubikeyFido2
        },
    }
}
fn touch() -> EnrolledRole {
    primary(KeyType::Ed25519Sk, SignerMode::YubikeyTouch)
}
fn enclave() -> EnrolledRole {
    primary(KeyType::EcdsaSk, SignerMode::MacosNative)
}

/// What the two OpenSSH runs printed for one signature.
fn runs(valid: bool, name: &str, key: &str, trusted: bool, flags: Option<u8>) -> RoleEvidence {
    let check = if valid {
        format!("Good \"{NAMESPACE}\" signature with {name} key {key}\n")
    } else {
        String::new()
    };
    let verify = if trusted {
        format!("Good \"{NAMESPACE}\" signature for {PRINCIPAL} with {name} key {key}\n")
    } else {
        "Could not verify signature.\n".to_owned()
    };
    let diagnostics = flags.map_or_else(String::new, |value| {
        format!("debug2: sig_verify: signature details: counter = 7, flags = {value:#04x}\n")
    });
    RoleEvidence::observed(
        RunOutput {
            exit: Some(if valid { 0 } else { 255 }),
            stdout: check.as_bytes(),
            stderr: b"",
        },
        RunOutput {
            exit: Some(if trusted { 0 } else { 255 }),
            stdout: verify.as_bytes(),
            stderr: diagnostics.as_bytes(),
        },
        NAMESPACE,
        PRINCIPAL,
    )
}
/// A good signature by the enrolled key, with these flags.
fn signed(enrolled: &EnrolledRole, flags: u8) -> RoleEvidence {
    let name = enrolled.key_type.verify_names()[0];
    runs(true, name, &enrolled.fingerprint, true, Some(flags))
}
fn ok(enrolled: EnrolledRole) -> RoleInput {
    let evidence = signed(&enrolled, UP);
    RoleInput { enrolled, evidence }
}
fn absent(enrolled: EnrolledRole) -> RoleInput {
    RoleInput {
        enrolled,
        evidence: RoleEvidence::ABSENT,
    }
}
fn bad(enrolled: EnrolledRole) -> RoleInput {
    let name = enrolled.key_type.verify_names()[0];
    let evidence = runs(false, name, &enrolled.fingerprint, false, None);
    RoleInput { enrolled, evidence }
}
fn with(enrolled: EnrolledRole, evidence: RoleEvidence) -> RoleInput {
    RoleInput { enrolled, evidence }
}

fn rule(minimum: &str, post_quantum: bool, without: Option<KeyType>) -> Value {
    let accepted: Vec<_> = KeyType::ALL
        .iter()
        .copied()
        .filter(|key_type| key_type.tier() != Tier::Rejected && Some(*key_type) != without)
        .collect();
    json!({
        "accepted_key_types": accepted,
        "minimum_tier": minimum,
        "require_post_quantum": post_quantum,
    })
}
fn policy(default_rule: Value) -> VerifierPolicy {
    serde_json::from_value(json!({"version": 1, "default_rule": default_rule})).unwrap()
}
fn r384() -> VerifierPolicy {
    policy(rule("classical_384", false, None))
}
fn rpq() -> VerifierPolicy {
    policy(rule("classical_256", true, None))
}

fn graded(inputs: Vec<RoleInput>, policy: &VerifierPolicy, instant: u64) -> Graded {
    let set = KeyList::new(inputs).unwrap();
    let applied = policy.rule_in_force(Some(PurposeKind::ManualAttestation), instant);
    grade(&set, &applied.in_force)
}

#[test]
#[trace(
    "FR-016-AC-6",
    "FR-017-AC-3",
    "FR-017-AC-4",
    "FR-017-AC-9",
    "FR-015-AC-9"
)]
fn grading_vectors_gv_01_to_16_and_23() {
    use Grade::{
        Approved, BelowPolicy, Incomplete, InvalidSignature, KeyTypeMismatch, PostQuantumMissing,
        PresenceMissing, Untrusted, WeakAlgorithm,
    };
    use Tier::{Classical256, Classical384, PostQuantumDual};

    let default = VerifierPolicy::built_in();
    let both = policy(rule("classical_384", true, None));
    let rx = policy(rule("classical_256", false, Some(KeyType::EcdsaSk)));
    let p384 = || primary(KeyType::Ecdsa384Sk, SignerMode::YubikeyUv);
    let dual = |p: RoleInput| vec![ok(companion()), p];
    let companion_as_primary = runs(true, "MLDSA44-ED25519", &fingerprint('C'), false, Some(UP));
    let ed25519_primary = runs(true, "ED25519", &fingerprint('P'), true, Some(UP));
    let unlisted = runs(true, "ED25519-SK", &fingerprint('X'), false, None);
    let cases = [
        (
            "GV-01",
            vec![ok(touch())],
            &default,
            Approved,
            Some(Classical256),
        ),
        (
            "GV-02",
            vec![ok(touch())],
            &r384(),
            BelowPolicy,
            Some(Classical256),
        ),
        (
            "GV-03",
            vec![ok(touch())],
            &rpq(),
            PostQuantumMissing,
            Some(Classical256),
        ),
        (
            "GV-04",
            vec![with(p384(), signed(&p384(), UP_UV))],
            &r384(),
            Approved,
            Some(Classical384),
        ),
        (
            "GV-05",
            dual(ok(touch())),
            &default,
            Approved,
            Some(PostQuantumDual),
        ),
        (
            "GV-06",
            dual(ok(touch())),
            &both,
            Approved,
            Some(PostQuantumDual),
        ),
        (
            "GV-07",
            vec![absent(companion()), ok(touch())],
            &default,
            Incomplete,
            Some(Classical256),
        ),
        (
            "GV-08",
            vec![bad(companion()), ok(touch())],
            &default,
            InvalidSignature,
            Some(Classical256),
        ),
        (
            "GV-09",
            dual(bad(touch())),
            &default,
            InvalidSignature,
            Some(PostQuantumDual),
        ),
        (
            "GV-10",
            dual(with(touch(), signed(&touch(), 0))),
            &default,
            PresenceMissing,
            Some(PostQuantumDual),
        ),
        (
            "GV-11",
            vec![with(touch(), ed25519_primary)],
            &default,
            KeyTypeMismatch,
            Some(Classical256),
        ),
        (
            "GV-12",
            dual(with(touch(), companion_as_primary)),
            &default,
            KeyTypeMismatch,
            Some(PostQuantumDual),
        ),
        (
            "GV-13",
            vec![with(touch(), unlisted)],
            &default,
            Untrusted,
            Some(Classical256),
        ),
        (
            "GV-14",
            dual(ok(enclave())),
            &rx,
            WeakAlgorithm,
            Some(PostQuantumDual),
        ),
        (
            "GV-15",
            dual(ok(enclave())),
            &r384(),
            Approved,
            Some(PostQuantumDual),
        ),
        (
            "GV-16",
            vec![ok(enclave())],
            &r384(),
            BelowPolicy,
            Some(Classical256),
        ),
        (
            "GV-23",
            vec![absent(companion()), bad(touch())],
            &default,
            InvalidSignature,
            None,
        ),
    ];
    for (id, inputs, policy, expected, tier) in cases {
        let result = graded(inputs, policy, 1_000_000);
        assert_eq!((result.grade, result.tier), (expected, tier), "{id}");
        assert_eq!(result.grade_after_cut_over, None, "{id}");
    }
}

#[test]
#[trace(
    "FR-029-AC-4",
    "FR-016-AC-5",
    "FR-016-AC-7",
    "FR-016-AC-8",
    "FR-017-AC-7"
)]
fn grading_vectors_gv_17_18_20_21_22_and_26() {
    let cut_over = |default_rule: Value| -> VerifierPolicy {
        serde_json::from_value(
            json!({"version": 1, "default_rule": default_rule, "cut_over": 1000}),
        )
        .unwrap()
    };
    let rpq_later = cut_over(rule("classical_256", true, None));
    for (id, instant, expected, after) in [
        (
            "GV-17",
            500,
            Grade::Approved,
            Some(Grade::PostQuantumMissing),
        ),
        ("GV-18", 1000, Grade::PostQuantumMissing, None),
    ] {
        let applied = rpq_later.rule_in_force(None, instant);
        assert_eq!(applied.in_force.post_quantum_deferred(), after.is_some());
        assert_eq!(applied.evaluated_at, instant);
        let result = graded(vec![ok(touch())], &rpq_later, instant);
        assert_eq!(
            (result.grade, result.grade_after_cut_over, result.tier),
            (expected, after, Some(Tier::Classical256)),
            "{id}"
        );
    }
    let result = graded(
        vec![ok(touch())],
        &cut_over(rule("classical_384", true, None)),
        500,
    );
    assert_eq!(
        (result.grade, result.grade_after_cut_over),
        (Grade::BelowPolicy, Some(Grade::BelowPolicy)),
        "GV-26"
    );
    // GV-20: the same evidence under the receiver's stricter rules.
    for (policy, expected) in [
        (VerifierPolicy::built_in(), Grade::Approved),
        (r384(), Grade::BelowPolicy),
        (rpq(), Grade::PostQuantumMissing),
    ] {
        assert_eq!(graded(vec![ok(touch())], &policy, 1).grade, expected);
    }
    // GV-21 and GV-22: a purpose rule replaces the default whole, for its kind.
    let by_purpose: VerifierPolicy = serde_json::from_value(json!({
        "version": 1,
        "default_rule": rule("classical_256", false, None),
        "purpose_rules": [{"purpose": "cli_approval", "rule": rule("classical_256", true, None)}],
    }))
    .unwrap();
    let set = KeyList::new([ok(touch())]).unwrap();
    for (id, purpose, name, expected) in [
        (
            "GV-21",
            PurposeKind::RelayInstruction,
            RuleName::ConfiguredDefault,
            Grade::Approved,
        ),
        (
            "GV-22",
            PurposeKind::CliApproval,
            RuleName::Purpose(PurposeKind::CliApproval),
            Grade::PostQuantumMissing,
        ),
        (
            "a denial takes the approval's rule",
            PurposeKind::CliDenial,
            RuleName::Purpose(PurposeKind::CliApproval),
            Grade::PostQuantumMissing,
        ),
    ] {
        let applied = by_purpose.rule_in_force(Some(purpose), 1);
        assert_eq!(applied.name, name, "{id}");
        assert_eq!(grade(&set, &applied.in_force).grade, expected, "{id}");
    }
    assert_eq!(
        VerifierPolicy::built_in().rule_in_force(None, 1).name,
        RuleName::BuiltInDefault
    );
}

#[test]
#[trace("FR-005-AC-15", "FR-017-AC-3", "FR-015-AC-9")]
fn a_software_p256_key_never_passes_for_the_enclave_primary() {
    // A real software ECDSA signature: valid, even listed as trusted, with the
    // observed name ECDSA where ECDSA-SK is enrolled.
    let software = runs(true, "ECDSA", &fingerprint('P'), true, None);
    let result = graded(
        vec![ok(companion()), with(enclave(), software)],
        &VerifierPolicy::built_in(),
        1,
    );
    assert_eq!(result.grade, Grade::KeyTypeMismatch);
    let primary = result.signatures.last().unwrap();
    assert_eq!(primary.observed_key_type, Some(KeyType::Ecdsa));
    assert_eq!(primary.enrolled_key_type, KeyType::EcdsaSk);
}

#[test]
#[trace("FR-016-AC-5")]
fn release_and_package_select_independent_policy_rules() {
    let policy: VerifierPolicy = serde_json::from_value(json!({
        "version": 1,
        "default_rule": rule("classical_256", false, None),
        "purpose_rules": [
            {"purpose": "release", "rule": rule("classical_256", true, None)},
            {"purpose": "package", "rule": rule("classical_384", false, None)}
        ],
    }))
    .unwrap();
    let keys = KeyList::new([ok(touch())]).unwrap();
    for (purpose, expected) in [
        (PurposeKind::Release, Grade::PostQuantumMissing),
        (PurposeKind::Package, Grade::BelowPolicy),
        (PurposeKind::EaApproval, Grade::Approved),
    ] {
        let applied = policy.rule_in_force(Some(purpose), 1);
        assert_eq!(grade(&keys, &applied.in_force).grade, expected);
    }
}

#[test]
#[trace("FR-017-AC-1", "FR-003-AC-1", "FR-003-AC-14")]
fn observations_are_one_per_enrolled_role_and_unknown_stays_unknown() {
    let untrusted = runs(true, "ED25519-SK", &fingerprint('X'), false, Some(UP));
    let result = graded(
        vec![absent(companion()), with(touch(), untrusted)],
        &VerifierPolicy::built_in(),
        1,
    );
    let [companion, primary] = result.signatures.as_slice() else {
        panic!("one observation per role");
    };
    assert_eq!(companion.role, KeyRole::Companion);
    assert!(!companion.present && !companion.signature_valid && !companion.principal_trusted);
    assert_eq!(
        (
            companion.fingerprint.clone(),
            companion.observed_key_type,
            companion.tier
        ),
        (None, None, None)
    );
    // A companion requires no flag, so unknown flags still meet its requirement.
    assert!(companion.required_flags_met);
    // An untrusted key still has an observed type; its trust run states nothing.
    assert!(primary.signature_valid && !primary.principal_trusted);
    assert_eq!(primary.fingerprint, Some(fingerprint('X')));
    assert_eq!(primary.observed_key_type, Some(KeyType::Ed25519Sk));
    assert_eq!((primary.flags.raw, primary.user_present), (None, None));
    assert!(!primary.required_flags_met);
    // A name no release verifies yields no type, so the set cannot match.
    let unnamed = runs(true, "MLDSA87-P384", &fingerprint('P'), true, Some(UP));
    let result = graded(vec![with(touch(), unnamed)], &VerifierPolicy::built_in(), 1);
    assert_eq!((result.grade, result.tier), (Grade::KeyTypeMismatch, None));
}

#[test]
#[trace("FR-015-AC-9", "FR-017-AC-1")]
fn a_set_that_is_not_a_key_list_cannot_be_graded() {
    assert_eq!(
        KeyList::new([ok(companion())]),
        Err(KeyListDefect::MissingPrimary)
    );
    assert_eq!(
        KeyList::new([ok(touch()), ok(touch())]),
        Err(KeyListDefect::RepeatedRole)
    );
    assert_eq!(
        KeyList::new([ok(touch()), ok(companion())]),
        Err(KeyListDefect::CompanionAfterPrimary)
    );
}

/// What one role's signature turned out to be.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fact {
    Absent,
    Invalid,
    Signed {
        observed: KeyType,
        trusted: bool,
        flags: bool,
    },
}
impl Fact {
    fn input(self, enrolled: EnrolledRole) -> RoleInput {
        match self {
            Self::Absent => absent(enrolled),
            Self::Invalid => bad(enrolled),
            Self::Signed {
                observed,
                trusted,
                flags,
            } => {
                let key = if trusted {
                    enrolled.fingerprint.clone()
                } else {
                    fingerprint('X')
                };
                let evidence = runs(
                    true,
                    observed.verify_names()[0],
                    &key,
                    trusted,
                    Some(if flags { UP } else { 0 }),
                );
                with(enrolled, evidence)
            }
        }
    }
}

/// The Grade table of the spec, written out independently of `grade`.
fn oracle(set: &[(KeyRole, KeyType, Fact)], accepted: &[KeyType], minimum: u8, pq: bool) -> Grade {
    let strength = |key_type| match key_type {
        KeyType::Mldsa44Ed25519 | KeyType::Mldsa87P384 => 3,
        KeyType::Ecdsa384Sk => 2,
        KeyType::Rsa | KeyType::Dsa => 0,
        _ => 1,
    };
    let signed = |test: &dyn Fn(KeyRole, KeyType, KeyType, bool, bool) -> bool| {
        set.iter().any(|&(role, enrolled, fact)| match fact {
            Fact::Signed {
                observed,
                trusted,
                flags,
            } => test(role, enrolled, observed, trusted, flags),
            Fact::Absent | Fact::Invalid => false,
        })
    };
    let best = set
        .iter()
        .filter_map(|&(_, _, fact)| match fact {
            Fact::Signed { observed, .. } => Some(strength(observed)),
            Fact::Absent | Fact::Invalid => None,
        })
        .max()
        .unwrap_or(0);
    if set.iter().any(|&(_, _, fact)| fact == Fact::Invalid) {
        Grade::InvalidSignature
    } else if signed(&|_, enrolled, observed, _, _| enrolled != observed) {
        Grade::KeyTypeMismatch
    } else if signed(&|_, _, _, trusted, _| !trusted) {
        Grade::Untrusted
    } else if signed(&|role, _, _, _, flags| role == KeyRole::Primary && !flags) {
        Grade::PresenceMissing
    } else if set.iter().any(|&(_, _, fact)| fact == Fact::Absent) {
        Grade::Incomplete
    } else if signed(&|_, _, observed, _, _| !accepted.contains(&observed)) {
        Grade::WeakAlgorithm
    } else if best < minimum {
        Grade::BelowPolicy
    } else if pq && best < 3 {
        Grade::PostQuantumMissing
    } else {
        Grade::Approved
    }
}

#[test]
#[trace("FR-017-AC-4", "FR-016-AC-6", "FR-016-AC-7")]
fn every_combination_of_role_facts_and_rules_gets_the_first_grade_that_holds() {
    let mut facts = vec![Fact::Absent, Fact::Invalid];
    for observed in [KeyType::Ed25519Sk, KeyType::Mldsa44Ed25519, KeyType::Ecdsa] {
        for trusted in [true, false] {
            for flags in [true, false] {
                facts.push(Fact::Signed {
                    observed,
                    trusted,
                    flags,
                });
            }
        }
    }
    let rules = [
        (None, "classical_256", 1, false),
        (None, "classical_384", 2, false),
        (None, "classical_256", 1, true),
        (None, "classical_384", 2, true),
        (Some(KeyType::Ed25519Sk), "classical_256", 1, false),
    ];
    let mut seen = Vec::new();
    for (without, minimum_name, minimum, pq) in rules {
        let accepted: Vec<_> = KeyType::ALL
            .iter()
            .copied()
            .filter(|key_type| key_type.tier() != Tier::Rejected && Some(*key_type) != without)
            .collect();
        let now = policy(rule(minimum_name, pq, without));
        for &first in &facts {
            for second in std::iter::once(None).chain(facts.iter().copied().map(Some)) {
                let mut set = Vec::new();
                let mut inputs = Vec::new();
                if let Some(fact) = second {
                    set.push((KeyRole::Companion, KeyType::Mldsa44Ed25519, fact));
                    inputs.push(fact.input(companion()));
                }
                set.push((KeyRole::Primary, KeyType::Ed25519Sk, first));
                inputs.push(first.input(touch()));
                let result = graded(inputs.clone(), &now, 1);
                let expected = oracle(&set, &accepted, minimum, pq);
                assert_eq!(result.grade, expected, "{set:?} {minimum_name} {pq}");
                if !seen.contains(&expected) {
                    seen.push(expected);
                }
                if pq {
                    // A cut-over defers only post-quantum: before it the grade is
                    // the one with that requirement removed, from it on the full one.
                    let later: VerifierPolicy = serde_json::from_value(json!({
                        "version": 1,
                        "default_rule": rule(minimum_name, true, without),
                        "cut_over": 10,
                    }))
                    .unwrap();
                    let before = graded(inputs.clone(), &later, 9);
                    assert_eq!(before.grade, oracle(&set, &accepted, minimum, false));
                    assert_eq!(before.grade_after_cut_over, Some(expected));
                    let after = graded(inputs, &later, 10);
                    assert_eq!((after.grade, after.grade_after_cut_over), (expected, None));
                }
            }
        }
    }
    for grade in Grade::ALL {
        assert!(seen.contains(grade), "{grade:?} never reached");
    }
}

#[test]
#[trace("FR-016-AC-9", "FR-016-AC-7")]
fn another_verifier_judges_a_fixed_tier_without_the_accepted_list() {
    let only_post_quantum = ix_signet::grading::AlgorithmRule::new(
        vec![KeyType::Mldsa44Ed25519],
        Tier::Classical256,
        true,
    )
    .unwrap();
    let fixed = StrengthInput::FixedTier(Tier::Classical256);
    let pq = StrengthInput::Ssh(KeyType::Mldsa44Ed25519);
    let now = only_post_quantum.in_force(None, 5);
    assert_eq!(
        now.judge(&[fixed]).outcome,
        StrengthOutcome::PostQuantumMissing
    );
    assert_eq!(now.judge(&[fixed, pq]).outcome, StrengthOutcome::Met);
    assert_eq!(
        now.judge(&[StrengthInput::Ssh(KeyType::Ed25519)]).outcome,
        StrengthOutcome::WeakAlgorithm
    );
    assert_eq!(
        now.judge(&[StrengthInput::FixedTier(Tier::Rejected)])
            .outcome,
        StrengthOutcome::WeakAlgorithm
    );
    let empty = now.judge(&[]);
    assert_eq!(
        (empty.outcome, empty.tier),
        (StrengthOutcome::BelowPolicy, None)
    );
    let deferred = only_post_quantum.in_force(Some(10), 5).judge(&[fixed]);
    assert_eq!(deferred.outcome, StrengthOutcome::Met);
    assert_eq!(
        deferred.outcome_after_cut_over,
        Some(StrengthOutcome::PostQuantumMissing)
    );
}

/// The enrollment declares a touch-mode security key; the evidence says a
/// software key signed with no flags line. Only the evidence fills the observed
/// fields, and the declaration stays under its own name.
#[test]
#[trace("FR-013-AC-1")]
fn a_declared_mode_never_fills_an_observed_value() {
    let enrolled = touch();
    let software = runs(true, "ED25519", &fingerprint('S'), false, None);
    let result = graded(
        vec![with(enrolled.clone(), software)],
        &VerifierPolicy::built_in(),
        1,
    );
    let [seen] = result.signatures.as_slice() else {
        panic!("one observation per role");
    };
    assert_eq!(seen.observed_key_type, Some(KeyType::Ed25519));
    assert_eq!(seen.fingerprint, Some(fingerprint('S')));
    assert_eq!((seen.user_present, seen.user_verified), (None, None));
    assert_eq!(seen.enrolled_key_type, enrolled.key_type);
    assert_eq!(seen.declared_class, enrolled.declared_class);

    let unsigned = graded(vec![absent(enrolled)], &VerifierPolicy::built_in(), 1);
    let seen = &unsigned.signatures[0];
    assert_eq!(
        (&seen.fingerprint, seen.observed_key_type, seen.flags.raw),
        (&None, None, None)
    );
    assert_eq!((seen.user_present, seen.user_verified), (None, None));
}

/// Every item a consumer without default features is promised, used through the
/// public API. `make test` also builds and runs this file that way.
#[test]
#[trace("FR-010-AC-5")]
fn the_pure_baseline_offers_rules_policy_grading_and_enrollment_types() {
    assert_eq!(KeyType::Ed25519.tier(), Tier::Classical256);
    assert_eq!(
        AlgorithmRule::new(Vec::new(), Tier::Classical256, false),
        Err(PolicyDefect::EmptyAcceptedList)
    );
    let rule = AlgorithmRule::new(vec![KeyType::Mldsa44Ed25519], Tier::Classical256, true).unwrap();
    let deferred = rule.in_force(Some(10), 5);
    assert!(deferred.post_quantum_deferred());
    assert_eq!(
        deferred
            .judge(&[StrengthInput::FixedTier(Tier::Classical256)])
            .outcome,
        StrengthOutcome::Met
    );
    assert_eq!(VerifierPolicy::MAX_BYTES, 64 * 1024);
    assert_eq!(
        VerifierPolicy::check_len(VerifierPolicy::MAX_BYTES + 1),
        Err(PolicyDefect::Oversized)
    );
    let built_in = VerifierPolicy::built_in();
    let result = graded(vec![ok(touch())], &built_in, 1);
    assert_eq!(result.grade, Grade::Approved);

    let digest = format!("sha256:{}", "0".repeat(64));
    let enrollment = AuthenticatorEnrollment {
        protocol: AUTHENTICATOR_ENROLLMENT_PROTOCOL.into(),
        allowed_signers_sha256: digest.clone(),
        entries: vec![AuthenticatorEnrollmentEntry {
            principal: PRINCIPAL.into(),
            role: KeyRole::Primary,
            key_type: KeyType::Ed25519Sk,
            key_fingerprint: fingerprint('P'),
            authenticator_class: AuthenticatorClass::YubikeyFido2,
        }],
    };
    assert_eq!(enrollment.validate(&digest), Ok(()));
    assert_eq!(
        enrollment.validate("sha256:other"),
        Err(EnrollmentDefect::AllowedSignersDigest)
    );
}
