// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The verifier policy decoder and digest of the `policy` feature.
use ix_signet::grading::{PolicyDefect, VerifierPolicy};
use ix_trace_rs::trace;
use serde_json::{json, Value};

const VECTORS: &str = include_str!("../spec/assurance/golden-vectors-v2.json");

fn rule(accepted: &[&str], minimum: &str, post_quantum: bool) -> Value {
    json!({
        "accepted_key_types": accepted,
        "minimum_tier": minimum,
        "require_post_quantum": post_quantum,
    })
}

fn decode(policy: &Value) -> Result<VerifierPolicy, PolicyDefect> {
    VerifierPolicy::decode(&serde_json::to_vec(policy).unwrap())
}

#[test]
#[trace("FR-016-AC-4", "FR-016-AC-10", "FR-010-AC-6")]
fn the_built_in_policy_and_its_spellings_have_the_vector_digest() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let built_in = &vectors["built_in_policy"];
    assert_eq!(
        VerifierPolicy::built_in().digest().unwrap(),
        built_in["policy_digest"].as_str().unwrap()
    );
    // PD-01 omits cut_over and purpose_rules; absence does not change the digest.
    for vector in vectors["policy_digest_vectors"].as_array().unwrap() {
        let text = vector["file_text"].as_str().unwrap();
        let policy = VerifierPolicy::decode(text.as_bytes()).unwrap();
        assert_eq!(
            policy.digest().unwrap(),
            vector["policy_digest"].as_str().unwrap()
        );
        let spelled = vector["canonical"].as_str().unwrap();
        assert_eq!(VerifierPolicy::decode(spelled.as_bytes()).unwrap(), policy);
        assert_eq!(
            serde_json::to_value(&policy).unwrap(),
            serde_json::from_str::<Value>(spelled).unwrap()
        );
    }
}

#[test]
#[trace("FR-016-AC-2")]
fn every_policy_vector_refuses_with_its_defect() {
    let good = rule(&["ed25519_sk"], "classical_256", false);
    let post_quantum = rule(&["mldsa44_ed25519"], "classical_256", true);
    let policy = |default_rule: &Value| json!({"version": 1, "default_rule": default_rule});
    assert!(decode(&policy(&good)).is_ok());
    for (id, document, defect) in [
        (
            "PV-01",
            policy(&rule(&[], "classical_256", false)),
            PolicyDefect::EmptyAcceptedList,
        ),
        (
            "PV-02",
            policy(&rule(&["ed25519", "rsa"], "classical_256", false)),
            PolicyDefect::RejectedKeyType,
        ),
        (
            "PV-03",
            policy(&rule(&["ed25519_sk", "ed25519_sk"], "classical_256", false)),
            PolicyDefect::RepeatedKeyType,
        ),
        (
            "PV-04",
            policy(&rule(&["mldsa44_ed25519"], "post_quantum_dual", false)),
            PolicyDefect::MinimumTier,
        ),
        (
            "PV-04 rejected",
            policy(&rule(&["ed25519"], "rejected", false)),
            PolicyDefect::MinimumTier,
        ),
        (
            "PV-05",
            policy(&rule(&["ed25519_sk"], "classical_384", false)),
            PolicyDefect::MinimumTierUnreachable,
        ),
        (
            "PV-06",
            policy(&rule(&["ed25519_sk", "ecdsa384_sk"], "classical_256", true)),
            PolicyDefect::PostQuantumUnreachable,
        ),
        (
            "PV-07",
            json!({"version": 1, "default_rule": good, "purpose_rules": [
                {"purpose": "cli_approval", "rule": good},
                {"purpose": "cli_approval", "rule": good},
            ]}),
            PolicyDefect::RepeatedPurpose,
        ),
        (
            "PV-08 version",
            json!({"version": 2, "default_rule": good}),
            PolicyDefect::Version,
        ),
        (
            "PV-08 unknown",
            json!({"version": 1, "default_rule": good, "extra": 1}),
            PolicyDefect::Document,
        ),
        (
            "PV-08 unknown in a rule",
            policy(
                &json!({"accepted_key_types": ["ed25519"], "minimum_tier": "classical_256",
                "require_post_quantum": false, "extra": 1}),
            ),
            PolicyDefect::Document,
        ),
        (
            "PV-09",
            json!({"version": 1, "default_rule": good, "cut_over": 1000}),
            PolicyDefect::CutOverWithoutPostQuantum,
        ),
        (
            "cut_over range",
            json!({"version": 1, "default_rule": post_quantum,
                "cut_over": 9_007_199_254_740_992_u64}),
            PolicyDefect::CutOverRange,
        ),
    ] {
        assert_eq!(decode(&document), Err(defect), "{id}");
        // The strict serde form of the baseline refuses the same documents.
        if !matches!(defect, PolicyDefect::Document) {
            let error = serde_json::from_value::<VerifierPolicy>(document).unwrap_err();
            assert!(error.to_string().contains(&defect.to_string()), "{id}");
        }
    }
    let duplicate = br#"{"version":1,"version":1,"default_rule":{"accepted_key_types":["ed25519"],"minimum_tier":"classical_256","require_post_quantum":false}}"#;
    assert_eq!(
        VerifierPolicy::decode(duplicate),
        Err(PolicyDefect::Document)
    );
    // The length bound is applied before the document is read.
    let mut sized = serde_json::to_vec(&policy(&good)).unwrap();
    sized.resize(VerifierPolicy::MAX_BYTES, b' ');
    assert!(VerifierPolicy::decode(&sized).is_ok());
    sized.push(b' ');
    assert_eq!(VerifierPolicy::decode(&sized), Err(PolicyDefect::Oversized));
    assert_eq!(
        VerifierPolicy::decode(&vec![b'x'; VerifierPolicy::MAX_BYTES + 1]),
        Err(PolicyDefect::Oversized)
    );
}

#[test]
#[trace("FR-029-AC-4", "FR-016-AC-2")]
fn a_policy_file_cannot_give_a_denial_its_own_rule() {
    let strict = rule(&["ed25519"], "classical_256", false);
    let naming = |purpose: &str| {
        json!({
            "version": 1,
            "default_rule": strict,
            "purpose_rules": [{"purpose": purpose, "rule": strict}],
        })
    };
    assert!(decode(&naming("cli_approval")).is_ok());
    assert!(decode(&naming("cli_denial")).is_err());
}
