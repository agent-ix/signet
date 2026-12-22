// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::cell::RefCell;

use ix_trace_rs::trace;

use super::*;
use crate::acceptance::SignatureInput;
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::PublicKey;
use crate::grading::{Grade, ProviderObservation};
use crate::openssh::Flags;
use crate::statement::{ArtifactSubject, SignatureEntry, Statement, StatementFields};

const AUDIENCE: &str = "example/project";

fn base() -> String {
    format!(
        "object {}\ntype commit\ntag v1\ntagger Alice <alice@example.org> 1234567890 +0000\n\nRelease\n\nApproved-Record-Id: REL-1\n{MODE_LINE}",
        "a".repeat(40),
    )
}

fn approval() -> Purpose {
    Purpose::EaApproval {
        repository: AUDIENCE.to_owned(),
        record_id: "REL-1".to_owned(),
    }
}

fn release() -> Purpose {
    Purpose::Release {
        tag: "refs/tags/v1".to_owned(),
        manifest_digest: statement::digest(b"manifest"),
        subjects: ["record", "snapshot"]
            .iter()
            .map(|name| ArtifactSubject {
                name: (*name).to_owned(),
                digest: statement::digest(name.as_bytes()),
            })
            .collect(),
    }
}

fn enrollment() -> PublicEnrollment {
    let key = |role, key_type: KeyType, mode, declared_class, character: &str| PublicKey {
        role,
        mode,
        key_type,
        declared_class,
        fingerprint: format!("SHA256:{}A", character.repeat(42)),
        allowed_signers_line: crate::identity::canonical_line(
            "alice",
            key_type.public_names()[0],
            if role == KeyRole::Companion {
                "BBBB"
            } else {
                "AAAA"
            },
        ),
    };
    PublicEnrollment::new(
        "alice",
        vec![
            key(
                KeyRole::Companion,
                KeyType::COMPANION,
                SignerMode::Software,
                AuthenticatorClass::Software,
                "B",
            ),
            key(
                KeyRole::Primary,
                KeyType::Ed25519Sk,
                SignerMode::YubikeyTouch,
                AuthenticatorClass::YubikeyFido2,
                "A",
            ),
        ],
    )
    .unwrap()
}

fn response(base: &str, purpose: Purpose) -> Response {
    let statement = Statement::try_from(StatementFields {
        version: 2,
        purpose,
        audience: AUDIENCE.to_owned(),
        subject_digest: statement::digest(base.as_bytes()),
        principal: "alice".to_owned(),
        signers: enrollment().signers(),
        request_id: "request-1".to_owned(),
        nonce: Some("nonce-1".to_owned()),
        issued_at: 100,
        expires_at: Some(400),
    })
    .unwrap();
    let request = Request::new(statement, Profile::FullV2).unwrap();
    let signatures = [KeyRole::Companion, KeyRole::Primary]
        .into_iter()
        .map(|role| SignatureEntry {
            role,
            signature: format!("fixture signature: {role:?}"),
        })
        .collect();
    Response::new(request, signatures).unwrap()
}

const SECOND_LINE: &str = "Second-Signature: YWJj\n";
const ARMOR: &[u8] = b"-----BEGIN SSH SIGNATURE-----\nYWJj\n-----END SSH SIGNATURE-----\n";

fn complete_object(payload: &[u8]) -> Vec<u8> {
    [payload, ARMOR].concat()
}

#[test]
#[trace("FR-021-AC-1", "FR-021-AC-2")]
fn decodes_exact_payload_and_refuses_malformed_carriers() {
    let base = base();
    let supplied = response(&base, release());
    let (unsigned, _) = append_proof(&base, supplied.clone()).unwrap();
    let payload = format!("{unsigned}{SECOND_LINE}");
    assert!(has_purpose_marker(payload.as_bytes()));
    assert_eq!(
        decode_payload(&complete_object(payload.as_bytes()), payload.len()).unwrap(),
        (base.as_str(), supplied)
    );
    assert!(!has_purpose_marker(b"an unmarked message"));
    assert!(has_purpose_marker(b" signet-purpose-proof : invalid"));
    assert!(has_purpose_marker(b"signet-tag-mode: unsupported"));

    let proof_line = unsigned.strip_prefix(&base).unwrap();
    let proof_b64 = proof_line
        .strip_prefix("Signet-Purpose-Proof: ")
        .unwrap()
        .trim_end();
    let proof_bytes = STANDARD.decode(proof_b64).unwrap();
    let json = std::str::from_utf8(&proof_bytes).unwrap();
    let as_payload = |doc: &str| format!("{base}{PROOF}: {}\n{SECOND_LINE}", STANDARD.encode(doc));
    for invalid in [
        unsigned.clone(),
        format!("{unsigned}{SECOND_LINE}{SECOND_LINE}"),
        format!("{unsigned}{proof_line}{SECOND_LINE}"),
        format!("{base}{SECOND_LINE}{proof_line}"),
        format!(
            "{base}{PROOF}: {}\n{SECOND_LINE}",
            "A".repeat(MAX_PROOF_BASE64 + 4)
        ),
        payload.replace("Release\n", "Amended\n"),
        payload.replace(
            "Signet-Tag-Mode: purpose-v1\n",
            "signet-tag-mode: purpose-v1\n",
        ),
        payload.replace("Release\n", "Release\n signet-tag-mode : purpose-v1\n"),
        payload.replace("Second-Signature: YWJj", "Second-Signature: YW Jj"),
        as_payload(&format!(" {json}")),
        as_payload(&json.replacen("{\"protocol\":", "{\"extra\":true,\"protocol\":", 1)),
        as_payload(&json.replacen("{\"protocol\":", "{\"protocol\":null,\"protocol\":", 1)),
        as_payload(&json.replace(PROTOCOL, "signet.git-tag-purpose-proof/v2")),
    ] {
        assert!(decode_payload(&complete_object(invalid.as_bytes()), invalid.len()).is_err());
    }
    let mut reversed: serde_json::Value = serde_json::from_str(json).unwrap();
    reversed["response"]["signatures"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let invalid = as_payload(&String::from_utf8(statement::canonical(&reversed).unwrap()).unwrap());
    assert!(decode_payload(&complete_object(invalid.as_bytes()), invalid.len()).is_err());
}

#[test]
#[trace("FR-021-AC-1")]
fn raw_marker_and_full_object_limit_cannot_fall_through() {
    let base = base();
    let (proof, _) = append_proof(&base, response(&base, release())).unwrap();
    let payload = format!("{proof}{SECOND_LINE}");
    let mut bytes = payload.as_bytes().to_vec();
    bytes[0] = 0xff;
    assert!(has_purpose_marker(&bytes));
    assert!(decode_payload(&complete_object(&bytes), bytes.len()).is_err());
    assert!(has_purpose_marker(b"\xff\nSignet-Purpose-Proof: \xff"));
    assert!(has_purpose_marker(b"\xff\nSignet-Tag-Mode"));
    assert!(!has_purpose_marker(b"\xff\nnot a reserved marker"));

    // A small, otherwise valid payload must still refuse oversized native armor.
    let mut object = payload.as_bytes().to_vec();
    object.extend_from_slice(b"-----BEGIN SSH SIGNATURE-----\n");
    object.resize(MAX_TAG_OBJECT, b'A');
    object.extend_from_slice(b"\n-----END SSH SIGNATURE-----\n");
    assert!(decode_payload(&object, payload.len()).is_err());
}

struct HardwareObservation {
    roles: RefCell<Vec<KeyRole>>,
    primary_flags: Option<u8>,
}
impl SignatureProvider for HardwareObservation {
    fn supports(&self, _: KeyType) -> Result<()> {
        Ok(())
    }

    fn observe(&self, input: SignatureInput<'_>) -> Result<ProviderObservation> {
        self.roles.borrow_mut().push(input.role);
        Ok(ProviderObservation {
            signature_valid: true,
            principal_trusted: true,
            observed_key_type: Some(input.key_type),
            fingerprint: Some(input.fingerprint.to_owned()),
            flags: Flags {
                raw: if input.role == KeyRole::Primary {
                    self.primary_flags
                } else {
                    None
                },
            },
        })
    }
}

struct AfterExpiry;
impl ReceiverClock for AfterExpiry {
    fn now(&self) -> Result<u64> {
        Ok(401)
    }
}

#[test]
#[trace("FR-021-AC-2", "FR-021-AC-4")]
fn requires_exact_expected_purpose_and_preserves_independent_observation() {
    let base = base();
    let receiver = enrollment();
    let policy = SelectedPolicy::built_in().unwrap();
    let provider = HardwareObservation {
        roles: RefCell::default(),
        primary_flags: Some(5),
    };
    let evaluate =
        |signed: &Response, expected: &Purpose, audience, observer: &HardwareObservation| {
            reevaluate_with(
                &base,
                signed,
                expected,
                audience,
                &receiver,
                &policy,
                &AfterExpiry,
                observer,
            )
        };
    let signed_approval = response(&base, approval());
    let signed_release = response(&base, release());
    assert!(evaluate(&signed_approval, &release(), AUDIENCE, &provider).is_err());
    assert!(evaluate(&signed_release, &approval(), AUDIENCE, &provider).is_err());
    assert!(evaluate(&signed_release, &release(), "other/project", &provider).is_err());
    let mut amended = release();
    if let Purpose::Release { subjects, .. } = &mut amended {
        subjects.reverse();
    }
    assert!(evaluate(&signed_release, &amended, AUDIENCE, &provider).is_err());
    let mismatched = |edit: fn(&mut StatementFields)| {
        let mut fields = signed_release.request().statement().fields().clone();
        edit(&mut fields);
        let request = Request::new(Statement::try_from(fields).unwrap(), Profile::FullV2).unwrap();
        Response::new(request, signed_release.signatures().to_vec()).unwrap()
    };
    let different_principal = mismatched(|fields| fields.principal = "bob".to_owned());
    let different_primary = mismatched(|fields| {
        fields.signers[1].fingerprint = format!("SHA256:{}A", "C".repeat(42));
    });
    for wrong in [&different_principal, &different_primary] {
        let refusal = evaluate(wrong, &release(), AUDIENCE, &provider).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::Identity);
    }
    assert!(provider.roles.borrow().is_empty());

    let verdict = evaluate(&signed_release, &release(), AUDIENCE, &provider).unwrap();
    assert_eq!(
        provider.roles.into_inner(),
        [KeyRole::Companion, KeyRole::Primary]
    );
    assert_eq!(verdict.grade(), Grade::Approved);
    assert_eq!(verdict.signatures()[1].user_present, Some(true));
    assert_eq!(verdict.signatures()[1].user_verified, Some(true));
    assert!(!verdict.window_open());
    assert!(!verdict.accepted());

    let provider = HardwareObservation {
        roles: RefCell::default(),
        primary_flags: None,
    };
    let verdict = evaluate(&signed_release, &release(), AUDIENCE, &provider).unwrap();
    assert_eq!(verdict.grade(), Grade::PresenceMissing);
    assert_eq!(verdict.signatures()[1].user_present, None);
    assert_eq!(verdict.signatures()[1].user_verified, None);
}

#[test]
#[trace("FR-021-AC-7")]
fn generated_schema_matches_the_structural_proof_decoder_offline() {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../schemas/git-tag-purpose-proof-v1.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .build(&schema)
        .unwrap();
    let base = base();
    for purpose in [approval(), release()] {
        let (payload, _) = append_proof(&base, response(&base, purpose)).unwrap();
        let encoded = payload
            .strip_prefix(&base)
            .unwrap()
            .strip_prefix("Signet-Purpose-Proof: ")
            .unwrap()
            .trim_end();
        let value: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
        let verdicts = |proof: &serde_json::Value| {
            let carrier = STANDARD.encode(statement::canonical(proof).unwrap());
            let native = format!("{base}{PROOF}: {carrier}\n{SECOND_LINE}");
            (
                validator.is_valid(proof),
                decode_payload(&complete_object(native.as_bytes()), native.len()).is_ok(),
            )
        };
        assert_eq!(verdicts(&value), (true, true));

        let mut extra = value.clone();
        extra["response"]["request"]["statement"]["unsigned_hint"] = true.into();
        let mut missing_approval = value.clone();
        let fields = missing_approval["response"]["request"]["statement"]["purpose"]
            .as_object_mut()
            .unwrap();
        let mandatory_key = if fields["kind"] == "ea_approval" {
            "record_id"
        } else {
            "subjects"
        };
        fields.remove(mandatory_key);
        let mut wrong_roles = value.clone();
        wrong_roles["response"]["signatures"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let mut wrong_signers = value.clone();
        wrong_signers["response"]["request"]["statement"]["signers"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let mut null_nonce = value.clone();
        null_nonce["response"]["request"]["statement"]["nonce"] = serde_json::Value::Null;
        let mut wrong_profile = value.clone();
        wrong_profile["response"]["request"]["binding"]["profile"] = "sas_v2".into();
        let mut wrong_protocol = value;
        wrong_protocol["protocol"] = "signet.git-tag-purpose-proof/v2".into();

        for invalid in [
            extra,
            missing_approval,
            wrong_roles,
            wrong_signers,
            null_nonce,
            wrong_profile,
            wrong_protocol,
        ] {
            assert_eq!(verdicts(&invalid), (false, false));
        }
    }
}
