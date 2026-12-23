// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Version 2 wire and record types, against the golden vectors read in place.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ix_signet::enrollment::{
    EnrolledKey, Enrollment, EnrollmentPlan, KeyRequest, PublicEnrollment, PublicKey,
};
use ix_signet::grading::PurposeKind;
use ix_signet::identity::{IdentityPolicy, IdentitySnapshot};
use ix_signet::keys::{KeyRole, KeyType, SignerMode};
use ix_signet::openssh::{AuthenticatorClass, OpenSsh};
use ix_signet::statement::{
    self, Profile, Request, Response, Statement, StatementFields, MAX_INPUT,
};
use ix_signet::{workflow, Error, ErrorCode, ErrorLayer};
use ix_trace_rs::trace;
use serde::Deserialize;
use serde_json::{json, Value};

const VECTORS: &str = include_str!("../spec/assurance/golden-vectors-v2.json");

#[derive(Deserialize)]
struct Vectors {
    statements: Vec<StatementVector>,
    responses: Vec<ResponseVector>,
    keys: Vec<KeyVector>,
}
#[derive(Deserialize)]
struct StatementVector {
    id: String,
    statement: Value,
    canonical: String,
    full: String,
    summary: String,
    full_digest: String,
    summary_digest: String,
    request_full: String,
    request_full_sha256: String,
    request_summary: String,
    request_summary_sha256: String,
}
#[derive(Deserialize)]
struct ResponseVector {
    id: String,
    namespace: String,
    observed_key_type: String,
    response: Value,
}
#[derive(Deserialize)]
struct KeyVector {
    key_type: KeyType,
    fingerprint: String,
    allowed_signers_line: Option<String>,
}
fn vectors() -> Vectors {
    serde_json::from_str(VECTORS).unwrap()
}
fn statement_of(value: &Value) -> Statement {
    Statement::decode(value.to_string().as_bytes()).unwrap()
}
fn fields(index: usize) -> StatementFields {
    statement_of(&vectors().statements[index].statement)
        .fields()
        .clone()
}
fn kind(error: &Error) -> (ErrorCode, ErrorLayer) {
    (error.code, error.layer)
}
const INVALID_REQUEST: (ErrorCode, ErrorLayer) = (ErrorCode::Invalid, ErrorLayer::Request);

#[test]
#[trace(
    "FR-001-AC-2",
    "FR-001-AC-3",
    "FR-001-AC-4",
    "FR-001-AC-5",
    "FR-001-AC-7"
)]
fn every_golden_statement_reproduces_its_bytes_renderings_and_digests() {
    let vectors = vectors();
    assert_eq!(vectors.statements.len(), 7);
    let mut kinds = BTreeSet::new();
    let mut namespaces = BTreeSet::new();
    for vector in &vectors.statements {
        let statement = statement_of(&vector.statement);
        let id = &vector.id;
        assert_eq!(
            statement::canonical(&statement).unwrap(),
            vector.canonical.as_bytes(),
            "{id}"
        );
        for (profile, text, text_digest, bytes, sha) in [
            (
                Profile::FullV2,
                &vector.full,
                &vector.full_digest,
                &vector.request_full,
                &vector.request_full_sha256,
            ),
            (
                Profile::Summary64V2,
                &vector.summary,
                &vector.summary_digest,
                &vector.request_summary,
                &vector.request_summary_sha256,
            ),
        ] {
            assert_eq!(
                &statement::render(&statement, profile).unwrap(),
                text,
                "{id}"
            );
            let request = Request::new(statement.clone(), profile).unwrap();
            assert_eq!(&request.binding().text_digest, text_digest, "{id}");
            let signed = request.signing_bytes().unwrap();
            assert_eq!(signed, bytes.as_bytes(), "{id}");
            assert_eq!(&statement::digest(&signed), sha, "{id}");
            assert_eq!(Request::decode(&signed).unwrap(), request);
        }
        assert!(vector.summary.len() <= 64);
        let purpose = &statement.fields().purpose;
        assert!(kinds.insert(purpose.kind().as_str()));
        let namespace = purpose.namespace();
        assert!(namespace.ends_with(".v2") && statement::NAMESPACES.contains(&namespace));
        // A denial shares the namespace of the approval it refuses.
        assert_eq!(
            namespaces.insert(namespace),
            purpose.kind() != PurposeKind::CliDenial
        );
    }
    assert_eq!(namespaces.len(), 6);
    assert_eq!(
        statement::NAMESPACES,
        [
            "git",
            "signet.ea-approval.v2",
            "signet.manual-attestation.v2",
            "signet.relay-instruction.v2",
            "signet.cli-approval.v2",
            "signet.release.v2",
            "signet.package.v2",
            "engineering-assurance-second-signature",
        ]
    );
    assert!(!namespaces.contains("engineering-assurance-second-signature"));
}

/// The denial of the second vector is the last one, byte for byte.
#[test]
#[trace("FR-029-AC-1")]
fn a_denial_is_derived_from_the_exact_approval_request() {
    let vectors = vectors();
    let approval = Request::decode(vectors.statements[1].request_full.as_bytes()).unwrap();
    let denial = approval.denial().unwrap();
    let expected = &vectors.statements[6];
    assert_eq!(expected.id, "sv2-007");
    assert_eq!(
        denial.signing_bytes().unwrap(),
        expected.request_full.as_bytes()
    );
    assert!(denial.statement().fields().purpose.single_use());

    // The other rendering of the same statement is another Request.
    let summary = Request::decode(vectors.statements[1].request_summary.as_bytes()).unwrap();
    assert_ne!(summary.denial().unwrap(), denial);
    let mut changed = fields(1);
    changed.audience = "elsewhere".into();
    let changed = Request::new(Statement::try_from(changed).unwrap(), Profile::FullV2).unwrap();
    assert_ne!(
        changed
            .denial()
            .unwrap()
            .statement()
            .fields()
            .subject_digest,
        denial.statement().fields().subject_digest
    );

    for vector in vectors.statements.iter().filter(|v| v.id != "sv2-002") {
        let request = Request::decode(vector.request_full.as_bytes()).unwrap();
        assert_eq!(
            kind(&request.denial().unwrap_err()),
            INVALID_REQUEST,
            "{}",
            vector.id
        );
    }
}

/// The strict purpose type of a consumer built before denials existed.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code)]
enum EarlierPurpose {
    EaApproval {
        repository: String,
        record_id: String,
    },
    ManualAttestation {
        criterion: String,
        record_id: String,
    },
    RelayInstruction {
        destination: String,
        instruction: String,
    },
    CliApproval {
        command: String,
        working_directory: String,
    },
    Release {
        tag: String,
        manifest_digest: String,
        subjects: Value,
    },
    Package {
        bundle: String,
        manifest_digest: String,
        subjects: Value,
    },
}

#[test]
#[trace("FR-029-AC-6")]
fn an_earlier_consumer_refuses_a_denial_it_does_not_know() {
    for vector in vectors().statements {
        let purpose: Result<EarlierPurpose, _> =
            serde_json::from_value(vector.statement["purpose"].clone());
        assert_eq!(purpose.is_ok(), vector.id != "sv2-007", "{}", vector.id);
    }
}

#[test]
#[trace("FR-001-AC-8")]
fn release_and_package_require_strict_artifact_fields_and_bind_their_order() {
    for (index, target) in [(4, "tag"), (5, "bundle")] {
        let vector = &vectors().statements[index];
        let original = &vector.statement;
        let refuse = |document: &Value| {
            assert_eq!(
                kind(&Statement::decode(document.to_string().as_bytes()).unwrap_err()),
                INVALID_REQUEST
            );
        };
        for key in [target, "manifest_digest", "subjects"] {
            let mut incomplete = original.clone();
            incomplete["purpose"].as_object_mut().unwrap().remove(key);
            refuse(&incomplete);
        }
        let mut unexpected = original.clone();
        unexpected["purpose"]["unexpected"] = json!(true);
        refuse(&unexpected);

        for (field, invalid) in [
            ("manifest_digest", json!("sha256:abcd")),
            (
                "manifest_digest",
                json!(format!("sha256:{}", "A".repeat(64))),
            ),
            ("subjects", json!([])),
            (target, json!(" leading space")),
            (target, json!("bad\nname")),
            (target, json!("a".repeat(257))),
        ] {
            let mut malformed = original.clone();
            malformed["purpose"][field] = invalid;
            refuse(&malformed);
        }
        for (field, invalid) in [
            ("name", json!("non-ASCII é")),
            ("digest", json!("sha256:abcd")),
            ("extra", json!("unexpected")),
        ] {
            let mut malformed = original.clone();
            malformed["purpose"]["subjects"][0][field] = invalid;
            refuse(&malformed);
        }
        let mut duplicate = original.clone();
        duplicate["purpose"]["subjects"][1]["name"] =
            duplicate["purpose"]["subjects"][0]["name"].clone();
        refuse(&duplicate);

        let subject_digest = &original["purpose"]["subjects"][0]["digest"];
        let subjects = (0..1_025)
            .map(|index| json!({"name": format!("subject-{index}"), "digest": subject_digest}))
            .collect::<Vec<_>>();
        let mut bounded = original.clone();
        bounded["purpose"]["subjects"] = json!(&subjects[..1_024]);
        assert!(
            Statement::decode(bounded.to_string().as_bytes()).is_ok(),
            "{target} at 1024"
        );
        bounded["purpose"]["subjects"] = json!(subjects);
        refuse(&bounded);

        let changed_target = if target == "tag" {
            "refs/tags/v3"
        } else {
            "another.zip"
        };
        for (pointer, changed) in [
            (
                format!("/statement/purpose/{target}"),
                json!(changed_target),
            ),
            (
                "/statement/purpose/manifest_digest".into(),
                json!(statement::digest(b"changed manifest")),
            ),
            (
                "/statement/purpose/subjects/0/name".into(),
                json!("renamed"),
            ),
            (
                "/statement/purpose/subjects/0/digest".into(),
                json!(statement::digest(b"changed subject")),
            ),
            (
                "/statement/purpose/subjects".into(),
                json!([
                    original["purpose"]["subjects"][1],
                    original["purpose"]["subjects"][0]
                ]),
            ),
        ] {
            let mut request: Value = serde_json::from_str(&vector.request_full).unwrap();
            *request.pointer_mut(&pointer).unwrap() = changed;
            assert!(Statement::decode(request["statement"].to_string().as_bytes()).is_ok());
            assert_eq!(
                kind(&Request::decode(request.to_string().as_bytes()).unwrap_err()),
                INVALID_REQUEST,
                "{pointer}"
            );
        }
    }
    for tag in [
        "v1",
        "refs/heads/main",
        "refs/tags/",
        "refs/tags/.v1",
        "refs/tags/a..b",
        "refs/tags/v1.lock",
        "refs/tags/a@{1}",
        "refs/tags/a//b",
        "refs/tags/v1^{}",
    ] {
        let mut statement = vectors().statements[4].statement.clone();
        statement["purpose"]["tag"] = json!(tag);
        assert_eq!(
            kind(&Statement::decode(statement.to_string().as_bytes()).unwrap_err()),
            INVALID_REQUEST,
            "{tag}"
        );
    }
}

/// The ML-DSA responses need OpenSSH 10.4 and are verified in the harness.
#[test]
#[trace("FR-001-AC-7", "FR-001-AC-3")]
fn the_golden_ed25519_response_verifies_with_its_listed_key() {
    let vectors = vectors();
    let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
    for vector in &vectors.responses {
        let response = Response::decode(vector.response.to_string().as_bytes()).unwrap();
        let fields = response.request().statement().fields();
        assert_eq!(fields.purpose.namespace(), vector.namespace);
        if vector.id != "rv2-001" {
            continue;
        }
        let key = vectors
            .keys
            .iter()
            .find(|key| key.fingerprint == fields.signers[0].fingerprint)
            .unwrap();
        let observed = tool
            .verify_raw(
                &response.request().signing_bytes().unwrap(),
                response.signatures()[0].signature.as_bytes(),
                &vector.namespace,
                "operator",
                &key.fingerprint,
                &tool.recognize(key.key_type).unwrap(),
                format!("{}\n", key.allowed_signers_line.as_deref().unwrap()).as_bytes(),
            )
            .unwrap();
        assert!(observed.signature_valid && observed.principal_trusted);
        assert!(observed
            .verify_stdout
            .contains(&format!("with {} key", vector.observed_key_type)));
    }
}

#[test]
#[trace("FR-001-AC-2")]
fn rfc8785_numeric_and_utf16_vectors_are_jcs_not_rust_key_sorting() {
    let values = [
        "333333333.33333329".parse::<f64>().unwrap(),
        1e30,
        4.50,
        2e-3,
        1e-27,
        -0.0,
    ];
    assert_eq!(
        String::from_utf8(statement::canonical(&values).unwrap()).unwrap(),
        "[333333333.3333333,1e+30,4.5,0.002,1e-27,0]"
    );
    let map: BTreeMap<&str, u8> = [
        ("\u{20ac}", 1),
        ("\r", 2),
        ("\u{fb33}", 3),
        ("1", 4),
        ("\u{1f600}", 5),
        ("\u{80}", 6),
        ("ö", 7),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        String::from_utf8(statement::canonical(&map).unwrap()).unwrap(),
        "{\"\\r\":2,\"1\":4,\"\u{80}\":6,\"ö\":7,\"€\":1,\"😀\":5,\"\u{fb33}\":3}"
    );
}

/// A number JSON cannot hold and an object key that is not text refuse with the
/// strict protocol's own error.
#[test]
#[trace("FR-001-AC-2")]
fn a_value_without_a_canonical_form_refuses_as_an_invalid_request() {
    for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let refused = statement::canonical(&number).unwrap_err();
        assert_eq!(kind(&refused), INVALID_REQUEST);
    }
    let keyed_by_list = BTreeMap::from([(vec![1_u8], 1_u8)]);
    let refused = statement::canonical(&keyed_by_list).unwrap_err();
    assert_eq!(kind(&refused), INVALID_REQUEST);
}

/// Add an unknown field, then repeat an existing one, in the object at `pointer`.
fn unknown_and_duplicate(document: &Value, pointer: &str) -> [String; 2] {
    let object = document.pointer(pointer).unwrap();
    let text = serde_json::to_string(object).unwrap();
    let (name, value) = object.as_object().unwrap().iter().next().unwrap();
    let whole = serde_json::to_string(document).unwrap();
    [
        format!("{{\"misspelled\":1,{}", &text[1..]),
        format!("{{{}:{value},{}", json!(name), &text[1..]),
    ]
    .map(|changed| whole.replacen(&text, &changed, 1))
}

#[test]
#[trace("FR-001-AC-1", "FR-006-AC-5", "FR-001-AC-5")]
fn hostile_requests_and_responses_refuse_as_invalid_requests() {
    let response = vectors().responses[0].response.clone();
    let request = response["request"].clone();
    for (document, pointers) in [
        (
            &response,
            [
                "",
                "/request",
                "/request/statement",
                "/request/binding",
                "/request/statement/signers/0",
                "/request/statement/purpose",
                "/signatures/0",
            ]
            .as_slice(),
        ),
        (&request, ["", "/statement"].as_slice()),
    ] {
        for pointer in pointers {
            for hostile in unknown_and_duplicate(document, pointer) {
                let refused = if document.get("signatures").is_some() {
                    Response::decode(hostile.as_bytes()).unwrap_err()
                } else {
                    Request::decode(hostile.as_bytes()).unwrap_err()
                };
                assert_eq!(kind(&refused), INVALID_REQUEST, "{pointer}: {hostile}");
            }
        }
    }
    let changed = |pointer: &str, value: Value| {
        let mut document = response.clone();
        *document.pointer_mut(pointer).unwrap() = value;
        Response::decode(document.to_string().as_bytes()).unwrap_err()
    };
    for (pointer, value) in [
        ("/version", json!(1)),
        ("/version", json!(3)),
        ("/request/version", json!(1)),
        ("/request/statement/version", json!(1)),
        ("/request/binding/renderer_version", json!(1)),
        ("/request/binding/profile", json!("full_v1")),
        ("/request/statement/request_id", json!("changed")),
        ("/request/statement/audience", json!("line\nforged")),
        ("/request/statement/subject_digest", json!("sha256:00")),
        ("/signatures/0/signature", json!("")),
        ("/signatures/0/signature", json!("ümlaut")),
        ("/signatures/0/signature", json!("x".repeat(65_537))),
        ("/signatures/0/role", json!("observer")),
        ("/signatures", json!([])),
    ] {
        assert_eq!(kind(&changed(pointer, value)), INVALID_REQUEST, "{pointer}");
    }
    for pointer in ["/version", "/statement/version"] {
        let mut request = response["request"].clone();
        *request.pointer_mut(pointer).unwrap() = json!(1);
        let refused = Request::decode(request.to_string().as_bytes()).unwrap_err();
        assert_eq!(kind(&refused), INVALID_REQUEST, "{pointer}");
    }
    let entry = response["signatures"][0].clone();
    let three = changed("/signatures", json!([entry, entry, entry]));
    assert_eq!(kind(&three), INVALID_REQUEST);
    assert_eq!(
        Response::decode(&vec![b' '; MAX_INPUT + 1])
            .unwrap_err()
            .code,
        ErrorCode::Oversized
    );
}

#[test]
#[trace("FR-001-AC-1", "FR-002-AC-1", "FR-001-AC-4", "FR-001-AC-6")]
fn statements_refuse_unsafe_text_times_missing_details_and_over_budget_summaries() {
    let original = fields(0);
    for value in [
        "user\u{1b}[31m",
        "line\nforged",
        "a\u{202e}b",
        " leading",
        "ümlaut",
    ] {
        for hostile in [
            StatementFields {
                principal: value.into(),
                ..original.clone()
            },
            StatementFields {
                audience: value.into(),
                ..original.clone()
            },
            StatementFields {
                purpose: statement::Purpose::CliApproval {
                    command: value.into(),
                    working_directory: "/src".into(),
                },
                ..original.clone()
            },
        ] {
            assert_eq!(
                kind(&Statement::try_from(hostile).unwrap_err()),
                INVALID_REQUEST
            );
        }
    }
    for hostile in [
        StatementFields {
            issued_at: statement::MAX_TIME + 1,
            ..original.clone()
        },
        StatementFields {
            expires_at: Some(original.issued_at),
            ..original.clone()
        },
    ] {
        assert!(Statement::try_from(hostile).is_err());
    }
    // Single-use purposes need a nonce and an expiry.
    let single = fields(1);
    for hostile in [
        StatementFields {
            nonce: None,
            ..single.clone()
        },
        StatementFields {
            expires_at: None,
            ..single.clone()
        },
    ] {
        assert_eq!(
            kind(&Statement::try_from(hostile).unwrap_err()),
            (ErrorCode::Policy, ErrorLayer::Request)
        );
    }
    let long = Statement::try_from(StatementFields {
        purpose: statement::Purpose::CliApproval {
            command: "x".repeat(100),
            working_directory: "/src".into(),
        },
        ..single
    })
    .unwrap();
    assert_eq!(
        Request::new(long.clone(), Profile::Summary64V2)
            .unwrap_err()
            .code,
        ErrorCode::Invalid
    );
    assert!(Request::new(long.clone(), Profile::FullV2).is_ok());
    for profile in [Profile::MacosPrompt, Profile::WindowsPrompt] {
        assert_eq!(
            Request::new(long.clone(), profile).unwrap_err().code,
            ErrorCode::Unqualified
        );
    }
    assert_eq!(
        long.check_policy("wrong", 150).unwrap_err().code,
        ErrorCode::Policy
    );
    for now in [99, 200, 201] {
        assert!(long.check_policy("local", now).is_err());
    }
}

#[test]
#[trace("FR-001-AC-1", "FR-015-AC-7")]
fn a_signer_list_needs_one_primary_last_distinct_keys_and_no_rejected_type() {
    // sv2-003 holds a companion and a primary.
    let dual = fields(2);
    let (companion, primary) = (dual.signers[0].clone(), dual.signers[1].clone());
    let mut rsa = primary.clone();
    rsa.key_type = KeyType::Rsa;
    let mut copy = primary.clone();
    copy.role = KeyRole::Companion;
    let mut bad = primary.clone();
    bad.fingerprint = "SHA256:short".into();
    for signers in [
        vec![],
        vec![companion.clone()],
        vec![primary.clone(), companion.clone()],
        vec![primary.clone(), primary.clone()],
        vec![copy, primary.clone()],
        vec![rsa],
        vec![bad],
        vec![companion.clone(), companion.clone(), primary.clone()],
    ] {
        let fields = StatementFields {
            signers: signers.clone(),
            ..dual.clone()
        };
        assert_eq!(
            kind(&Statement::try_from(fields).unwrap_err()),
            INVALID_REQUEST,
            "{signers:?}"
        );
    }
}

/// A canonical line for a key of `key_type` whose bytes are only `letter`.
fn line(key_type: KeyType, letter: &str) -> String {
    format!(
        "operator namespaces=\"{}\" {} {}",
        statement::NAMESPACES.join(","),
        key_type.public_names()[0],
        letter.repeat(4)
    )
}
fn public_key(role: KeyRole, mode: SignerMode, key_type: KeyType, letter: &str) -> PublicKey {
    PublicKey {
        role,
        mode,
        key_type,
        declared_class: ix_signet::keys::default_class(mode),
        fingerprint: format!("SHA256:{}A", letter.repeat(42)),
        allowed_signers_line: line(key_type, letter),
    }
}
fn dual_keys() -> Vec<PublicKey> {
    vec![
        public_key(
            KeyRole::Companion,
            SignerMode::Software,
            KeyType::Mldsa44Ed25519,
            "A",
        ),
        public_key(
            KeyRole::Primary,
            SignerMode::YubikeyTouch,
            KeyType::Ed25519Sk,
            "B",
        ),
    ]
}
fn enrolled(public: PublicKey) -> EnrolledKey {
    EnrolledKey {
        passphrase_protected: public.role == KeyRole::Companion,
        handle: PathBuf::from("/nonexistent/handle"),
        public_key: PathBuf::from("/nonexistent/handle.pub"),
        native_identity: None,
        public,
    }
}
fn dual_enrollment() -> Enrollment {
    Enrollment::new("operator", dual_keys().into_iter().map(enrolled).collect()).unwrap()
}

#[test]
#[trace("FR-018-AC-6", "FR-018-AC-14", "FR-018-AC-15")]
fn legacy_windows_declarations_preserve_flags_and_cannot_name_a_native_adapter() {
    for (mode, presence, verification) in [
        (SignerMode::YubikeyTouch, true, false),
        (SignerMode::YubikeyUv, true, true),
        (SignerMode::YubikeyNoTouch, false, false),
    ] {
        let mut keys = dual_keys();
        keys[1] = public_key(KeyRole::Primary, mode, KeyType::EcdsaSk, "B");
        keys[1].declared_class = AuthenticatorClass::WindowsHelloTpm;
        let public = PublicEnrollment::new("operator", keys).unwrap();
        let bytes = serde_json::to_vec(&public).unwrap();
        let decoded = PublicEnrollment::decode(&bytes).unwrap();
        assert_eq!(decoded, public);
        let primary = decoded.keys().primary();
        let flags = ix_signet::keys::required_flags(primary.role, primary.mode);
        assert_eq!(
            (flags.user_present, flags.user_verified),
            (presence, verification)
        );
        for (field, value) in [
            ("mode", "windows_hello"),
            ("mode", "linux_fingerprint"),
            ("native_identity", "local-key"),
            ("handle", "private-reference"),
        ] {
            let mut changed = serde_json::to_value(&public).unwrap();
            changed["keys"][1][field] = json!(value);
            assert!(PublicEnrollment::decode(&serde_json::to_vec(&changed).unwrap()).is_err());
        }
    }
}

#[test]
#[trace("FR-003-AC-9", "FR-015-AC-1", "FR-015-AC-6", "FR-014-AC-2")]
fn enrollment_records_are_strict_version_two_and_bound_to_their_signer_lines() {
    let enrollment = dual_enrollment();
    let public = PublicEnrollment::new("operator", dual_keys()).unwrap();
    assert_eq!(
        enrollment.allowed_signers(),
        format!(
            "{}\n{}\n",
            line(KeyType::Mldsa44Ed25519, "A"),
            line(KeyType::Ed25519Sk, "B")
        )
        .into_bytes()
    );
    assert_eq!(public.allowed_signers(), enrollment.allowed_signers());
    assert_eq!(public.signers(), enrollment.signers());
    let signer = serde_json::to_value(&enrollment).unwrap();
    let published = serde_json::to_value(&public).unwrap();
    let decode_signer = |bytes: &str| {
        statement::decode::<Enrollment>(bytes.as_bytes(), ErrorLayer::Policy).is_err()
    };
    let decode_public = |bytes: &str| PublicEnrollment::decode(bytes.as_bytes()).is_err();
    assert!(!decode_signer(&signer.to_string()));
    assert!(!decode_public(&published.to_string()));
    for pointer in ["", "/keys/0", "/keys/1/public"] {
        for hostile in unknown_and_duplicate(&signer, pointer) {
            assert!(decode_signer(&hostile), "{pointer}");
        }
    }
    for pointer in ["", "/keys/0"] {
        for hostile in unknown_and_duplicate(&published, pointer) {
            assert!(decode_public(&hostile), "{pointer}");
        }
    }
    let changed = |document: &Value, pointer: &str, value: Value| {
        let mut document = document.clone();
        *document.pointer_mut(pointer).unwrap() = value;
        document.to_string()
    };
    for version in [1, 3] {
        assert!(decode_signer(&changed(&signer, "/version", json!(version))));
        assert!(decode_public(&changed(
            &published,
            "/version",
            json!(version)
        )));
    }
    assert!(decode_signer(&changed(
        &signer,
        "/allowed_signers_digest",
        json!(statement::digest(b"other"))
    )));
    let primary = line(KeyType::Ed25519Sk, "B");
    let namespaces = format!("namespaces=\"{}\"", statement::NAMESPACES.join(","));
    // Another principal, a second line, an added option, a comment, another
    // type name and base64 that does not encode back to itself.
    let lines = [
        primary.replacen("operator", "other", 1),
        format!("{primary}\n{primary}"),
        primary.replacen(&namespaces, &format!("{namespaces},cert-authority"), 1),
        primary.replacen(&namespaces, &format!("{namespaces} no-touch-required"), 1),
        primary.replacen(&namespaces, "namespaces=\"git\"", 1),
        primary.replacen(",engineering-assurance-second-signature", "", 1),
        format!("{primary} comment"),
        format!("{primary} "),
        primary.replacen("sk-ssh-ed25519@openssh.com", "ssh-ed25519", 1),
        primary.replacen("BBBB", "BB==", 1),
        primary.replacen("BBBB", "BBB", 1),
        "operator key-B".to_owned(),
    ];
    for refused in lines {
        assert!(
            decode_public(&changed(
                &published,
                "/keys/1/allowed_signers_line",
                json!(refused)
            )),
            "{refused}"
        );
    }
    for (pointer, value) in [
        ("/keys/0/key_type", json!("ed25519")),
        ("/keys/1/key_type", json!("rsa")),
        ("/keys/1/declared_class", json!("software")),
        ("/keys/1/fingerprint", json!("SHA256:x")),
        ("/principal", json!("two words")),
        ("/keys", json!([])),
    ] {
        assert!(
            decode_public(&changed(&published, pointer, value)),
            "{pointer}"
        );
    }
    // An unprotected companion and a relative handle are not enrolled.
    let mut keys: Vec<_> = dual_keys().into_iter().map(enrolled).collect();
    keys[0].passphrase_protected = false;
    assert!(Enrollment::new("operator", keys.clone()).is_err());
    keys[0].passphrase_protected = true;
    keys[1].handle = PathBuf::from("relative");
    assert!(Enrollment::new("operator", keys).is_err());
}

#[test]
#[trace("FR-015-AC-6")]
fn earlier_v2_enrollments_keep_the_original_namespace_bytes() {
    const NEW_NAMESPACES: &str = ",signet.release.v2,signet.package.v2";
    let current = dual_keys();
    let earlier: Vec<_> = current
        .iter()
        .cloned()
        .map(|mut key| {
            key.allowed_signers_line = key.allowed_signers_line.replace(NEW_NAMESPACES, "");
            key
        })
        .collect();
    let original_lines = earlier
        .iter()
        .map(|key| format!("{}\n", key.allowed_signers_line))
        .collect::<String>();
    let public = PublicEnrollment::new("operator", earlier.clone()).unwrap();
    let local = Enrollment::new("operator", earlier.into_iter().map(enrolled).collect()).unwrap();
    assert_ne!(
        original_lines.as_bytes(),
        dual_enrollment().allowed_signers()
    );
    let public = PublicEnrollment::decode(&serde_json::to_vec(&public).unwrap()).unwrap();
    let local: Enrollment =
        statement::decode(&serde_json::to_vec(&local).unwrap(), ErrorLayer::Policy).unwrap();
    assert_eq!(local.allowed_signers(), original_lines.as_bytes());
    assert_eq!(public.allowed_signers(), original_lines.as_bytes());

    let mut partial = current;
    partial[0].allowed_signers_line = partial[0]
        .allowed_signers_line
        .replace(",signet.package.v2", "");
    assert!(PublicEnrollment::new("operator", partial).is_err());
}

#[test]
#[trace("FR-007-AC-29")]
fn a_plan_awaits_its_primary_key_until_that_key_is_recorded() {
    let companion = KeyRequest {
        role: KeyRole::Companion,
        ..KeyRequest::primary(SignerMode::Software)
    };
    let plan = EnrollmentPlan::admit(
        "operator",
        [companion, KeyRequest::primary(SignerMode::YubikeyTouch)],
    )
    .unwrap();
    let recorded = dual_keys();
    assert!(plan.awaits_primary(&[]));
    assert!(plan.awaits_primary(&recorded[..1]));
    assert!(!plan.awaits_primary(&recorded));
}

#[test]
#[trace("FR-015-AC-1", "FR-015-AC-2")]
fn a_plan_is_admitted_by_the_table_and_the_companion_rules() {
    use AuthenticatorClass::{Software, WindowsHelloTpm, YubikeyFido2};
    use SignerMode::{MacosNative, YubikeyTouch};
    let companion = KeyRequest {
        role: KeyRole::Companion,
        mode: SignerMode::Software,
        declared_class: Software,
        key_type: None,
    };
    let primary = |mode, declared_class, key_type| KeyRequest {
        role: KeyRole::Primary,
        mode,
        declared_class,
        key_type,
    };
    let default =
        EnrollmentPlan::admit("operator", [KeyRequest::primary(SignerMode::Software)]).unwrap();
    assert_eq!(default.keys().primary().key_type(), KeyType::Ed25519);
    let dual = EnrollmentPlan::admit(
        "operator",
        [companion, KeyRequest::primary(SignerMode::YubikeyTouch)],
    )
    .unwrap();
    assert_eq!(dual.keys().primary().key_type(), KeyType::Ed25519Sk);
    assert_eq!(
        dual.keys().companion().map(|key| key.key_type()),
        Some(KeyType::Mldsa44Ed25519)
    );
    let software = KeyRequest::primary(SignerMode::Software);
    let refused: Vec<Vec<KeyRequest>> = vec![
        // Type the row does not admit, class the mode does not declare,
        // rejected types and mldsa87.
        vec![primary(YubikeyTouch, YubikeyFido2, Some(KeyType::Ed25519))],
        vec![primary(YubikeyTouch, Software, None)],
        vec![primary(SignerMode::Software, Software, Some(KeyType::Rsa))],
        vec![primary(SignerMode::Software, Software, Some(KeyType::Dsa))],
        vec![primary(
            SignerMode::Software,
            Software,
            Some(KeyType::Mldsa87P384),
        )],
        // Nothing generates ecdsa.
        vec![primary(
            SignerMode::Software,
            Software,
            Some(KeyType::Ecdsa),
        )],
        vec![software, software],
        vec![companion, software],
        vec![companion],
        vec![
            KeyRequest {
                key_type: Some(KeyType::Ed25519),
                ..companion
            },
            KeyRequest::primary(YubikeyTouch),
        ],
        // Never the sole key.
        vec![KeyRequest::primary(MacosNative)],
        vec![primary(YubikeyTouch, WindowsHelloTpm, None)],
    ];
    for requests in refused {
        let error = EnrollmentPlan::admit("operator", requests.clone()).unwrap_err();
        assert_eq!(kind(&error), INVALID_REQUEST, "{requests:?}");
    }
}

struct Policy(Enrollment);
impl IdentityPolicy for Policy {
    fn snapshot(&self) -> ix_signet::Result<IdentitySnapshot> {
        Ok(IdentitySnapshot {
            allowed_signers: self.0.allowed_signers(),
            enrollment: self.0.clone(),
        })
    }
}

#[test]
#[trace("FR-015-AC-7", "FR-004-AC-13")]
fn a_request_naming_other_signers_than_the_enrollment_makes_no_claim_or_session() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("sessions");
    // `/usr/bin/false` fails every child, so the refusal precedes all of them.
    let tool = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let policy = Policy(dual_enrollment());
    let signers = policy.0.signers();
    let base = StatementFields {
        principal: "operator".into(),
        signers: signers.clone(),
        ..fields(0)
    };
    let mut other_type = signers.clone();
    other_type[1].key_type = KeyType::EcdsaSk;
    let mut other_fingerprint = signers.clone();
    other_fingerprint[1].fingerprint = format!("SHA256:{}A", "C".repeat(42));
    let mut other_role_order = signers.clone();
    let (first, second) = (
        other_role_order[0].fingerprint.clone(),
        other_role_order[1].fingerprint.clone(),
    );
    other_role_order[0].fingerprint = second;
    other_role_order[1].fingerprint = first;
    for hostile in [
        StatementFields {
            signers: signers[1..].to_vec(),
            ..base.clone()
        },
        StatementFields {
            signers: other_type,
            ..base.clone()
        },
        StatementFields {
            signers: other_fingerprint,
            ..base.clone()
        },
        StatementFields {
            signers: other_role_order,
            ..base.clone()
        },
        StatementFields {
            principal: "someone-else".into(),
            ..base.clone()
        },
    ] {
        let statement = Statement::try_from(hostile).unwrap();
        let Err(error) = workflow::import_request(
            &root,
            &tool,
            &policy,
            Request::new(statement, Profile::FullV2).unwrap(),
        ) else {
            panic!("a differing request began a session");
        };
        assert_eq!(kind(&error), (ErrorCode::Identity, ErrorLayer::Identity));
        assert!(!root.exists());
    }
    // The matching set reaches the capability check, which this tool fails. The
    // one-step refusal of a dual set after it needs ML-DSA: see the harness.
    let statement = Statement::try_from(base).unwrap();
    let Err(error) = workflow::import_request(
        &root,
        &tool,
        &policy,
        Request::new(statement, Profile::FullV2).unwrap(),
    ) else {
        panic!("a dual set began a one-step session");
    };
    assert_eq!(kind(&error), (ErrorCode::Unavailable, ErrorLayer::Tool));
    assert!(!root.exists());
}
