// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use ix_signet::{
    statement::{self, Profile, Request, Statement},
    ErrorCode,
};
use ix_trace_rs::trace;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Vector {
    statement: Statement,
    canonical: String,
    full: String,
    summary: String,
    full_digest: String,
    summary_digest: String,
}
fn vectors() -> Vec<Vector> {
    serde_json::from_str(include_str!("vectors/statements.json")).unwrap()
}
#[test]
#[trace(
    "FR-001-AC-1",
    "FR-001-AC-2",
    "FR-001-AC-3",
    "FR-001-AC-4",
    "FR-001-AC-5"
)]
fn every_purpose_matches_literal_canonical_rendering_and_digest_vectors() {
    let mut namespaces = std::collections::BTreeSet::new();
    for vector in vectors() {
        assert_eq!(
            statement::canonical(&vector.statement).unwrap(),
            vector.canonical.as_bytes()
        );
        assert_eq!(
            statement::render(&vector.statement, Profile::FullV1).unwrap(),
            vector.full
        );
        assert_eq!(
            statement::render(&vector.statement, Profile::Summary64V1).unwrap(),
            vector.summary
        );
        assert!(vector.summary.len() <= 64);
        for (profile, expected) in [
            (Profile::FullV1, vector.full_digest),
            (Profile::Summary64V1, vector.summary_digest),
        ] {
            let request = Request::new(vector.statement.clone(), profile).unwrap();
            assert_eq!(request.binding.text_digest, expected);
            assert_eq!(
                statement::decode::<Request>(
                    &request.signing_bytes().unwrap(),
                    ix_signet::ErrorLayer::Request
                )
                .unwrap(),
                request
            );
        }
        assert!(namespaces.insert(vector.statement.purpose.namespace()));
    }
    assert_eq!(namespaces.len(), 4);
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
        "{\"\\r\":2,\"1\":4,\"\u{80}\":6,\"ö\":7,\"€\":1,\"😀\":5,\"דּ\":3}"
    );
}
#[test]
#[trace("FR-001-AC-1", "FR-001-AC-5", "FR-006-AC-5")]
fn mutation_duplicate_unknown_fields_and_unsafe_display_data_refuse() {
    let original = vectors().remove(0).statement;
    let request = Request::new(original.clone(), Profile::FullV1).unwrap();
    let mut mutated = request.clone();
    mutated.statement.request_id = "other".into();
    assert_eq!(mutated.validate().unwrap_err().code, ErrorCode::Signature);
    let mut mutated = request;
    mutated.binding.renderer_version = 2;
    assert_eq!(mutated.validate().unwrap_err().code, ErrorCode::Invalid);
    let json = String::from_utf8(statement::canonical(&original).unwrap()).unwrap();
    let unknown = json.replacen('{', "{\"misspelled\":1,", 1);
    assert!(
        statement::decode::<Statement>(unknown.as_bytes(), ix_signet::ErrorLayer::Request).is_err()
    );
    let duplicate = json.replacen('{', "{\"version\":1,", 1);
    assert!(
        statement::decode::<Statement>(duplicate.as_bytes(), ix_signet::ErrorLayer::Request)
            .is_err()
    );
    for value in [
        "user\u{1b}[31m",
        "line\nforged",
        "a\u{202e}b",
        " leading",
        "ümlaut",
    ] {
        let mut invalid = original.clone();
        invalid.principal = value.into();
        assert!(Request::new(invalid, Profile::FullV1).is_err());
        let mut invalid = original.clone();
        invalid.audience = value.into();
        assert!(Request::new(invalid, Profile::FullV1).is_err());
        let mut invalid = original.clone();
        invalid.purpose = statement::Purpose::CliApproval {
            command: value.into(),
            working_directory: "/src".into(),
        };
        assert!(Request::new(invalid, Profile::FullV1).is_err());
    }
    let mut invalid = original;
    invalid.issued_at = statement::MAX_TIME + 1;
    assert!(invalid.validate().is_err());
}
#[test]
#[trace("FR-001-AC-4", "FR-001-AC-6", "FR-002-AC-1")]
fn summary_never_truncates_and_unmeasured_profiles_refuse() {
    let mut statement = vectors().remove(3).statement;
    statement.purpose = statement::Purpose::CliApproval {
        command: "x".repeat(100),
        working_directory: "/src".into(),
    };
    assert_eq!(
        Request::new(statement.clone(), Profile::Summary64V1)
            .unwrap_err()
            .code,
        ErrorCode::Invalid
    );
    assert!(Request::new(statement.clone(), Profile::FullV1).is_ok());
    for profile in [Profile::MacosPrompt, Profile::WindowsPrompt] {
        assert_eq!(
            Request::new(statement.clone(), profile).unwrap_err().code,
            ErrorCode::Unqualified
        );
    }
    assert_eq!(
        statement.check_policy("wrong", 150).unwrap_err().code,
        ErrorCode::Policy
    );
    for now in [99, 200, 201] {
        assert!(statement.check_policy("local", now).is_err());
    }
    statement.expires_at = None;
    assert_eq!(statement.validate().unwrap_err().code, ErrorCode::Policy);
}
