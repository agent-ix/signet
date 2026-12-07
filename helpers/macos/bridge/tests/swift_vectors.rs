// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

#![cfg(target_os = "macos")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ix_signet::statement::{self, Profile, Request, Statement, MAX_INPUT};
use ix_trace_rs::trace;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    statements: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    statement: Statement,
    canonical: String,
    full: String,
    summary: String,
    full_digest: String,
    summary_digest: String,
}

fn compile_swift(directory: &Path) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target =
        PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").expect("set ticket CARGO_TARGET_DIR"));
    let library = target.join("debug/libsignet_macos_bridge.a");
    assert!(
        library.is_file(),
        "build the bridge staticlib before this integration target"
    );
    let binary = directory.join("qualification");
    let output = Command::new("xcrun")
        .args(["swiftc", "-parse-as-library", "-module-cache-path"])
        .arg(target.join("swift-module-cache"))
        .arg("-I")
        .arg(env!("SIGNET_HELPER_INCLUDE"))
        .arg(root.join("../swift/Qualification.swift"))
        .arg(&library)
        .args([
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "CoreFoundation",
            "-liconv",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("Swift compiler starts");
    assert!(
        output.status.success(),
        "Swift compile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    binary
}

fn run(binary: &Path, mode: &str, fingerprint: &str, input: &[u8]) -> Output {
    let mut child = Command::new(binary)
        .args([mode, fingerprint])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Swift qualification client starts");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
#[trace(
    "FR-009-AC-1",
    "FR-009-AC-2",
    "FR-009-AC-4",
    "FR-009-AC-5",
    "FR-009-AC-6"
)]
fn swift_static_client_matches_vectors_and_refuses_adverse_requests_without_a_prompt() {
    let directory = tempfile::tempdir().unwrap();
    let binary = compile_swift(directory.path());
    let vectors = serde_json::from_str::<Vectors>(include_str!(
        "../../../../spec/assurance/golden-vectors-v2.json"
    ))
    .unwrap()
    .statements;
    assert_eq!(vectors.len(), 4);
    // The helper signs the primary step, listed last.
    let primary = |statement: &Statement| {
        statement
            .fields()
            .signers
            .last()
            .unwrap()
            .fingerprint
            .clone()
    };
    for vector in &vectors {
        for (profile, rendered, digest) in [
            (Profile::FullV2, &vector.full, &vector.full_digest),
            (
                Profile::Summary64V2,
                &vector.summary,
                &vector.summary_digest,
            ),
        ] {
            let request = Request::new(vector.statement.clone(), profile).unwrap();
            let input = request.signing_bytes().unwrap();
            for (view, expected) in [
                ("rendered", rendered.as_bytes()),
                ("statement", vector.canonical.as_bytes()),
                ("binding", digest.as_bytes()),
                ("request", input.as_slice()),
                (
                    "namespace",
                    vector.statement.fields().purpose.namespace().as_bytes(),
                ),
            ] {
                let output = run(&binary, view, &primary(&vector.statement), &input);
                assert!(
                    output.status.success(),
                    "{view}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(output.stdout, expected, "{view}");
                assert!(output.stderr.is_empty());
            }
        }
    }
    let request = Request::new(vectors[0].statement.clone(), Profile::FullV2).unwrap();
    let input = request.signing_bytes().unwrap();
    let text = String::from_utf8(input.clone()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&input).unwrap();
    let mut mutation = value.clone();
    mutation["statement"]["request_id"] = "changed".into();
    let mut os_profile = value;
    os_profile["binding"]["profile"] = "macos_prompt".into();
    let expected = primary(&vectors[0].statement);
    let expected = expected.as_str();
    let wrong_fingerprint = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBE";
    for (bytes, fingerprint, code) in [
        (
            statement::canonical(&mutation).unwrap(),
            expected,
            "invalid",
        ),
        (
            text.replacen('{', "{\"unexpected\":1,", 1).into_bytes(),
            expected,
            "invalid",
        ),
        (
            text.replacen('{', "{\"version\":1,", 1).into_bytes(),
            expected,
            "invalid",
        ),
        (
            statement::canonical(&os_profile).unwrap(),
            expected,
            "unqualified",
        ),
        (vec![b' '; MAX_INPUT + 1], expected, "oversized"),
        (input.clone(), wrong_fingerprint, "identity"),
    ] {
        let output = run(&binary, "rendered", fingerprint, &bytes);
        assert_eq!(output.status.code(), Some(3), "{code}");
        assert!(
            output.stdout.is_empty(),
            "refusal must not print prepared bytes"
        );
        assert_eq!(output.stderr, format!("{code}\n").as_bytes());
    }
    for (mode, code) in [("sign", "unqualified"), ("cancel", "cancelled")] {
        let output = run(&binary, mode, expected, &input);
        assert_eq!(output.status.code(), Some(3));
        assert!(
            output.stdout.is_empty(),
            "refused native work emits no signature"
        );
        assert_eq!(output.stderr, format!("{code}\n").as_bytes());
    }
    for (domain, code, expected) in [
        ("com.apple.LocalAuthentication", "-8", "biometric_lockout"),
        ("com.apple.LocalAuthentication", "-2", "cancelled"),
        ("com.apple.LocalAuthentication", "-4", "interrupted"),
        ("NSOSStatusErrorDomain", "-25291", "unavailable"),
        ("NSOSStatusErrorDomain", "-25308", "unavailable"),
        ("unknown", "-8", "unavailable"),
    ] {
        let output = Command::new(&binary)
            .args(["native-error", domain, code])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, expected.as_bytes());
        assert!(output.stderr.is_empty());
    }
}
