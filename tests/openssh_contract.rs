// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
use common::Fixture;
use ix_signet::{
    identity::IdentityPolicy,
    openssh::{successful_fingerprint, Flags, OpenSsh, PromptMode, SignerMode},
    session,
    statement::digest,
    workflow, ErrorCode,
};
use ix_trace_rs::trace;
use std::time::Duration;
#[test]
#[trace(
    "FR-003-AC-1",
    "FR-003-AC-2",
    "FR-003-AC-4",
    "FR-003-AC-6",
    "FR-005-AC-2",
    "FR-005-AC-3"
)]
fn real_software_roundtrip_separates_validity_from_local_trust() {
    let fixture = Fixture::new();
    let signed = fixture.signed();
    assert_eq!(signed.record().stage, session::Stage::Verified);
    let response = workflow::response(&signed).unwrap();
    let snapshot = fixture.policy.snapshot().unwrap();
    let s = &response.request.statement;
    let verify = |payload: &[u8],
                  signature: &[u8],
                  namespace: &str,
                  principal: &str,
                  expected: &str,
                  allowed: &[u8]| {
        fixture
            .tool
            .verify_raw(payload, signature, namespace, principal, expected, allowed)
            .unwrap()
    };
    let payload = response.request.signing_bytes().unwrap();
    let valid = verify(
        &payload,
        response.signature.as_bytes(),
        s.purpose.namespace(),
        &s.principal,
        &s.signer_fingerprint,
        &snapshot.allowed_signers,
    );
    assert!(valid.signature_valid && valid.principal_trusted);
    assert_eq!(
        valid.fingerprint,
        Some(fixture.enrollment.fingerprint.clone())
    );
    assert_eq!(valid.flags.raw, None);
    let untrusted = verify(
        &payload,
        response.signature.as_bytes(),
        s.purpose.namespace(),
        "other",
        &s.signer_fingerprint,
        &snapshot.allowed_signers,
    );
    assert!(untrusted.signature_valid);
    assert!(!untrusted.principal_trusted);
    let wrong_fp = format!("SHA256:{}", "A".repeat(43));
    assert!(
        !verify(
            &payload,
            response.signature.as_bytes(),
            s.purpose.namespace(),
            &s.principal,
            &wrong_fp,
            &snapshot.allowed_signers
        )
        .principal_trusted
    );
    assert!(
        !verify(
            b"changed",
            response.signature.as_bytes(),
            s.purpose.namespace(),
            &s.principal,
            &s.signer_fingerprint,
            &snapshot.allowed_signers
        )
        .signature_valid
    );
    assert!(
        !verify(
            &payload,
            b"not a signature",
            s.purpose.namespace(),
            &s.principal,
            &s.signer_fingerprint,
            &snapshot.allowed_signers
        )
        .signature_valid
    );
    assert!(
        !verify(
            &payload,
            response.signature.as_bytes(),
            "git",
            &s.principal,
            &s.signer_fingerprint,
            &snapshot.allowed_signers
        )
        .signature_valid
    );
    let git_payload = signed.directory().join("tag");
    session::write_new(&git_payload,b"object 0000\ntype commit\ntag v1\n\nApproved-Record-Id: r1\nApproved-Record-Digest: sha256:abcd\n").unwrap();
    assert_eq!(
        fixture
            .tool
            .sign(
                fixture.enrollment.mode,
                &fixture.enrollment.handle,
                &git_payload,
                "git",
                PromptMode::BatchFixture
            )
            .unwrap(),
        Some(0)
    );
    let signature = std::fs::read(ix_signet::openssh::signature_path(&git_payload)).unwrap();
    let original = std::fs::read(&git_payload).unwrap();
    assert!(
        verify(
            &original,
            &signature,
            "git",
            "operator",
            &s.signer_fingerprint,
            &snapshot.allowed_signers
        )
        .principal_trusted
    );
    assert_ne!(digest(&original), digest(b"changed"));
}
#[test]
#[trace("FR-003-AC-3", "FR-003-AC-4")]
fn captured_hardware_flags_preserve_unknown_up_uv_zero_and_native_extra_bit() {
    for (bytes, raw, up, uv) in [
        (
            include_bytes!("fixtures/touch.stderr").as_slice(),
            1,
            true,
            false,
        ),
        (
            include_bytes!("fixtures/uv.stderr").as_slice(),
            5,
            true,
            true,
        ),
        (
            include_bytes!("fixtures/no-touch.stderr").as_slice(),
            0,
            false,
            false,
        ),
        (
            include_bytes!("fixtures/native.stderr").as_slice(),
            0x21,
            true,
            false,
        ),
    ] {
        let flags = Flags::from_verify_stderr(bytes);
        assert_eq!(flags.raw, Some(raw));
        assert_eq!(flags.user_present(), Some(up));
        assert_eq!(flags.user_verified(), Some(uv));
    }
    assert_eq!(Flags::from_verify_stderr(b"no flags").raw, None);
    assert_eq!(
        Flags::from_verify_stderr(
            b"debug2: sig_verify: signature details: counter = x, flags = 0x05"
        )
        .raw,
        None
    );
    let duplicate = [
        include_bytes!("fixtures/touch.stderr").as_slice(),
        include_bytes!("fixtures/uv.stderr").as_slice(),
    ]
    .concat();
    assert_eq!(Flags::from_verify_stderr(&duplicate).raw, None);
    assert_eq!(Flags { raw: Some(5) }.ea_gesture(), "device_touch_and_pin");
}
#[test]
#[trace("FR-003-AC-2", "FR-003-AC-5")]
fn exact_success_stdout_and_process_bounds_fail_closed() {
    let fp = format!("SHA256:{}", "A".repeat(43));
    let line = format!("Good \"git\" signature for operator with ED25519 key {fp}\n");
    assert_eq!(
        successful_fingerprint(line.as_bytes(), "operator", "git"),
        Some(fp)
    );
    assert_eq!(
        successful_fingerprint(format!("{line}{line}").as_bytes(), "operator", "git"),
        None
    );
    assert_eq!(
        successful_fingerprint(line.as_bytes(), "other", "git"),
        None
    );
    assert!(OpenSsh::new(std::path::Path::new("/nonexistent/signet-keygen")).is_err());
    let fixture = Fixture::new();
    let zero = fixture.tool.clone().with_limits(Duration::ZERO, 1024);
    assert_eq!(
        zero.fingerprint(&fixture.enrollment.public_key)
            .unwrap_err()
            .code,
        ErrorCode::Timeout
    );
    let small = fixture.tool.clone().with_limits(Duration::from_secs(3), 0);
    assert_eq!(
        small
            .fingerprint(&fixture.enrollment.public_key)
            .unwrap_err()
            .code,
        ErrorCode::Oversized
    );
}

#[test]
#[trace("NFR-001-AC-3", "NFR-001-AC-2")]
fn batch_fixture_children_have_deadlines_and_encrypted_keys_never_prompt() {
    let fixture = Fixture::new();
    let bounded = fixture.tool.clone().with_limits(Duration::ZERO, 1024);
    let key = fixture.directory.path().join("bounded-key");
    assert_eq!(bounded.generate(SignerMode::Software, &key, PromptMode::BatchFixture).unwrap_err().code, ErrorCode::Timeout);
    let payload = fixture.directory.path().join("bounded-message");
    session::write_new(&payload, b"exact payload").unwrap();
    assert_eq!(bounded.sign(SignerMode::Software, &fixture.enrollment.handle, &payload, "git", PromptMode::BatchFixture).unwrap_err().code, ErrorCode::Timeout);
    let encrypted = fixture.directory.path().join("synthetic-encrypted-key");
    let status = std::process::Command::new(fixture.tool.path())
        .args(["-q", "-t", "ed25519", "-N", "SYNTHETIC_TEST_PASSPHRASE_ONLY", "-f"])
        .arg(&encrypted)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status().unwrap();
    assert!(status.success());
    let encrypted_payload = fixture.directory.path().join("encrypted-message");
    session::write_new(&encrypted_payload, b"exact payload").unwrap();
    let result = fixture.tool.sign(SignerMode::Software, &encrypted, &encrypted_payload, "git", PromptMode::BatchFixture).unwrap();
    assert_ne!(result, Some(0));
    assert!(!ix_signet::openssh::signature_path(&encrypted_payload).exists());
    assert_eq!(fixture.tool.sign(SignerMode::YubikeyTouch, &encrypted, &encrypted_payload, "git", PromptMode::BatchFixture).unwrap_err().code, ErrorCode::Unqualified);
    #[cfg(not(target_os = "macos"))]
    assert_eq!(fixture.tool.sign(SignerMode::MacosNative, &encrypted, &encrypted_payload, "git", PromptMode::BatchFixture).unwrap_err().code, ErrorCode::Unqualified);
}
