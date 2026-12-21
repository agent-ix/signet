// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
use common::Fixture;
use ix_signet::keys::KeyType;
use ix_signet::{
    identity::IdentityPolicy,
    keys::SignerMode,
    openssh::{successful_fingerprint, Flags, KeyUse, OpenSsh},
    session,
    statement::{digest, Statement},
    workflow, ErrorCode,
};
use ix_trace_rs::trace;
use serde_json::json;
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
    assert_eq!(
        signed.record().stage(),
        session::Stage::Sign(session::SignStage::Verified)
    );
    let response = workflow::response(&signed).unwrap();
    let snapshot = fixture.policy.snapshot().unwrap();
    let s = response.request().statement().fields();
    let signed_by = &response.signatures()[0].signature;
    let signer = &s.signers[0].fingerprint;
    let recognized = fixture.tool.recognize(KeyType::Ed25519).unwrap();
    let verify = |payload: &[u8],
                  signature: &[u8],
                  namespace: &str,
                  principal: &str,
                  expected: &str,
                  allowed: &[u8]| {
        fixture
            .tool
            .verify_raw(
                payload,
                signature,
                namespace,
                principal,
                expected,
                &recognized,
                allowed,
            )
            .unwrap()
    };
    let payload = response.request().signing_bytes().unwrap();
    let valid = verify(
        &payload,
        signed_by.as_bytes(),
        s.purpose.namespace(),
        &s.principal,
        signer,
        &snapshot.allowed_signers,
    );
    assert!(valid.signature_valid && valid.principal_trusted);
    assert_eq!(valid.fingerprint, Some(fixture.fingerprint().to_owned()));
    assert_eq!(valid.flags.raw, None);
    let untrusted = verify(
        &payload,
        signed_by.as_bytes(),
        s.purpose.namespace(),
        "other",
        signer,
        &snapshot.allowed_signers,
    );
    assert!(untrusted.signature_valid);
    assert!(!untrusted.principal_trusted);
    let wrong_fp = format!("SHA256:{}", "A".repeat(43));
    assert!(
        !verify(
            &payload,
            signed_by.as_bytes(),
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
            signed_by.as_bytes(),
            s.purpose.namespace(),
            &s.principal,
            signer,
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
            signer,
            &snapshot.allowed_signers
        )
        .signature_valid
    );
    assert!(
        !verify(
            &payload,
            signed_by.as_bytes(),
            "git",
            &s.principal,
            signer,
            &snapshot.allowed_signers
        )
        .signature_valid
    );
    let git_payload = signed.directory().join("tag");
    session::write_new(&git_payload,b"object 0000\ntype commit\ntag v1\n\nApproved-Record-Id: r1\nApproved-Record-Digest: sha256:abcd\n", ix_signet::ErrorLayer::Session).unwrap();
    assert_eq!(
        common::sign(
            &fixture.tool,
            &fixture.enrollment.primary().handle,
            &git_payload,
            "git"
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
            signer,
            &snapshot.allowed_signers
        )
        .principal_trusted
    );
    assert_ne!(digest(&original), digest(b"changed"));
}

#[test]
#[trace("FR-001-AC-3", "FR-015-AC-6")]
fn release_and_package_sign_in_separate_namespaces() {
    let fixture = Fixture::new();
    let snapshot = fixture.policy.snapshot().unwrap();
    let allowed = std::str::from_utf8(&snapshot.allowed_signers).unwrap();
    let legacy = allowed.replace(",signet.release.v2,signet.package.v2", "");
    let recognized = fixture.tool.recognize(KeyType::Ed25519).unwrap();
    for (kind, field, target, namespace, other) in [
        (
            "release",
            "tag",
            "refs/tags/v2.1",
            "signet.release.v2",
            "signet.package.v2",
        ),
        (
            "package",
            "bundle",
            "submission.zip",
            "signet.package.v2",
            "signet.release.v2",
        ),
    ] {
        let mut document = serde_json::to_value(fixture.live().fields()).unwrap();
        document["purpose"] = json!({
            "kind": kind,
            (field): target,
            "manifest_digest": digest(b"fixture manifest"),
            "subjects": [{ "name": "artifact", "digest": digest(b"fixture artifact") }],
        });
        document["nonce"] = json!(null);
        let statement = Statement::decode(document.to_string().as_bytes()).unwrap();
        assert_eq!(statement.fields().purpose.namespace(), namespace);
        assert!(!statement.fields().purpose.single_use());
        let mut session = fixture.import(statement).unwrap();
        fixture.sign_session(&mut session).unwrap();
        let response = workflow::response(&session).unwrap();
        let payload = response.request().signing_bytes().unwrap();
        let signature = response.signatures()[0].signature.as_bytes();
        let verify = |expected, signers: &[u8]| {
            fixture
                .tool
                .verify_raw(
                    &payload,
                    signature,
                    expected,
                    "operator",
                    fixture.fingerprint(),
                    &recognized,
                    signers,
                )
                .unwrap()
        };
        let correct = verify(namespace, allowed.as_bytes());
        assert!(correct.signature_valid && correct.principal_trusted);
        assert!(!verify(other, allowed.as_bytes()).signature_valid);
        let prior = verify(namespace, legacy.as_bytes());
        assert!(prior.signature_valid && !prior.principal_trusted);
    }
}
#[test]
#[trace("FR-015-AC-6", "FR-005-AC-3")]
fn a_legacy_v2_enrollment_signs_and_verifies_an_existing_purpose() {
    let mut fixture = Fixture::new();
    let mut key = fixture.enrollment.primary().clone();
    key.public.allowed_signers_line = key
        .public
        .allowed_signers_line
        .replace(",signet.release.v2,signet.package.v2", "");
    let legacy = ix_signet::enrollment::Enrollment::new("operator", vec![key]).unwrap();
    fixture.policy = common::write_policy(
        &std::fs::canonicalize(fixture.directory.path())
            .unwrap()
            .join("legacy-policy"),
        &legacy,
    );
    let allowed = fixture.policy.snapshot().unwrap().allowed_signers;
    assert_eq!(allowed, legacy.allowed_signers());
    fixture.enrollment = legacy;
    let mut session = fixture.import(fixture.live()).unwrap();
    fixture.sign_session(&mut session).unwrap();
    let response = workflow::response(&session).unwrap();
    let namespace = response.request().statement().fields().purpose.namespace();
    assert_eq!(namespace, "signet.cli-approval.v2");
    let verified = fixture
        .tool
        .verify_raw(
            &response.request().signing_bytes().unwrap(),
            response.signatures()[0].signature.as_bytes(),
            namespace,
            "operator",
            fixture.fingerprint(),
            &fixture.tool.recognize(KeyType::Ed25519).unwrap(),
            &allowed,
        )
        .unwrap();
    assert!(verified.signature_valid && verified.principal_trusted);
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
        zero.fingerprint(&fixture.enrollment.primary().public_key)
            .unwrap_err()
            .code,
        ErrorCode::Timeout
    );
    let small = fixture.tool.clone().with_limits(Duration::from_secs(3), 0);
    assert_eq!(
        small
            .fingerprint(&fixture.enrollment.primary().public_key)
            .unwrap_err()
            .code,
        ErrorCode::Oversized
    );
}

/// A software capability never serves a hardware or native signature: no
/// command is built.
#[test]
#[trace("FR-005-AC-12", "NFR-001-AC-2")]
fn a_signing_command_is_built_only_for_the_capability_it_was_given() {
    let fixture = Fixture::new();
    let payload = fixture.directory.path().join("message");
    session::write_new(&payload, b"exact payload", ix_signet::ErrorLayer::Session).unwrap();
    for mode in [SignerMode::YubikeyTouch, SignerMode::MacosNative] {
        let refused = fixture
            .tool
            .signing_command(
                &common::software_capability(&fixture.tool),
                KeyUse {
                    mode,
                    key_type: KeyType::Ed25519,
                    handle: &fixture.enrollment.primary().handle,
                },
                &payload,
                "git",
            )
            .map(drop)
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::Unavailable);
        assert!(refused.message.contains("another tool, mode or key type"));
        assert!(!ix_signet::openssh::signature_path(&payload).exists());
    }
}

#[test]
#[trace("FR-003-AC-7", "FR-003-AC-8")]
fn ea_observation_preserves_independent_lookup_gesture_and_auxiliary_fallback() {
    use ix_signet::openssh::{EvidencedGesture, SshVerificationObservation};
    let fp = format!("SHA256:{}", "A".repeat(43));
    let success = format!("Good \"git\" signature for operator name with ED25519 key {fp}\n");
    let flags = include_bytes!("fixtures/uv.stderr");
    let missing = SshVerificationObservation::from_successful_output(b"", flags, "operator name");
    assert_eq!(missing.fingerprint, None);
    assert_eq!(missing.gesture, EvidencedGesture::DeviceTouchAndPin);
    let ambiguous = SshVerificationObservation::from_successful_output(
        format!("{success}{success}").as_bytes(),
        flags,
        "operator name",
    );
    assert_eq!(ambiguous.fingerprint, None);
    assert_eq!(ambiguous.gesture, EvidencedGesture::DeviceTouchAndPin);
    let valid = SshVerificationObservation::from_successful_output(
        success.as_bytes(),
        flags,
        "operator name",
    );
    assert_eq!(valid.fingerprint, Some(fp));
    assert_eq!(valid.gesture, EvidencedGesture::DeviceTouchAndPin);
    for exit in [None, Some(1)] {
        let failed = SshVerificationObservation::from_auxiliary_output(
            exit,
            success.as_bytes(),
            flags,
            "operator name",
        );
        assert_eq!(failed.fingerprint, None);
        assert_eq!(failed.gesture, EvidencedGesture::None);
    }
    let records = [
        b"debug2: sig_verify: signature details: counter = broken, flags = 0x05\n".as_slice(),
        include_bytes!("fixtures/touch.stderr").as_slice(),
        flags.as_slice(),
    ]
    .concat();
    assert_eq!(
        EvidencedGesture::from_verify_stderr(&records),
        EvidencedGesture::DeviceTouch
    );
    assert_eq!(Flags::from_verify_stderr(&records).raw, None);
    let fixture = Fixture::new();
    let payload = fixture.directory.path().join("raw-ea-payload");
    session::write_new(
        &payload,
        b"unchanged Git tag payload\n",
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    common::sign(
        &fixture.tool,
        &fixture.enrollment.primary().handle,
        &payload,
        "git",
    )
    .unwrap();
    let signature = std::fs::read(ix_signet::openssh::signature_path(&payload)).unwrap();
    let public = std::fs::read_to_string(&fixture.enrollment.primary().public_key).unwrap();
    let allowed = format!("opérator {public}");
    let raw = fixture
        .tool
        .observe_raw(
            b"unchanged Git tag payload\n",
            &signature,
            "git",
            "opérator",
            allowed.as_bytes(),
        )
        .unwrap();
    assert!(raw.signature_valid && raw.principal_trusted);
    assert_eq!(raw.fingerprint, Some(fixture.fingerprint().to_owned()));
    assert_eq!(raw.ea_observation("opérator").fingerprint, raw.fingerprint);
    let absent = fixture
        .tool
        .observe_raw(
            b"unchanged Git tag payload\n",
            &signature,
            "git",
            "operator with spaces",
            allowed.as_bytes(),
        )
        .unwrap();
    assert!(absent.signature_valid);
    assert!(!absent.principal_trusted);
    assert_eq!(
        absent.ea_observation("operator with spaces").gesture,
        EvidencedGesture::None
    );
    assert_eq!(
        absent.ea_observation("operator with spaces").fingerprint,
        None
    );
}

#[test]
#[trace("FR-003-AC-10")]
fn native_unknown_outcome_and_biometric_lockout_have_stable_no_retry_semantics() {
    use ix_signet::session::{sign_next, AttemptOutcome, SignEvent, SignStage};
    assert_eq!(
        ErrorCode::from_code("biometric_lockout"),
        Some(ErrorCode::BiometricLockout)
    );
    assert_eq!(ErrorCode::BiometricLockout.as_str(), "biometric_lockout");
    #[cfg(feature = "cli")]
    assert_eq!(
        ErrorCode::BiometricLockout.outcome(),
        ix_cli_kit::exit::Outcome::Refused
    );
    assert_eq!(AttemptOutcome::NotStarted.sign_event(), None);
    assert_eq!(
        AttemptOutcome::OutcomeUnknown.sign_event(),
        Some(SignEvent::Interrupted)
    );
    assert_eq!(
        sign_next(SignStage::AwaitingHuman, SignEvent::Interrupted),
        Ok(SignStage::UnknownInteraction)
    );
    assert!(sign_next(SignStage::UnknownInteraction, SignEvent::Begin).is_err());
}

#[cfg(not(feature = "cli"))]
#[test]
#[trace("FR-010-AC-2", "FR-010-AC-3")]
fn runtime_library_records_unknown_revision_without_cli_provenance() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.request().record().provenance.signet_revision,
        "unknown"
    );
}

/// What Engineering Assurance runs: a detached signature by an enrolled key,
/// verified against the published signer lines.
#[test]
#[trace("FR-015-AC-6")]
fn the_signer_line_permits_a_second_signature_and_no_unlisted_namespace() {
    let fixture = Fixture::new();
    let allowed = fixture.policy.snapshot().unwrap().allowed_signers;
    let recognized = fixture.tool.recognize(KeyType::Ed25519).unwrap();
    let payload = fixture.directory.path().join("approval");
    std::fs::write(&payload, b"approval").unwrap();
    let signature = ix_signet::openssh::signature_path(&payload);
    for (namespace, permitted) in [
        ("engineering-assurance-second-signature", true),
        ("engineering-assurance-approval", false),
        ("engineering-assurance-second-signature.v2", false),
        ("file", false),
    ] {
        let exit = common::sign(
            &fixture.tool,
            &fixture.enrollment.primary().handle,
            &payload,
            namespace,
        )
        .unwrap();
        assert_eq!(exit, Some(0), "{namespace}");
        let observed = fixture
            .tool
            .verify_raw(
                b"approval",
                &std::fs::read(&signature).unwrap(),
                namespace,
                "operator",
                fixture.fingerprint(),
                &recognized,
                &allowed,
            )
            .unwrap();
        assert!(observed.signature_valid, "{namespace}");
        assert_eq!(observed.principal_trusted, permitted, "{namespace}");
        std::fs::remove_file(&signature).unwrap();
    }
}
