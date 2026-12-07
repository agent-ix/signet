// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use ix_trace_rs::trace;

#[test]
#[trace("FR-003-AC-7", "FR-003-AC-8", "FR-010-AC-1", "FR-010-AC-4")]
fn pure_consumer_imports_preserve_independent_legacy_observations() {
    use ix_signet::authenticator::is_ssh_sha256_fingerprint;
    use ix_signet::openssh::{
        successful_fingerprint, AuthenticatorClass, EvidencedGesture, Flags, GestureEvidence,
        SshVerificationObservation,
    };
    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    assert!(is_ssh_sha256_fingerprint(&fingerprint));
    assert!(!is_ssh_sha256_fingerprint(&format!(
        "SHA256:{}B",
        "A".repeat(42)
    )));
    let principal = "operator name";
    let stdout = format!("Good \"git\" signature for {principal} with ED25519 key {fingerprint}\n");
    let flags = include_bytes!("fixtures/uv.stderr");
    for missing in [String::new(), format!("{stdout}{stdout}")] {
        let observation = SshVerificationObservation::from_successful_output(
            missing.as_bytes(),
            flags,
            principal,
        );
        assert_eq!(observation.fingerprint, None);
        assert_eq!(observation.gesture, EvidencedGesture::DeviceTouchAndPin);
    }
    for algorithm in [
        "RSA",
        "DSA",
        "ECDSA",
        "ED25519",
        "ED25519-SK",
        "ECDSA-SK",
        "RSA-CERT",
        "DSA-CERT",
        "ECDSA-CERT",
        "ED25519-CERT",
        "ED25519-SK-CERT",
        "ECDSA-SK-CERT",
    ] {
        let record =
            format!("Good \"git\" signature for {principal} with {algorithm} key {fingerprint}\n");
        assert_eq!(
            successful_fingerprint(record.as_bytes(), principal, "git"),
            Some(fingerprint.clone())
        );
    }
    for exit in [None, Some(1)] {
        let observation = SshVerificationObservation::from_auxiliary_output(
            exit,
            stdout.as_bytes(),
            flags,
            principal,
        );
        assert_eq!(observation.fingerprint, None);
        assert_eq!(observation.gesture, EvidencedGesture::None);
    }
    let duplicate = [
        b"debug2: sig_verify: signature details: counter = invalid, flags = 0x05\n".as_slice(),
        include_bytes!("fixtures/touch.stderr").as_slice(),
        flags.as_slice(),
    ]
    .concat();
    assert_eq!(
        EvidencedGesture::from_verify_stderr(&duplicate),
        EvidencedGesture::DeviceTouch
    );
    assert_eq!(Flags::from_verify_stderr(&duplicate).raw, None);
    assert_eq!(
        serde_json::to_string(&GestureEvidence::NONE).unwrap(),
        r#"{"evidenced":"none"}"#
    );
    for (class, wire) in [
        (AuthenticatorClass::Software, "software"),
        (AuthenticatorClass::YubikeyFido2, "yubikey_fido2"),
        (AuthenticatorClass::MacosSeBiometric, "macos_se_biometric"),
        (AuthenticatorClass::WindowsHelloTpm, "windows_hello_tpm"),
    ] {
        assert_eq!(serde_json::to_value(class).unwrap(), wire);
    }
}

#[test]
#[trace("FR-003-AC-11", "FR-003-AC-3", "FR-003-AC-8")]
fn the_observer_accepts_exactly_the_known_key_type_names() {
    use ix_signet::openssh::{
        successful_fingerprint, EvidencedGesture, Flags, KeyType, SshVerificationObservation,
    };
    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    let record =
        |name: &str| format!("Good \"git\" signature for operator with {name} key {fingerprint}\n");
    let observe = |name: &str| successful_fingerprint(record(name).as_bytes(), "operator", "git");
    // Short names as openssh-portable prints them, written out independently.
    let accepted = [
        "RSA",
        "RSA-CERT",
        "DSA",
        "DSA-CERT",
        "ECDSA",
        "ECDSA-CERT",
        "ED25519",
        "ED25519-CERT",
        "ECDSA-SK",
        "ECDSA-SK-CERT",
        "ED25519-SK",
        "ED25519-SK-CERT",
        "ECDSA384-SK",
        "ECDSA384-SK-CERT",
        "MLDSA44-ED25519",
        "MLDSA44-ED25519-CERT",
    ];
    for name in accepted {
        assert_eq!(
            observe(name).as_deref(),
            Some(fingerprint.as_str()),
            "{name}"
        );
    }
    let table: Vec<_> = KeyType::ALL
        .iter()
        .flat_map(|key_type| key_type.verify_names())
        .copied()
        .collect();
    assert_eq!(table, accepted);
    for name in [
        "MLDSA87-P384",
        "MLDSA87-P384-CERT",
        "ECDSA521-SK",
        "MLDSA44",
        "MLDSA44-ED25519-SK",
        "ed25519",
        "ECDSA384-SK ",
        "",
    ] {
        assert_eq!(observe(name), None, "{name:?}");
    }
    for key_type in KeyType::ALL {
        let wire = serde_json::to_value(key_type).unwrap();
        assert_eq!(wire, key_type.keygen_name().replace('-', "_"));
    }
    // Literal FIDO P-384 records with the captured flag diagnostics: the flag
    // line is the same for every FIDO key type. No hardware result is claimed.
    let flags = include_bytes!("fixtures/uv.stderr");
    for name in ["ECDSA384-SK", "ECDSA384-SK-CERT"] {
        let observation = SshVerificationObservation::from_successful_output(
            record(name).as_bytes(),
            flags,
            "operator",
        );
        assert_eq!(
            observation.fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(observation.gesture, EvidencedGesture::DeviceTouchAndPin);
    }
    let strict = Flags::from_verify_stderr(flags);
    assert_eq!(strict.user_present(), Some(true));
    assert_eq!(strict.user_verified(), Some(true));
}

#[test]
#[trace("FR-003-AC-9", "FR-010-AC-4")]
fn shared_authenticator_metadata_preserves_legacy_wire_names_bounds_and_omissions() {
    use ix_signet::authenticator::{
        AuthenticatorClass, AuthenticatorDeclaration, AuthenticatorEnrollment,
        AuthenticatorEnrollmentEntry, AUTHENTICATOR_ENROLLMENT_PROTOCOL,
    };
    let entry = AuthenticatorEnrollmentEntry {
        key_fingerprint: format!("SHA256:{}", "A".repeat(43)),
        authenticator_class: AuthenticatorClass::WindowsHelloTpm,
    };
    let mut metadata = AuthenticatorEnrollment {
        protocol: AUTHENTICATOR_ENROLLMENT_PROTOCOL.into(),
        allowed_signers_sha256: "legacy-captured-hash".into(),
        entries: vec![entry.clone()],
    };
    assert!(metadata.is_valid_for("legacy-captured-hash"));
    let bytes = serde_json::to_vec(&metadata).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("windows_hello_tpm"));
    assert_eq!(
        serde_json::from_slice::<AuthenticatorEnrollment>(&bytes).unwrap(),
        metadata
    );
    assert!(!metadata.is_valid_for("different-hash"));
    metadata.entries.push(entry.clone());
    assert!(!metadata.is_valid_for("legacy-captured-hash"));
    metadata.entries = vec![entry.clone()];
    metadata.entries[0].key_fingerprint = format!("SHA256:{}B", "A".repeat(42));
    assert!(!metadata.is_valid_for("legacy-captured-hash"));
    metadata.entries = (0..4096)
        .map(|i| AuthenticatorEnrollmentEntry {
            key_fingerprint: format!("SHA256:{i:042x}A"),
            authenticator_class: AuthenticatorClass::Software,
        })
        .collect();
    assert!(metadata.is_valid_for("legacy-captured-hash"));
    metadata.entries.push(entry.clone());
    assert!(!metadata.is_valid_for("legacy-captured-hash"));
    let declaration = AuthenticatorDeclaration {
        declared: AuthenticatorClass::WindowsHelloTpm,
        key_fingerprint: entry.key_fingerprint,
        enrollment_sha256: "enrollment-hash".into(),
        allowed_signers_sha256: "allowed-hash".into(),
        enrollment_commit: None,
    };
    let wire = serde_json::to_value(&declaration).unwrap();
    assert!(wire.get("enrollment_commit").is_none());
    assert_eq!(wire["allowed_signers_sha256"], "allowed-hash");
    let mut unknown: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    unknown["extra"] = true.into();
    assert!(serde_json::from_value::<AuthenticatorEnrollment>(unknown).is_err());
}
