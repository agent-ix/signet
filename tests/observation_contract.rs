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
    use ix_signet::keys::KeyType;
    use ix_signet::openssh::{
        successful_fingerprint, EvidencedGesture, Flags, SshVerificationObservation,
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
fn shared_authenticator_metadata_v2_enforces_its_rules_bounds_and_omissions() {
    use ix_signet::authenticator::{
        AuthenticatorClass, AuthenticatorDeclaration, AuthenticatorEnrollment,
        AuthenticatorEnrollmentEntry, EnrollmentDefect, AUTHENTICATOR_ENROLLMENT_PROTOCOL,
    };
    use ix_signet::keys::{KeyListDefect, KeyRole, KeyType};

    const DIGEST: &str = "captured-hash";
    let fingerprint = |index: usize| format!("SHA256:{index:042x}A");
    let entry = |index, principal: &str, role, key_type, authenticator_class| {
        AuthenticatorEnrollmentEntry {
            principal: principal.into(),
            role,
            key_type,
            key_fingerprint: fingerprint(index),
            authenticator_class,
        }
    };
    let primary = entry(
        0,
        "operator",
        KeyRole::Primary,
        KeyType::EcdsaSk,
        AuthenticatorClass::WindowsHelloTpm,
    );
    let companion = entry(
        1,
        "operator",
        KeyRole::Companion,
        KeyType::Mldsa44Ed25519,
        AuthenticatorClass::Software,
    );
    let metadata = AuthenticatorEnrollment {
        protocol: AUTHENTICATOR_ENROLLMENT_PROTOCOL.into(),
        allowed_signers_sha256: DIGEST.into(),
        entries: vec![companion.clone(), primary.clone()],
    };
    assert_eq!(
        AUTHENTICATOR_ENROLLMENT_PROTOCOL,
        "engineering-assurance.authenticator-enrollment/v2"
    );
    assert_eq!(metadata.validate(DIGEST), Ok(()));
    let bytes = serde_json::to_vec(&metadata).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("windows_hello_tpm"));
    assert_eq!(
        serde_json::from_slice::<AuthenticatorEnrollment>(&bytes).unwrap(),
        metadata
    );
    assert_eq!(
        metadata.validate("different-hash"),
        Err(EnrollmentDefect::AllowedSignersDigest)
    );
    let with = |entries: Vec<AuthenticatorEnrollmentEntry>| {
        AuthenticatorEnrollment {
            entries,
            ..metadata.clone()
        }
        .validate(DIGEST)
    };
    // Order carries no meaning, and principals are checked one by one.
    assert_eq!(with(vec![primary.clone(), companion.clone()]), Ok(()));
    let other = entry(
        2,
        "second",
        KeyRole::Primary,
        KeyType::Ed25519,
        AuthenticatorClass::Software,
    );
    assert_eq!(
        with(vec![companion.clone(), primary.clone(), other.clone()]),
        Ok(())
    );

    let changed = |change: fn(&mut AuthenticatorEnrollmentEntry)| {
        let mut entry = other.clone();
        change(&mut entry);
        with(vec![entry])
    };
    assert_eq!(
        changed(|e| e.principal.clear()),
        Err(EnrollmentDefect::Principal)
    );
    assert_eq!(
        changed(|e| e.key_fingerprint = format!("SHA256:{}B", "A".repeat(42))),
        Err(EnrollmentDefect::Fingerprint)
    );
    for rejected in [KeyType::Rsa, KeyType::Dsa] {
        let mut entry = other.clone();
        entry.key_type = rejected;
        assert_eq!(with(vec![entry]), Err(EnrollmentDefect::RejectedKeyType));
    }
    let mut classical_companion = companion.clone();
    classical_companion.key_type = KeyType::Ed25519;
    assert_eq!(
        with(vec![classical_companion, primary.clone()]),
        Err(EnrollmentDefect::CompanionKeyType)
    );
    assert_eq!(with(vec![]), Err(EnrollmentDefect::EntryCount));
    assert_eq!(
        with(vec![other.clone(), other.clone()]),
        Err(EnrollmentDefect::DuplicateFingerprint)
    );
    let keys = |defect| Err(EnrollmentDefect::PrincipalKeys(defect));
    let mut second_primary = other.clone();
    second_primary.principal = "operator".into();
    assert_eq!(
        with(vec![primary.clone(), second_primary]),
        keys(KeyListDefect::RepeatedRole)
    );
    assert_eq!(
        with(vec![companion.clone()]),
        keys(KeyListDefect::MissingPrimary)
    );
    for class in [
        AuthenticatorClass::WindowsHelloTpm,
        AuthenticatorClass::MacosSeBiometric,
    ] {
        let mut alone = primary.clone();
        alone.authenticator_class = class;
        assert_eq!(with(vec![alone]), keys(KeyListDefect::CompanionRequired));
    }

    let many = |count| {
        (0..count)
            .map(|index| {
                entry(
                    index,
                    &format!("p{index}"),
                    KeyRole::Primary,
                    KeyType::Ed25519,
                    AuthenticatorClass::Software,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(with(many(4096)), Ok(()));
    assert_eq!(with(many(4097)), Err(EnrollmentDefect::EntryCount));

    let mut v1 = metadata.clone();
    v1.protocol = "engineering-assurance.authenticator-enrollment/v1".into();
    assert_eq!(v1.validate(DIGEST), Err(EnrollmentDefect::Protocol));
    let mut unknown: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    unknown["extra"] = true.into();
    assert!(serde_json::from_value::<AuthenticatorEnrollment>(unknown).is_err());
    let mut unknown: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    unknown["entries"][0]["extra"] = true.into();
    assert!(serde_json::from_value::<AuthenticatorEnrollment>(unknown).is_err());

    let declaration = AuthenticatorDeclaration {
        declared: AuthenticatorClass::WindowsHelloTpm,
        role: KeyRole::Primary,
        key_type: KeyType::EcdsaSk,
        key_fingerprint: primary.key_fingerprint,
        enrollment_sha256: "enrollment-hash".into(),
        allowed_signers_sha256: "allowed-hash".into(),
        enrollment_commit: None,
    };
    assert_eq!(
        serde_json::to_value(&declaration).unwrap(),
        serde_json::json!({
            "declared": "windows_hello_tpm",
            "role": "primary",
            "key_type": "ecdsa_sk",
            "key_fingerprint": fingerprint(0),
            "enrollment_sha256": "enrollment-hash",
            "allowed_signers_sha256": "allowed-hash",
        })
    );
}

#[test]
#[trace("FR-003-AC-11")]
fn a_check_record_states_the_key_whether_or_not_it_is_trusted() {
    use ix_signet::keys::KeyType;
    use ix_signet::openssh::CheckRecord;

    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    let line = |name: &str| format!("Good \"ns\" signature with {name} key {fingerprint}\n");
    for &key_type in KeyType::ALL {
        for name in key_type.verify_names() {
            let record = CheckRecord::parse(line(name).as_bytes(), "ns").unwrap();
            assert_eq!(*record.key_type().get(), key_type, "{name}");
            assert_eq!(record.fingerprint().get(), &fingerprint);
        }
    }
    for refused in [
        line("MLDSA87-P384"),
        line("ed25519"),
        format!("{}{}", line("ED25519"), line("ED25519")),
        // The trust run's record is not a check record.
        format!("Good \"ns\" signature for operator with ED25519 key {fingerprint}\n"),
        format!("Good \"other\" signature with ED25519 key {fingerprint}\n"),
        "Good \"ns\" signature with ED25519 key SHA256:short\n".to_owned(),
        String::new(),
    ] {
        assert_eq!(
            CheckRecord::parse(refused.as_bytes(), "ns"),
            None,
            "{refused}"
        );
    }
}

#[test]
#[trace("FR-003-AC-15", "FR-003-AC-11")]
fn a_verify_record_states_the_key_of_its_one_principal_bound_success() {
    use ix_signet::keys::KeyType;
    use ix_signet::openssh::VerifyRecord;

    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    let principal = "operator name";
    let line = |name: &str| {
        format!("Good \"git\" signature for {principal} with {name} key {fingerprint}\n")
    };
    let read = |stdout: &str| VerifyRecord::parse(stdout.as_bytes(), principal, "git");
    for &key_type in KeyType::ALL {
        for name in key_type.verify_names() {
            // A tag's verify run, then a commit's `%GG` with git's added diagnostics.
            let commit = format!(
                "{}debug2: sig_verify: signature details: counter = 1, flags = 0x01\n",
                line(name)
            );
            for stdout in [line(name), commit] {
                let record = read(&stdout).unwrap();
                assert_eq!(*record.key_type().get(), key_type, "{name}");
                assert_eq!(record.fingerprint().get(), &fingerprint);
            }
        }
    }
    let check = format!("Good \"git\" signature with ED25519 key {fingerprint}\n");
    for refused in [
        String::new(),
        "Could not verify signature.\n".to_owned(),
        format!("{}{}", line("ED25519"), line("ED25519")),
        format!("{}{check}", line("ED25519")),
        // What git reports when no principal matches the key.
        format!("{check}No principal matched.\n"),
        line("MLDSA87-P384"),
        format!("Good \"git\" signature for other with ED25519 key {fingerprint}\n"),
        format!("Good \"ns\" signature for {principal} with ED25519 key {fingerprint}\n"),
        format!("Good \"git\" signature for {principal} with ED25519 key SHA256:short\n"),
    ] {
        assert_eq!(read(&refused), None, "{refused}");
    }
}
