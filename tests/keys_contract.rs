// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Key types, tiers, the admission table, key lists and required flags. Uses
//! only the pure baseline.
use ix_signet::authenticator::AuthenticatorClass;
use ix_signet::keys::{
    admit, required_flags, AdmissionDefect, KeyList, KeyListDefect, KeyRole, KeyType, SignerMode,
    Tier,
};
use ix_signet::openssh::Flags;
use ix_trace_rs::trace;

const MODES: [SignerMode; 7] = [
    SignerMode::Software,
    SignerMode::YubikeyTouch,
    SignerMode::YubikeyUv,
    SignerMode::YubikeyNoTouch,
    SignerMode::MacosNative,
    SignerMode::LinuxFingerprint,
    SignerMode::WindowsHello,
];
const CLASSES: [AuthenticatorClass; 6] = [
    AuthenticatorClass::Software,
    AuthenticatorClass::YubikeyFido2,
    AuthenticatorClass::MacosSeBiometric,
    AuthenticatorClass::WindowsHelloTpm,
    AuthenticatorClass::LinuxTpm,
    AuthenticatorClass::WindowsPlatform,
];
const ROLES: [KeyRole; 2] = [KeyRole::Primary, KeyRole::Companion];

#[test]
#[trace("FR-016-AC-1")]
fn every_key_type_and_certificate_name_has_the_tier_of_the_spec_table() {
    let table = [
        (KeyType::Rsa, "rsa", Tier::Rejected),
        (KeyType::Dsa, "dsa", Tier::Rejected),
        (KeyType::Ecdsa, "ecdsa", Tier::Classical256),
        (KeyType::Ed25519, "ed25519", Tier::Classical256),
        (KeyType::EcdsaSk, "ecdsa_sk", Tier::Classical256),
        (KeyType::Ed25519Sk, "ed25519_sk", Tier::Classical256),
        (KeyType::Ecdsa384Sk, "ecdsa384_sk", Tier::Classical384),
        (
            KeyType::Mldsa44Ed25519,
            "mldsa44_ed25519",
            Tier::PostQuantumDual,
        ),
        (KeyType::Mldsa87P384, "mldsa87_p384", Tier::PostQuantumDual),
    ];
    assert_eq!(
        table.map(|(key_type, _, _)| key_type).as_slice(),
        KeyType::ALL
    );
    for (key_type, wire, tier) in table {
        assert_eq!(key_type.tier(), tier, "{wire}");
        assert_eq!(
            serde_json::to_value(key_type).unwrap(),
            serde_json::json!(wire)
        );
        assert_eq!(
            serde_json::from_value::<KeyType>(wire.into()).unwrap(),
            key_type
        );
        for name in key_type.verify_names() {
            assert_eq!(KeyType::from_verify_name(name).unwrap().tier(), tier);
        }
    }
    let ordered = [
        (Tier::PostQuantumDual, "post_quantum_dual"),
        (Tier::Classical384, "classical_384"),
        (Tier::Classical256, "classical_256"),
        (Tier::Rejected, "rejected"),
    ];
    assert!(ordered.windows(2).all(|pair| pair[0].0 > pair[1].0));
    for (tier, wire) in ordered {
        assert_eq!(serde_json::to_value(tier).unwrap(), serde_json::json!(wire));
    }
}

/// The FR-015 table written out by hand: the key types a mode, class and role
/// admit, the default first.
fn admitted(mode: SignerMode, class: AuthenticatorClass, role: KeyRole) -> &'static [KeyType] {
    use AuthenticatorClass as Class;
    use SignerMode as Mode;
    match (mode, class, role) {
        (Mode::Software, Class::Software, KeyRole::Primary) => {
            &[KeyType::Ed25519, KeyType::Ecdsa, KeyType::Mldsa44Ed25519]
        }
        (Mode::Software, Class::Software, KeyRole::Companion) => &[KeyType::Mldsa44Ed25519],
        (
            Mode::YubikeyTouch | Mode::YubikeyUv | Mode::YubikeyNoTouch,
            Class::YubikeyFido2,
            KeyRole::Primary,
        ) => &[KeyType::Ed25519Sk, KeyType::Ecdsa384Sk],
        (
            Mode::YubikeyTouch | Mode::YubikeyUv | Mode::YubikeyNoTouch,
            Class::WindowsHelloTpm,
            KeyRole::Primary,
        )
        | (Mode::MacosNative, Class::MacosSeBiometric, KeyRole::Primary) => &[KeyType::EcdsaSk],
        (Mode::LinuxFingerprint, Class::LinuxTpm, KeyRole::Primary) => &[KeyType::Ecdsa],
        (Mode::WindowsHello, Class::WindowsPlatform, KeyRole::Primary) => &[KeyType::EcdsaSk],
        _ => &[],
    }
}

#[test]
#[trace("FR-015-AC-1")]
fn admission_follows_the_table_for_every_mode_class_role_and_key_type() {
    for mode in MODES {
        for class in CLASSES {
            let declared = ROLES
                .iter()
                .any(|&role| !admitted(mode, class, role).is_empty());
            for role in ROLES {
                let expected = admitted(mode, class, role);
                let refusal = |defect| {
                    if !declared {
                        AdmissionDefect::ClassNotDeclared
                    } else if expected.is_empty() {
                        AdmissionDefect::RoleNotAdmitted
                    } else {
                        defect
                    }
                };
                let default = admit(mode, class, role, None).map(|choice| choice.key_type());
                assert_eq!(
                    default,
                    expected
                        .first()
                        .copied()
                        .ok_or_else(|| refusal(AdmissionDefect::KeyTypeNotAdmitted)),
                    "{mode:?} {class:?} {role:?}"
                );
                for &key_type in KeyType::ALL {
                    let chosen = admit(mode, class, role, Some(key_type)).map(|choice| {
                        (
                            choice.mode(),
                            choice.declared_class(),
                            choice.role(),
                            choice.key_type(),
                        )
                    });
                    let wanted = if expected.contains(&key_type) {
                        Ok((mode, class, role, key_type))
                    } else {
                        Err(refusal(AdmissionDefect::KeyTypeNotAdmitted))
                    };
                    assert_eq!(chosen, wanted, "{mode:?} {class:?} {role:?} {key_type:?}");
                }
            }
        }
    }
}

#[test]
#[trace("FR-015-AC-1", "FR-015-AC-2")]
fn key_lists_order_the_companion_first_and_keep_never_sole_keys_paired() {
    let choice = |mode, class, role| admit(mode, class, role, None).unwrap();
    let software = |role| choice(SignerMode::Software, AuthenticatorClass::Software, role);
    let companion = software(KeyRole::Companion);
    let yubikey = choice(
        SignerMode::YubikeyTouch,
        AuthenticatorClass::YubikeyFido2,
        KeyRole::Primary,
    );
    let alone = KeyList::new([yubikey]).unwrap();
    assert_eq!((alone.companion(), alone.primary()), (None, &yubikey));
    let dual = KeyList::new([companion, yubikey]).unwrap();
    assert_eq!(dual.iter().collect::<Vec<_>>(), [&companion, &yubikey]);
    assert!(KeyList::new([software(KeyRole::Primary)]).is_ok());

    for never_sole in [
        choice(
            SignerMode::LinuxFingerprint,
            AuthenticatorClass::LinuxTpm,
            KeyRole::Primary,
        ),
        choice(
            SignerMode::WindowsHello,
            AuthenticatorClass::WindowsPlatform,
            KeyRole::Primary,
        ),
        choice(
            SignerMode::MacosNative,
            AuthenticatorClass::MacosSeBiometric,
            KeyRole::Primary,
        ),
        choice(
            SignerMode::YubikeyUv,
            AuthenticatorClass::WindowsHelloTpm,
            KeyRole::Primary,
        ),
    ] {
        assert_eq!(
            KeyList::new([never_sole]),
            Err(KeyListDefect::CompanionRequired)
        );
        assert!(KeyList::new([companion, never_sole]).is_ok());
    }

    for (keys, defect) in [
        (vec![], KeyListDefect::MissingPrimary),
        (vec![companion], KeyListDefect::MissingPrimary),
        (vec![yubikey, yubikey], KeyListDefect::RepeatedRole),
        (
            vec![companion, companion, yubikey],
            KeyListDefect::RepeatedRole,
        ),
        (
            vec![yubikey, companion],
            KeyListDefect::CompanionAfterPrimary,
        ),
        (
            vec![companion, software(KeyRole::Primary)],
            KeyListDefect::CompanionNotAllowed,
        ),
    ] {
        assert_eq!(KeyList::new(keys.clone()), Err(defect), "{keys:?}");
    }
}

#[test]
#[trace("FR-003-AC-3", "FR-003-AC-14")]
fn each_role_and_mode_requires_exactly_its_flags() {
    for (mode, user_present, user_verified) in [
        (SignerMode::Software, false, false),
        (SignerMode::YubikeyTouch, true, false),
        (SignerMode::YubikeyUv, true, true),
        (SignerMode::YubikeyNoTouch, false, false),
        (SignerMode::MacosNative, true, false),
        (SignerMode::LinuxFingerprint, false, false),
        (SignerMode::WindowsHello, true, true),
    ] {
        let required = required_flags(KeyRole::Primary, mode);
        assert_eq!(
            (required.user_present, required.user_verified),
            (user_present, user_verified),
            "{mode:?}"
        );
        let companion = required_flags(KeyRole::Companion, mode);
        assert!(companion.satisfied_by(Flags { raw: None }));
        assert_eq!(
            (companion.user_present, companion.user_verified),
            (false, false)
        );
        // Include every extra bit and distinguish missing diagnostics from zero.
        for raw in std::iter::once(None).chain((0..=u8::MAX).map(Some)) {
            let diagnostic = raw.map_or_else(String::new, |byte| {
                format!(
                    "debug2: sig_verify: signature details: counter = 7, flags = 0x{byte:02x}\r\n"
                )
            });
            let flags = Flags::from_verify_stderr(diagnostic.as_bytes());
            assert_eq!(flags.raw, raw);
            assert!(companion.satisfied_by(flags));
            let present = raw.is_some_and(|value| value & 1 != 0);
            let verified = raw.is_some_and(|value| value & 4 != 0);
            assert_eq!(
                required.satisfied_by(flags),
                (!user_present || present) && (!user_verified || verified),
                "{mode:?} {raw:?}"
            );
        }
    }
}
