// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The key capability machine and its classifiers. Nothing here loads a FIDO
//! provider, reaches a device or prompts.
use std::path::Path;

use ix_signet::capability::{
    classify_helper, classify_provider, classify_type, find_helper, helper_not_started, observe,
    CapabilityEvent, CapabilityReason, CapabilityState, KeyCapability, NativeFact, NotTerminal,
    ProviderAnswer, ProviderFact, ToolFact, TypeRecognition,
};
use ix_signet::keys::{KeyType, SignerMode};
use ix_signet::openssh::OpenSsh;
use ix_signet::{Error, ErrorCode, ErrorLayer, Machine};
use ix_trace_rs::trace;

#[test]
#[trace("FR-005-AC-6", "FR-005-AC-9", "FR-005-AC-11")]
fn every_state_and_event_pair_follows_the_machine_table() {
    use CapabilityEvent::{KeyType as Tool, Native, Provider};
    use CapabilityState::{
        Available, NoFidoProvider, Recognized, Undetermined, Unobserved, Unsupported,
    };
    let declared = [
        (Unobserved, Tool(ToolFact::Refused), Unsupported),
        (Unobserved, Tool(ToolFact::Unanswered), Undetermined),
        (Unobserved, Tool(ToolFact::SoftwareRecognized), Available),
        (
            Unobserved,
            Tool(ToolFact::SecurityKeyRecognized),
            Recognized,
        ),
        (Recognized, Provider(ProviderFact::BuiltIn), Available),
        (
            Recognized,
            Provider(ProviderFact::ExternalOnly),
            NoFidoProvider,
        ),
        (
            Recognized,
            Provider(ProviderFact::HelperBroken),
            NoFidoProvider,
        ),
        (Recognized, Provider(ProviderFact::Unanswered), Undetermined),
        (
            Recognized,
            Provider(ProviderFact::HelperNotFound),
            Undetermined,
        ),
        (
            Recognized,
            Provider(ProviderFact::HelperNotStarted),
            Undetermined,
        ),
        (Unobserved, Native(NativeFact::Present), Available),
        (Unobserved, Native(NativeFact::Absent), NoFidoProvider),
        (Unobserved, Native(NativeFact::HelperNotFound), Undetermined),
    ];
    let events = [
        Tool(ToolFact::Refused),
        Tool(ToolFact::Unanswered),
        Tool(ToolFact::SoftwareRecognized),
        Tool(ToolFact::SecurityKeyRecognized),
        Provider(ProviderFact::BuiltIn),
        Provider(ProviderFact::ExternalOnly),
        Provider(ProviderFact::HelperBroken),
        Provider(ProviderFact::Unanswered),
        Provider(ProviderFact::HelperNotFound),
        Provider(ProviderFact::HelperNotStarted),
        Native(NativeFact::Present),
        Native(NativeFact::Absent),
        Native(NativeFact::HelperNotFound),
    ];
    for &state in CapabilityState::ALL {
        for event in events {
            let expected = declared
                .iter()
                .find(|(from, on, _)| *from == state && *on == event)
                .map(|(_, _, to)| *to);
            match (observe(state, event), expected) {
                (Ok(after), Some(expected)) => assert_eq!(after, expected, "{state:?} {event:?}"),
                (Err(undeclared), None) => {
                    assert_eq!(undeclared.machine, Machine::KeyCapability);
                    let error = Error::from(undeclared);
                    assert_eq!(
                        (error.code, error.layer),
                        (ErrorCode::Interrupted, ErrorLayer::Tool)
                    );
                }
                (outcome, expected) => panic!("{state:?} {event:?}: {outcome:?}, {expected:?}"),
            }
        }
    }
    for (state, answer) in [
        (Available, Ok(KeyCapability::Available)),
        (NoFidoProvider, Ok(KeyCapability::NoFidoProvider)),
        (Unsupported, Ok(KeyCapability::Unsupported)),
        (Undetermined, Ok(KeyCapability::Undetermined)),
        (Unobserved, Err(NotTerminal(Unobserved))),
        (Recognized, Err(NotTerminal(Recognized))),
    ] {
        assert_eq!(KeyCapability::try_from(state), answer);
    }
}

#[test]
#[trace("FR-005-AC-6")]
fn the_tool_classifier_reads_only_the_tool_s_own_lines() {
    let refused = b"unknown key type ecdsa384-sk\n";
    assert_eq!(
        classify_type(KeyType::Ecdsa384Sk, Some(255), refused),
        TypeRecognition::Refused
    );
    assert_eq!(
        classify_type(KeyType::Ed25519Sk, Some(255), refused),
        TypeRecognition::Unanswered
    );
}

#[test]
#[trace("FR-005-AC-9")]
fn the_provider_answer_needs_exactly_one_known_line_and_exit_zero() {
    let built_in = include_bytes!("fixtures/capability/ssh-g-built-in.txt");
    let external = include_bytes!("fixtures/capability/ssh-g-external.txt");
    let repeated = [built_in.as_slice(), built_in.as_slice()].concat();
    for (exit, stdout, answer) in [
        (Some(0), built_in.as_slice(), ProviderAnswer::BuiltIn),
        (Some(0), external.as_slice(), ProviderAnswer::ExternalOnly),
        (Some(0), b"port 22\n".as_slice(), ProviderAnswer::Unanswered),
        (Some(0), repeated.as_slice(), ProviderAnswer::Unanswered),
        (
            Some(0),
            b"securitykeyprovider /opt/other.so\n".as_slice(),
            ProviderAnswer::Unanswered,
        ),
        (Some(255), built_in.as_slice(), ProviderAnswer::Unanswered),
        (None, built_in.as_slice(), ProviderAnswer::Unanswered),
    ] {
        assert_eq!(classify_provider(exit, stdout), answer, "{exit:?}");
    }
}

#[test]
#[trace("FR-005-AC-9")]
fn a_helper_loads_only_when_it_answers_with_its_usage_and_exit_one() {
    let usage = b"ssh-sk-helper: illegal option -- Z\nusage: ssh-sk-helper [-v]\r\n";
    assert!(classify_helper(Some(1), usage));
    for (exit, stderr) in [
        (Some(0), usage.as_slice()),
        (Some(255), usage.as_slice()),
        (None, usage.as_slice()),
        (
            Some(1),
            b"ssh-sk-helper: error while loading shared libraries\n".as_slice(),
        ),
        (Some(1), b"usage: ssh-keygen [-q]\n".as_slice()),
    ] {
        assert!(!classify_helper(exit, stderr), "{exit:?}");
    }
}

/// PM-299: the exit statuses with which Windows reports that it could not
/// start a program are no answer; every exit a started helper gives is one.
#[test]
#[trace("FR-005-AC-9", "FR-005-AC-10")]
fn a_helper_windows_cannot_start_gave_no_answer_and_says_how_to_repair_it() {
    // 0xC0000135, as measured with ssh-sk-helper.exe outside its PATH.
    for exit in [
        -1_073_741_515,
        -1_073_741_701,
        -1_073_741_511,
        -1_073_741_502,
    ] {
        assert!(helper_not_started(Some(exit)), "{exit}");
        assert!(!classify_helper(Some(exit), b""), "{exit}");
    }
    // An access violation happens in a program that did start.
    for exit in [
        None,
        Some(0),
        Some(1),
        Some(127),
        Some(255),
        Some(-1_073_741_819),
    ] {
        assert!(!helper_not_started(exit), "{exit:?}");
    }
    let refusal = CapabilityReason::HelperNotStarted
        .refusal(KeyType::Ed25519Sk, Path::new("/selected/bin/ssh-keygen"));
    assert!(refusal.message.contains("could not start"));
    assert!(refusal.message.contains("to PATH"));
}

#[test]
#[trace("FR-005-AC-9")]
fn the_helper_is_the_first_one_under_the_installation_prefix() {
    let directory = tempfile::tempdir().unwrap();
    let keygen = directory.path().join("bin/ssh-keygen");
    let place = |relative: &str| {
        let path = directory.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"").unwrap();
        path
    };
    place("bin/ssh-keygen");
    assert_eq!(find_helper(&keygen), None);
    let order = [
        "libexec/ssh-sk-helper",
        "libexec/openssh/ssh-sk-helper",
        "libexec/ssh/ssh-sk-helper",
        "lib/openssh/ssh-sk-helper",
        "lib/ssh/ssh-sk-helper",
        "lib/misc/ssh-sk-helper",
        "lib64/misc/ssh-sk-helper",
    ];
    // Add from last to first: each addition takes over.
    for relative in order.iter().rev() {
        let added = place(&format!("{relative}{}", std::env::consts::EXE_SUFFIX));
        assert_eq!(find_helper(&keygen), Some(added));
    }
}

#[test]
#[trace("FR-005-AC-9", "FR-005-AC-10")]
fn a_tool_without_a_sibling_ssh_has_no_provider_answer() {
    let directory = tempfile::tempdir().unwrap();
    let keygen = directory.path().join("ssh-keygen");
    std::fs::write(&keygen, b"").unwrap();
    let tool = OpenSsh::new(&keygen).unwrap();
    assert_eq!(
        tool.provider_fact().unwrap(),
        (ProviderFact::Unanswered, None)
    );
    let error = CapabilityReason::ProviderUnanswered.refusal(KeyType::Ed25519Sk, tool.path());
    assert!(error.message.contains("complete OpenSSH installation"));
}

#[test]
#[trace("FR-005-AC-10")]
fn each_refusal_names_what_is_missing_and_the_selected_tool() {
    let keygen = Path::new("/selected/bin/ssh-keygen");
    for (reason, layer, capability) in [
        (
            CapabilityReason::KeyTypeRefused,
            ErrorLayer::Tool,
            "ed25519-sk",
        ),
        (
            CapabilityReason::KeyTypeUnanswered,
            ErrorLayer::Tool,
            "ed25519-sk",
        ),
        (
            CapabilityReason::ProviderExternalOnly,
            ErrorLayer::Provider,
            "fido_security_key_provider",
        ),
        (
            CapabilityReason::HelperBroken,
            ErrorLayer::Provider,
            "fido_security_key_provider",
        ),
        (
            CapabilityReason::HelperNotStarted,
            ErrorLayer::Provider,
            "fido_security_key_provider",
        ),
        (
            CapabilityReason::ProviderUnanswered,
            ErrorLayer::Provider,
            "fido_security_key_provider",
        ),
        (
            CapabilityReason::HelperNotFound,
            ErrorLayer::Provider,
            "fido_security_key_provider",
        ),
        (
            CapabilityReason::NativeLibraryAbsent,
            ErrorLayer::Provider,
            "fido_security_key_provider",
        ),
    ] {
        let error = reason.refusal(KeyType::Ed25519Sk, keygen);
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::Unavailable, layer),
            "{reason:?}"
        );
        assert_eq!(error.context["capability"], capability);
        assert_eq!(error.context["keygen"], "/selected/bin/ssh-keygen");
        assert!(error.message.contains("/selected/bin/ssh-keygen"));
        let named = if layer == ErrorLayer::Tool {
            "ed25519-sk"
        } else {
            "FIDO security key provider"
        };
        assert!(error.message.contains(named), "{}", error.message);
        // No path of another build is suggested.
        assert_eq!(error.message.matches('/').count(), 3, "{}", error.message);
    }
}

#[test]
#[trace("FR-005-AC-6", "FR-005-AC-7", "FR-005-AC-12")]
fn a_software_route_needs_no_provider_and_yields_a_signer_capability() {
    let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
    let capability = tool
        .signer_capability(KeyType::Ed25519, SignerMode::Software)
        .unwrap();
    assert_eq!(capability.keygen(), tool.path());
    assert_eq!(capability.mode(), SignerMode::Software);
    assert_eq!(capability.key_type(), KeyType::Ed25519);
    // No released OpenSSH recognizes ecdsa384-sk.
    let refused = tool
        .signer_capability(KeyType::Ecdsa384Sk, SignerMode::YubikeyTouch)
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );
    let recognized = tool.recognize(KeyType::Ed25519).unwrap();
    assert_eq!(recognized.key_type(), KeyType::Ed25519);
    assert!(tool.recognize(KeyType::Ecdsa384Sk).is_err());
}

#[cfg(target_os = "macos")]
#[test]
#[trace("FR-005-AC-9", "FR-005-AC-11", "FR-003-AC-13")]
fn apple_openssh_has_no_fido_provider_yet_still_recognizes_the_type() {
    let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
    let assessed = tool
        .assess(KeyType::Ed25519Sk, SignerMode::YubikeyTouch)
        .unwrap();
    assert_eq!(assessed.capability(), KeyCapability::NoFidoProvider);
    assert_eq!(
        assessed.reason(),
        Some(CapabilityReason::ProviderExternalOnly)
    );
    let refused = assessed.admit().unwrap_err();
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Unavailable, ErrorLayer::Provider)
    );
    // Verification asks only the tool about the type.
    tool.recognize(KeyType::Ed25519Sk).unwrap();
    // The native library serves the native route and no other.
    let native = tool
        .assess(KeyType::EcdsaSk, SignerMode::MacosNative)
        .unwrap();
    assert_eq!(native.capability(), KeyCapability::Available);
}

#[test]
#[trace("FR-005-AC-11", "FR-005-AC-9")]
fn the_native_route_is_refused_without_its_library_or_helper() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("bin")).unwrap();
    let keygen = directory.path().join("bin/ssh-keygen");
    std::fs::write(&keygen, b"").unwrap();
    let assessed = OpenSsh::new(&keygen)
        .unwrap()
        .assess(KeyType::EcdsaSk, SignerMode::MacosNative)
        .unwrap();
    let expected = if cfg!(target_os = "macos") {
        (
            KeyCapability::Undetermined,
            CapabilityReason::HelperNotFound,
        )
    } else {
        (
            KeyCapability::NoFidoProvider,
            CapabilityReason::NativeLibraryAbsent,
        )
    };
    assert_eq!(
        (assessed.capability(), assessed.reason()),
        (expected.0, Some(expected.1))
    );
}

#[test]
#[trace("FR-005-AC-12")]
fn only_the_capability_guard_can_build_a_signer_capability() {
    let source = include_str!("../src/capability.rs");
    let start = source.find("pub struct SignerCapability {").unwrap();
    let derives = &source[source[..start].rfind("#[derive(").unwrap()..start];
    for forbidden in ["Clone", "Copy", "Serialize", "Deserialize", "Default"] {
        assert!(!derives.contains(forbidden), "derives {forbidden}");
    }
    let body = &source[start..start + source[start..].find("\n}").unwrap()];
    assert_eq!(body.matches("pub ").count(), 1, "a field is public: {body}");
    let methods = &source[source.find("impl SignerCapability {").unwrap()..];
    let methods = &methods[..methods.find("\n}").unwrap()];
    assert!(!methods.contains("-> Self"), "a constructor was added");
}
