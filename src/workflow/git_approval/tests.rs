// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use super::*;
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::EnrolledKey;
use crate::keys::KeyType;
use crate::session::private_dir;
use ix_trace_rs::trace;

#[cfg(unix)]
#[path = "../../../tests/common/view.rs"]
mod view;

// The child uses a checked-in public fixture and an inert handle. It never
// confirms signing or probes for a connected device.
#[cfg(unix)]
#[test]
#[trace("FR-007-AC-19", "FR-007-AC-20")]
fn git_approval_terminal_cancel() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    const CHILD: &str = "ea268-pty-child";
    if !std::env::args().any(|arg| arg == CHILD) {
        for action in [None, Some(view::ESCAPE), Some(view::INTERRUPT)] {
            let mut terminal = view::ViewDriver::launch_fixture(
                &std::env::current_exe().unwrap(),
                home,
                &[
                    "--exact",
                    "workflow::git_approval::tests::git_approval_terminal_cancel",
                    "--nocapture",
                    "--skip",
                    CHILD,
                ],
            );
            terminal.see("Use this key set");
            if let Some(cancel) = action {
                terminal.send(view::ENTER);
                let screen = terminal.see("Signing-Gesture: device_touch");
                assert!(screen.contains("alice") && screen.contains("SHA256:"));
                assert!(screen.contains(r"Zo\u{eb}") && screen.contains(r"\\u{eb}"));
                terminal.send(cancel);
            } else {
                terminal.send(view::ESCAPE);
            }
            assert!(terminal.ended());
        }
        return;
    }
    let mut tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
    tool.granted
        .push((KeyType::Ed25519Sk, SignerMode::YubikeyTouch));
    let mut key = enrollment(home, false).0.primary().clone();
    std::fs::write(&key.handle, b"inert").unwrap();
    std::fs::write(
        &key.public_key,
        include_bytes!("../../../tests/fixtures/approval-ed25519-sk.pub"),
    )
    .unwrap();
    key.public.allowed_signers_line =
        crate::identity::signer_line("alice", &key.public_key).unwrap();
    key.public.fingerprint = tool.fingerprint(&key.public_key).unwrap();
    let receiver = PublicEnrollment::new("alice", vec![key.public.clone()]).unwrap();
    let signer = Enrollment::new("alice", vec![key]).unwrap();
    let local = LocalPolicy::new(&home.join("policy"));
    let verifier = LocalPolicy::new(&home.join("receiver"));
    for policy in [&local, &verifier] {
        private_dir(policy.directory(), ErrorLayer::Policy).unwrap();
    }
    local.intended_files(&signer, true).unwrap();
    verifier.trusted_files(&receiver, true).unwrap();
    let plan = Approval {
        home: home.into(),
        pinned: binding(home, &verifier).unwrap(),
        verifier,
        tool,
        payload: payload()
            .replace("A <", "Zoë <")
            .replace("live check", r"\u{eb}"),
    };
    plan.preflight().unwrap();
    assert!(crate::tui::git_approval::interact(plan).unwrap().is_none());
}

#[test]
#[trace("FR-007-AC-19")]
fn interrupted_child_releases_no_tag() {
    let interrupted = ChildOutcome::Signalled { signal: 2 }.refusal();
    assert!(child_failure(interrupted).unwrap().is_none());
    assert!(child_failure(ChildOutcome::TimedOut.refusal()).is_err());
}

fn payload() -> String {
    format!("object {}\ntype commit\ntag ea-check\ntagger A <a@example.org> 1234567890 +0000\n\nApprove change-assurance record R1\n\nApproved-Record-Id: R1\nApproved-Record-Digest: sha256:{}\nSigned-off-meaning: live check\nSigning-Gesture: device_touch\n","a".repeat(40),"b".repeat(64))
}

fn enrollment(root: &Path, dual: bool) -> (Enrollment, PublicEnrollment) {
    let key = |role, key_type: KeyType, mode, declared_class, letter: &str| {
        let blob = if role == KeyRole::Primary {
            "AAAA"
        } else {
            "BBBB"
        };
        EnrolledKey {
            public: PublicKey {
                role,
                mode,
                key_type,
                declared_class,
                fingerprint: format!("SHA256:{}", letter.repeat(43)),
                allowed_signers_line: crate::identity::canonical_line(
                    "alice",
                    key_type.public_names()[0],
                    blob,
                ),
            },
            handle: root.join(letter),
            public_key: root.join(format!("{letter}.pub")),
            passphrase_protected: true,
            native_identity: None,
        }
    };
    let mut keys = vec![];
    if dual {
        keys.push(key(
            KeyRole::Companion,
            KeyType::COMPANION,
            SignerMode::Software,
            AuthenticatorClass::Software,
            "E",
        ));
    }
    keys.push(key(
        KeyRole::Primary,
        KeyType::Ed25519Sk,
        SignerMode::YubikeyTouch,
        AuthenticatorClass::YubikeyFido2,
        "A",
    ));
    let public =
        PublicEnrollment::new("alice", keys.iter().map(|k| k.public.clone()).collect()).unwrap();
    (Enrollment::new("alice", keys).unwrap(), public)
}

#[test]
#[trace("FR-007-AC-19")]
fn receiver_must_be_independent_exact_and_unambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let (signer, receiver) = enrollment(home, true);
    let configured = |set: KeySet| {
        let local = set.policy(home, &home.join("policy"));
        private_dir(local.directory(), ErrorLayer::Policy).unwrap();
        let _guard = local.exclusive().unwrap();
        local.intended_files(&signer, true).unwrap();
        local
    };
    let first = KeySet::fresh();
    let local = configured(first);
    assert!(binding(home, &local).is_err());
    let trust = LocalPolicy::new(&home.join("verifier"));
    assert!(binding(home, &trust).is_err());
    let publish = |policy: &LocalPolicy, public: &PublicEnrollment| {
        private_dir(policy.directory(), ErrorLayer::Policy).unwrap();
        let _guard = policy.exclusive().unwrap();
        policy.trusted_files(public, true).unwrap();
    };
    let single = LocalPolicy::new(&home.join("missing-companion"));
    publish(&single, &enrollment(home, false).1);
    assert!(binding(home, &single).is_err());
    publish(&trust, &receiver);
    let selected = binding(home, &trust).unwrap();
    assert_eq!(selected.set, first);
    assert_eq!(selected.receiver, receiver);
    configured(KeySet::default());
    assert!(binding(home, &trust).is_err());
    assert!(!home.join("sessions").exists());
}

#[test]
#[trace("FR-007-AC-20")]
fn only_carrier_free_ea_touch_tags_are_admitted() {
    let tag = payload();
    assert!(valid_payload(&tag));
    assert!(valid_payload(
        &tag.replace("A <", "Zoë <").replace("live check", "確認")
    ));
    for bad in [
        tag.replace("device_touch", "agent_confirm"),
        tag.replace("Approved-Record-Id:", "Second-Signature:"),
        tag.replace("type commit", "type blob"),
        tag.replace("live check", "\x1b[2J"),
        format!("{tag}Second-Signature: AAAA\n"),
        tag.trim_end().to_owned(),
    ] {
        assert!(!valid_payload(&bad));
    }
}

#[test]
#[trace("FR-007-AC-19", "FR-007-AC-20")]
fn exact_tag_bytes_namespaces_and_cancel_at_either_step() {
    let dir = tempfile::tempdir().unwrap();
    let tag = payload();
    let armor = b"-----BEGIN SSH SIGNATURE-----\nAAAA\nBBBB\n-----END SSH SIGNATURE-----\n";
    for dual in [false, true] {
        let (_, receiver) = enrollment(dir.path(), dual);
        let expected = if dual {
            format!("{tag}Second-Signature: AAAABBBB\n")
        } else {
            tag.clone()
        };
        let mut seen = vec![];
        let object = assemble(
            &tag,
            &receiver,
            |key, text, namespace| -> Result<Verified> {
                seen.push(key.role);
                match key.role {
                    KeyRole::Companion => {
                        assert_eq!(text, tag);
                        assert_eq!(namespace, "engineering-assurance-second-signature");
                    }
                    KeyRole::Primary => {
                        assert_eq!(text, expected);
                        assert_eq!(namespace, "git");
                    }
                }
                Ok(Verified(armor.to_vec()))
            },
        )
        .unwrap();
        assert_eq!(object, [expected.as_bytes(), armor].concat());
        assert_eq!(seen.len(), if dual { 2 } else { 1 });
        for stop in 1..=seen.len() {
            let mut calls = 0;
            let result = assemble(&tag, &receiver, |_, _, _| {
                calls += 1;
                if calls == stop {
                    return Err(refusal("cancel"));
                }
                Ok(Verified(armor.to_vec()))
            });
            assert!(result.is_err());
            assert_eq!(calls, stop);
        }
    }
    assert!(append_carrier(&mut tag.clone(), b"not armor").is_err());
}
