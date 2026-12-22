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
        verifier: Some(verifier),
        tool,
        payload: payload()
            .replace("A <", "Zoë <")
            .replace("live check", r"\u{eb}"),
        require_user_verification: false,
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

pub(crate) fn payload() -> String {
    format!("object {}\ntype commit\ntag ea-check\ntagger A <a@example.org> 1234567890 +0000\n\nApprove change-assurance record R1\n\nApproved-Record-Id: R1\nApproved-Record-Digest: sha256:{}\nSigned-off-meaning: live check\nSigning-Gesture: device_touch\n","a".repeat(40),"b".repeat(64))
}

pub(crate) fn enrollment(root: &Path, dual: bool) -> (Enrollment, PublicEnrollment) {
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

#[test]
#[trace("FR-021-AC-3")]
fn git_purpose_routes_sign_four_ordered_steps_or_cancel() {
    use crate::statement::{digest, Profile, Purpose, Request};
    use crate::workflow::{statement_for, DEFAULT_LIFETIME_SECONDS};

    let dir = tempfile::tempdir().unwrap();
    let (_, receiver) = enrollment(dir.path(), true);
    let (_, single) = enrollment(dir.path(), false);
    assert!(crate::git_tag::check_enrollment(&receiver).is_ok());
    assert!(crate::git_tag::check_enrollment(&single).is_err());
    let base = format!("{}{}", payload(), crate::git_tag::MODE_LINE);
    let purposes = [
        Purpose::EaApproval {
            repository: "example/project".to_owned(),
            record_id: "R1".to_owned(),
        },
        Purpose::Release {
            tag: "refs/tags/ea-check".to_owned(),
            manifest_digest: digest(b"manifest"),
            subjects: ["release", "snapshot"]
                .into_iter()
                .map(|name| crate::statement::ArtifactSubject {
                    name: name.to_owned(),
                    digest: digest(name.as_bytes()),
                })
                .collect(),
        },
    ];
    let armor = b"-----BEGIN SSH SIGNATURE-----\nYWJj\n-----END SSH SIGNATURE-----\n";
    for purpose in purposes {
        let namespace = purpose.namespace();
        let request = Request::new(
            statement_for(
                &receiver,
                purpose,
                "example/project".to_owned(),
                digest(base.as_bytes()),
                &DEFAULT_LIFETIME_SECONDS.to_string(),
            )
            .unwrap(),
            Profile::FullV2,
        )
        .unwrap();
        let signing_bytes = request.signing_bytes().unwrap();
        let mut seen = Vec::new();
        let tag = assemble_purpose(
            &base,
            &receiver,
            &request,
            |key, text, namespace, digest| -> Result<Verified> {
                seen.push((
                    key.role,
                    text.to_owned(),
                    namespace.to_owned(),
                    digest.map(str::to_owned),
                ));
                Ok(Verified(armor.to_vec()))
            },
        )
        .unwrap();
        let [purpose_companion, purpose_primary, native_companion, native_primary] =
            seen.as_slice()
        else {
            panic!("expected two ordered dual-signature layers");
        };
        assert_eq!(purpose_companion.0, KeyRole::Companion);
        assert_eq!(purpose_primary.0, KeyRole::Primary);
        for step in [purpose_companion, purpose_primary] {
            assert_eq!(step.1.as_bytes(), signing_bytes);
            assert_eq!(step.2, namespace);
            assert_eq!(step.3, None);
        }
        assert_eq!(native_companion.0, KeyRole::Companion);
        assert_eq!(native_companion.2, "engineering-assurance-second-signature");
        assert_eq!(native_primary.0, KeyRole::Primary);
        assert_eq!(
            native_primary.1,
            format!("{}Second-Signature: YWJj\n", native_companion.1)
        );
        assert_eq!(native_primary.2, "git");
        let (recovered, response) =
            crate::git_tag::decode_payload(&tag, native_primary.1.len()).unwrap();
        assert_eq!(recovered, base);
        assert_eq!(response.request(), &request);
        assert_eq!(response.signatures()[0].signature.as_bytes(), armor);
        assert_eq!(response.signatures()[1].signature.as_bytes(), armor);
        let (_, proof_digest) = crate::git_tag::append_proof(&base, response).unwrap();
        assert_eq!(native_companion.3.as_deref(), Some(proof_digest.as_str()));
        assert_eq!(native_primary.3, native_companion.3);
        assert_eq!(tag, [native_primary.1.as_bytes(), armor].concat());

        for cancel_at in 1..=4 {
            let mut calls = 0;
            let result = assemble_purpose(&base, &receiver, &request, |_, _, _, _| {
                calls += 1;
                if calls == cancel_at {
                    return Err(Error::new(ErrorCode::Cancelled, ErrorLayer::Tool, "cancel"));
                }
                Ok(Verified(armor.to_vec()))
            });
            assert_eq!(result.unwrap_err().code, ErrorCode::Cancelled);
            assert_eq!(calls, cancel_at);
        }
    }
}

#[cfg(unix)]
#[test]
#[trace("FR-021-AC-3", "FR-021-AC-6")]
fn git_verify_tag_accepts_the_purpose_bridge_with_real_native_signatures() {
    use crate::statement::{digest, Profile, Purpose, Request};
    use crate::workflow::{statement_for, DEFAULT_LIFETIME_SECONDS};
    use std::io::Write;
    use std::process::{Command, Output, Stdio};

    fn run(command: &mut Command, input: &[u8]) -> Output {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn success(command: &mut Command, input: &[u8]) -> Vec<u8> {
        let output = run(command, input);
        assert!(
            output.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let git = || {
        let mut command = Command::new("git");
        command.current_dir(root);
        command
    };
    success(git().args(["init", "--quiet"]), b"");
    let tree = String::from_utf8(success(git().arg("mktree"), b"")).unwrap();
    let commit = format!(
        "tree {tree}author Fixture <fixture@example.org> 1 +0000\ncommitter Fixture <fixture@example.org> 1 +0000\n\nFixture tree\n",
    );
    let oid = String::from_utf8(success(
        git().args(["hash-object", "-w", "-t", "commit", "--stdin"]),
        commit.as_bytes(),
    ))
    .unwrap();
    let base = format!(
        "{}{}",
        payload().replacen(&"a".repeat(40), oid.trim_end(), 1),
        crate::git_tag::MODE_LINE,
    );

    // Ordinary software keys exercise Git and OpenSSH transport. Hardware
    // presence, enrolled post-quantum keys and purpose grading have separate fixtures.
    let generate = |name: &str| {
        let key = root.join(name);
        success(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key),
            b"",
        );
        key
    };
    let companion = generate("companion");
    let primary = generate("primary");
    let primary_signers = root.join("primary-signers");
    let companion_signers = root.join("companion-signers");
    for (name, signers) in [
        ("primary.pub", &primary_signers),
        ("companion.pub", &companion_signers),
    ] {
        let public = std::fs::read_to_string(root.join(name)).unwrap();
        std::fs::write(signers, format!("alice {public}")).unwrap();
    }

    let (_, receiver) = enrollment(root, true);
    let request = Request::new(
        statement_for(
            &receiver,
            Purpose::EaApproval {
                repository: "example/project".to_owned(),
                record_id: "R1".to_owned(),
            },
            "example/project".to_owned(),
            digest(base.as_bytes()),
            &DEFAULT_LIFETIME_SECONDS.to_string(),
        )
        .unwrap(),
        Profile::FullV2,
    )
    .unwrap();
    let mut split = 0;
    let mut native_companion = None;
    let tag = assemble_purpose(
        &base,
        &receiver,
        &request,
        |key, bytes, namespace, _| -> Result<Verified> {
            let handle = if key.role == KeyRole::Companion {
                &companion
            } else {
                &primary
            };
            let armor = success(
                Command::new("ssh-keygen")
                    .args(["-Y", "sign", "-n", namespace, "-f"])
                    .arg(handle),
                bytes.as_bytes(),
            );
            if namespace == "engineering-assurance-second-signature" {
                native_companion = Some((bytes.to_owned(), armor.clone()));
            }
            if namespace == "git" {
                split = bytes.len();
            }
            Ok(Verified(armor))
        },
    )
    .unwrap();

    let (covered, armor) = native_companion.unwrap();
    let signature = root.join("companion.sig");
    std::fs::write(&signature, armor).unwrap();
    success(
        Command::new("ssh-keygen")
            .args([
                "-Y",
                "verify",
                "-I",
                "alice",
                "-n",
                "engineering-assurance-second-signature",
                "-f",
            ])
            .arg(&companion_signers)
            .arg("-s")
            .arg(&signature),
        covered.as_bytes(),
    );
    let (recovered, proof) = crate::git_tag::decode_payload(&tag, split).unwrap();
    assert_eq!(recovered, base);
    assert_eq!(proof.request(), &request);

    let store = |object: &[u8]| {
        let oid = String::from_utf8(success(git().arg("mktag"), object)).unwrap();
        success(
            git().args(["update-ref", "refs/tags/ea-check", oid.trim_end()]),
            b"",
        );
    };
    let verify = || {
        let mut command = git();
        command
            .args(["-c", "gpg.format=ssh", "-c"])
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                primary_signers.display()
            ))
            .args(["verify-tag", "ea-check"]);
        run(&mut command, b"")
    };
    store(&tag);
    let verified = verify();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );

    let proof_value = base.len() + "Signet-Purpose-Proof: ".len();
    let mut tampered = tag;
    tampered[proof_value] = if tampered[proof_value] == b'A' {
        b'B'
    } else {
        b'A'
    };
    store(&tampered);
    assert!(!verify().status.success());
}
