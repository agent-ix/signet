// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Characterize the stock provider for the proposed supplier qualification (RQ-272-6).
#![forbid(unsafe_code)]

#[path = "fixtures/askpass_protocol.rs"]
mod askpass_protocol;
mod support;

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

use askpass_protocol::{Prompt, Reply, OTHER_PASSPHRASE, PASSPHRASE, PIN, PROMPTS, REPLIES};
use signet_fido_harness::{
    authenticator::{USER_PRESENCE, USER_VERIFICATION},
    image,
    scenario::{self, Failure, Operation, Pin, Scenario, Touch},
};

const COMPANION: &str = "mldsa44-ed25519";
const FIDO: &str = "ed25519-sk";
const CONFIRM: &str = "Enter same passphrase again: ";
const AUTHENTICATOR_PIN: &str = "Enter PIN for authenticator: ";
const TOUCH: &str = "You may need to touch your authenticator to authorize key generation.";
const TOUCH_AGAIN: &str =
    "You may need to touch your authenticator again to authorize key generation.";

struct Scratch(tempfile::TempDir);

impl Scratch {
    fn new() -> Self {
        support::assert_contained();
        assert!(
            fs::File::open("/dev/tty").is_err(),
            "requires Docker without -t"
        );
        Self(tempfile::tempdir().unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn keygen(&self) -> Command {
        let mut command = Command::new("/usr/bin/timeout");
        command
            .args(["--kill-after=5s", "30s", image::KEYGEN])
            .env_clear()
            .env("HOME", self.0.path())
            .env("LC_ALL", "C")
            .current_dir(self.0.path())
            .stdin(Stdio::null());
        command
    }

    fn generate(&self, kind: &str, replies: &[Reply], extra: &[&str]) -> Output {
        fs::write(self.path(REPLIES), serde_json::to_vec(replies).unwrap()).unwrap();
        let output = self
            .keygen()
            .args(["-t", kind, "-f"])
            .arg(self.path("key"))
            .args(extra)
            .env("SSH_ASKPASS", env!("CARGO_BIN_EXE_ssh-askpass-fixture"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(scenario::SCENARIO_ENV, self.path(scenario::SCENARIO_FILE))
            .output()
            .unwrap();
        for stream in [&output.stdout, &output.stderr] {
            let stream = std::str::from_utf8(stream).unwrap();
            for secret in [PIN, PASSPHRASE, OTHER_PASSPHRASE] {
                assert!(!stream.contains(secret), "synthetic secret on child output");
            }
        }
        output
    }

    fn generate_fido(&self, touch: Touch, replies: &[Reply]) -> Output {
        Scenario {
            pin: Pin::Set(PIN.into()),
            touch,
            ..Scenario::default()
        }
        .write(self.0.path())
        .unwrap();
        self.generate(
            FIDO,
            replies,
            &["-w", image::PROVIDER, "-O", "verify-required"],
        )
    }

    fn assert_prompts(&self, expected: &[&str]) {
        let prompts: Vec<Prompt> =
            serde_json::from_slice(&fs::read(self.path(PROMPTS)).unwrap()).unwrap();
        let expected = expected
            .iter()
            .map(|text| Prompt {
                text: (*text).into(),
                hint: None,
            })
            .collect::<Vec<_>>();
        assert_eq!(prompts, expected);
    }

    fn passphrase_prompt(&self) -> String {
        format!(
            "Enter passphrase for \"{}\" (empty for no passphrase): ",
            self.path("key").display()
        )
    }

    fn public_from_private(&self, passphrase: &str) -> Output {
        self.keygen()
            .args(["-y", "-P", passphrase, "-f"])
            .arg(self.path("key"))
            .env("SSH_ASKPASS_REQUIRE", "never")
            .output()
            .unwrap()
    }

    fn assert_key_pair(&self, kind: &str, passphrase: &str) {
        let public = fs::read_to_string(self.path("key.pub")).unwrap();
        let output = self.public_from_private(passphrase);
        let derived = success_stdout(&output);
        assert_eq!(
            public.split_whitespace().take(2).collect::<Vec<_>>(),
            derived.split_whitespace().take(2).collect::<Vec<_>>()
        );
        assert_eq!(public.split_whitespace().next(), Some(kind));
    }

    fn assert_requires_passphrase(&self) {
        let output = self.public_from_private("");
        assert_eq!(
            output.status.code(),
            Some(255),
            "empty passphrase unexpectedly unlocked the fixture"
        );
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("incorrect passphrase supplied to decrypt private key"),
            "{output:?}"
        );
    }

    fn assert_fido_calls(&self, expected: &[(bool, Option<Failure>)]) {
        let calls = scenario::journal(self.0.path()).unwrap();
        assert_eq!(calls.len(), expected.len());
        for (call, &(pin_given, failure)) in calls.iter().zip(expected) {
            assert_eq!(call.operation, Operation::Enroll);
            assert_eq!(call.request_flags, USER_PRESENCE | USER_VERIFICATION);
            assert_eq!((call.pin_given, call.failure), (pin_given, failure));
        }
    }
}

fn success_stdout(output: &Output) -> &str {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    std::str::from_utf8(&output.stdout).unwrap()
}

#[test]
fn companion_and_fake_fido_key_generation_work_without_a_tty() {
    let companion = Scratch::new();
    let version = Command::new(image::SSH)
        .arg("-V")
        .env_clear()
        .output()
        .unwrap();
    assert!(version.status.success(), "{version:?}");
    assert!(
        version.stderr.starts_with(b"OpenSSH_10.6p2,"),
        "{version:?}"
    );
    let output = companion.generate(COMPANION, &[Reply::Passphrase, Reply::Passphrase], &[]);
    assert!(success_stdout(&output)
        .starts_with("Generating public/private mldsa44-ed25519 key pair.\n"));
    companion.assert_prompts(&[&companion.passphrase_prompt(), CONFIRM]);
    companion.assert_key_pair("ssh-mldsa44-ed25519", PASSPHRASE);
    companion.assert_requires_passphrase();

    let fido = Scratch::new();
    let output = fido.generate_fido(
        Touch::Granted,
        &[Reply::Pin, Reply::Passphrase, Reply::Passphrase],
    );
    let notices = success_stdout(&output)
        .lines()
        .filter(|line| line.contains("touch your authenticator"));
    assert_eq!(notices.collect::<Vec<_>>(), [TOUCH, TOUCH_AGAIN]);
    fido.assert_prompts(&[AUTHENTICATOR_PIN, &fido.passphrase_prompt(), CONFIRM]);
    fido.assert_fido_calls(&[(false, Some(Failure::PinMissing)), (true, None)]);
    fido.assert_key_pair("sk-ssh-ed25519@openssh.com", PASSPHRASE);
    fido.assert_requires_passphrase();
}

#[test]
fn mismatch_reissues_both_passphrase_prompts() {
    let scratch = Scratch::new();
    let output = scratch.generate(
        COMPANION,
        &[
            Reply::Passphrase,
            Reply::Mismatch,
            Reply::Passphrase,
            Reply::Passphrase,
        ],
        &[],
    );
    assert!(success_stdout(&output)
        .lines()
        .any(|line| line == "Passphrases do not match.  Try again."));
    let first = scratch.passphrase_prompt();
    scratch.assert_prompts(&[&first, CONFIRM, &first, CONFIRM]);
    scratch.assert_key_pair("ssh-mldsa44-ed25519", PASSPHRASE);
    scratch.assert_requires_passphrase();
}

#[test]
fn failed_askpass_can_still_write_an_unencrypted_key_pair() {
    let scratch = Scratch::new();
    let output = scratch.generate(COMPANION, &[Reply::Cancel, Reply::Cancel], &[]);
    assert!(success_stdout(&output).contains("Your identification has been saved"));
    scratch.assert_prompts(&[&scratch.passphrase_prompt(), CONFIRM]);
    scratch.assert_key_pair("ssh-mldsa44-ed25519", "");
}

#[test]
fn declined_fake_touch_appears_as_incorrect_pin_on_stderr() {
    let scratch = Scratch::new();
    let output = scratch.generate_fido(Touch::Declined, &[Reply::Pin, Reply::Pin]);
    assert_eq!(output.status.code(), Some(255), "{output:?}");
    assert_eq!(
        output.stderr,
        b"PIN incorrect\r\nPIN incorrect\r\nToo many incorrect PINs\r\n"
    );
    scratch.assert_prompts(&[AUTHENTICATOR_PIN, AUTHENTICATOR_PIN]);
    scratch.assert_fido_calls(&[
        (false, Some(Failure::PinMissing)),
        (true, Some(Failure::TouchDeclined)),
        (true, Some(Failure::TouchDeclined)),
    ]);
    assert!(!scratch.path("key").exists() && !scratch.path("key.pub").exists());
}
