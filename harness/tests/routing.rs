// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Approval routing with a fake security key and a real `ssh`: a requesting
//! home that holds only a verifier policy, and the person's home on another
//! installation. Run only in the harness image (`make fido-harness`).
mod support;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use ix_signet::{
    acceptance::SystemClock,
    routing::{outbox::Outbox, Delivery, Exchange},
    statement::{Request, Response, SignatureEntry},
    workflow,
};
use ix_trace_rs::trace;
use serde_json::Value;
use signet_fido_harness::{
    image,
    scenario::{Failure, Operation, Scenario, Touch, SCENARIO_ENV, SCENARIO_FILE},
};
use support::{eventually, Finished, Installation, Terminal, PIN};

/// A fixture protecting a companion key that lives only in the container.
const PASSPHRASE: &str = "companion-fixture-passphrase";
const QUESTION: &str = "Type approve, deny or dismiss: ";
const CONTINUE: &str = "Type continue or dismiss: ";
/// The page whose `ssh` line this runs.
const PAGE: &str = include_str!("../../docs/approval-routing.md");

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn enrolled(mode: &str, companion: bool) -> Installation {
    let installation = Installation::new();
    let mut arguments = vec![
        "--plain",
        "enroll",
        "--mode",
        mode,
        "--principal",
        "operator",
    ];
    if companion {
        arguments.push("--companion");
    }
    let finished = Terminal::spawn(&installation.signet(&arguments)).converse(PASSPHRASE, PIN);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    installation
}
fn json(installation: &Installation, arguments: &[&str]) -> Value {
    let (code, value) = installation.signet_json(arguments);
    assert_eq!(code, Some(0), "{arguments:?}: {value}");
    value
}

/// The machine that asks. It holds the person's public enrollment and no key.
struct Asker(Installation);
impl Asker {
    fn of(signer: &Installation, mode: &str) -> Self {
        let asker = Installation::new();
        let public = signer.path("public.json");
        json(signer, &["trust", "export", "--output", text(&public)]);
        let policy = asker.path("home/approvers/key");
        let enrollment = signer.enrollment();
        let mut arguments = vec![
            "--policy",
            text(&policy),
            "trust",
            "import",
            "--file",
            text(&public),
            "--fingerprint",
            &enrollment.primary().public.fingerprint,
            "--mode",
            mode,
            "--class",
            "yubikey-fido2",
        ];
        if let Some(companion) = enrollment.keys().companion() {
            arguments.extend(["--companion-fingerprint", &companion.public.fingerprint]);
        }
        let preview = json(&asker, &arguments);
        arguments.extend(["--confirm", preview["digest"].as_str().unwrap()]);
        json(&asker, &arguments);
        assert!(!asker.path("home/policy").exists());
        Self(asker)
    }
    fn outbox(&self) -> Outbox<'static> {
        Outbox::new(&self.0.path("home"), &SystemClock)
    }
    fn listed(&self) -> Vec<Request> {
        self.outbox()
            .exchange(&Exchange::new(None))
            .unwrap()
            .requests()
            .to_vec()
    }
    fn deliver(&self, answer: Response) -> Delivery {
        self.outbox()
            .exchange(&Exchange::new(Some(answer)))
            .unwrap()
            .delivery()
            .unwrap()
    }
    fn ask(&self, lifetime: &str) -> (Child, Request) {
        let command = self.0.signet(&[
            "--json",
            "approval",
            "request",
            "--command",
            "cargo publish",
            "--working-directory",
            "/src",
            "--audience",
            "builder",
            "--lifetime",
            lifetime,
        ]);
        let child = Command::new(&command[0])
            .args(&command[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        eventually("the request to be listed", || !self.listed().is_empty());
        (child, self.listed().remove(0))
    }
    /// The endpoint without `ssh`.
    fn local(&self) -> Vec<String> {
        self.0.signet(&["--json", "approval", "exchange"])
    }
}
fn ended(child: Child) -> (i32, Value) {
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
    )
}
fn configure(signer: &Installation, link: &[String]) {
    let mut arguments = vec!["inbox", "source", "add", "--name", "builder"];
    arguments.extend(["--audience", "builder", "--"]);
    arguments.extend(link.iter().map(String::as_str));
    json(signer, &arguments);
}
/// One round of the review, answering its question with `word` and every
/// prompt of the keys after it.
fn review(signer: &Installation, question: &str, word: &str) -> Finished {
    let mut terminal = Terminal::spawn(&signer.signet(&["--plain", "inbox", "review", "--once"]));
    eventually("the question", || terminal.transcript().contains(question));
    terminal.send(format!("{word}\r").as_bytes());
    terminal.converse(PASSPHRASE, PIN)
}
fn signatures(signer: &Installation) -> usize {
    signer
        .journal()
        .iter()
        .filter(|call| call.operation == Operation::Sign && call.failure.is_none())
        .count()
}

#[test]
#[trace(
    "FR-027-AC-2",
    "FR-027-AC-6",
    "FR-028-AC-1",
    "FR-029-AC-1",
    "FR-029-AC-2"
)]
fn a_security_key_approves_and_denies_from_another_home() {
    for (mode, companion) in [
        ("yubikey-touch", false),
        ("yubikey-uv", false),
        ("yubikey-touch", true),
    ] {
        let signer = enrolled(mode, companion);
        let asker = Asker::of(&signer, mode);
        configure(&signer, &asker.local());
        for (word, code, outcome) in [("approve", 0, "approved"), ("deny", 10, "denied")] {
            let before = signatures(&signer);
            let (child, _) = asker.ask("120");
            let finished = review(&signer, QUESTION, word);
            assert_eq!(finished.exit, 0, "{}", finished.transcript);
            assert_eq!(finished.transcript.contains("Action: Deny"), word == "deny");
            let (exit, payload) = ended(child);
            assert_eq!((exit, &payload["outcome"]), (code, &outcome.into()));
            // One gesture for a denial too.
            assert_eq!(signatures(&signer), before + 1, "{mode}");
        }
    }
}

#[test]
#[trace("FR-027-AC-7", "FR-028-AC-1", "FR-029-AC-5")]
fn a_declined_touch_is_no_answer_until_the_person_continues() {
    let signer = enrolled("yubikey-touch", false);
    let asker = Asker::of(&signer, "yubikey-touch");
    configure(&signer, &asker.local());
    let declined = Scenario {
        touch: Touch::Declined,
        ..Scenario::default()
    };

    signer.script(&declined);
    let (child, request) = asker.ask("120");
    let finished = review(&signer, QUESTION, "deny");
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(asker.listed(), [request]);
    signer.script(&Scenario::default());
    let finished = review(&signer, CONTINUE, "continue");
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(ended(child).0, 10);

    signer.script(&declined);
    let (child, _) = asker.ask("15");
    let finished = review(&signer, QUESTION, "approve");
    assert_ne!(finished.exit, 0, "{}", finished.transcript);
    let (exit, payload) = ended(child);
    assert_eq!((exit, payload["reason"].as_str()), (11, Some("expired")));
}

/// The signature of `request` that the installation's key makes, whatever the
/// signing workflow would say about it.
fn raw_signature(signer: &Installation, request: &Request) -> String {
    let payload = signer.path("raw-payload");
    let signature = signer.path("raw-payload.sig");
    let _ = std::fs::remove_file(&signature);
    std::fs::write(&payload, request.signing_bytes().unwrap()).unwrap();
    let namespace = request.statement().fields().purpose.namespace();
    let handle = signer.enrollment().primary().handle.clone();
    let finished = Terminal::spawn(
        &[
            text(&signer.keygen()),
            "-Y",
            "sign",
            "-f",
            text(&handle),
            "-n",
            namespace,
            text(&payload),
        ]
        .map(String::from),
    )
    .answer(PIN);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    std::fs::read_to_string(signature).unwrap()
}

#[test]
#[trace("FR-028-AC-3")]
fn an_answer_without_a_flag_or_a_role_does_not_end_the_wait() {
    let signer = enrolled("yubikey-touch", true);
    let asker = Asker::of(&signer, "yubikey-touch");
    configure(&signer, &asker.local());
    let (child, request) = asker.ask("120");

    // The complete answer, kept from the link until the bad ones were judged.
    let id = signer.import(&request);
    let finished = Terminal::spawn(&signer.signet(&["--plain", "sign", "--session", &id]))
        .converse(PASSPHRASE, PIN);
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    let whole = workflow::response(&signer.open(&id)).unwrap();
    let [companion, primary] = whole.signatures() else {
        panic!("not a dual set");
    };

    signer.script(&Scenario {
        reported_flags: Some(0),
        ..Scenario::default()
    });
    let untouched = SignatureEntry {
        role: primary.role,
        signature: raw_signature(&signer, &request),
    };
    for (name, entries) in [
        ("no primary", vec![companion.clone()]),
        ("no companion", vec![primary.clone()]),
        ("no user presence", vec![companion.clone(), untouched]),
    ] {
        let bad = Response::new(request.clone(), entries).unwrap();
        assert_eq!(asker.deliver(bad), Delivery::Stored, "{name}");
        eventually(name, || asker.listed().contains(&request));
    }
    assert_eq!(asker.deliver(whole), Delivery::Stored);
    let (exit, payload) = ended(child);
    assert_eq!(exit, 0);
    assert_eq!(payload["last_refusal"]["code"], "presence");
}

/// `ssh` to this container's own account through an inetd-style `sshd`, which
/// needs no network. The daemon runs one forced command.
struct Remote {
    directory: tempfile::TempDir,
}
impl Remote {
    fn new(forced: &[String]) -> Self {
        let remote = Self {
            directory: tempfile::tempdir().unwrap(),
        };
        for key in ["host", "poll"] {
            let made = Command::new(image::KEYGEN)
                .args(["-q", "-t", "ed25519", "-N", "", "-C", key, "-f"])
                .arg(remote.path(key))
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(made.success());
        }
        let host = std::fs::read_to_string(remote.path("host.pub")).unwrap();
        std::fs::write(remote.path("known_hosts"), format!("builder {host}")).unwrap();
        let config = format!(
            "HostKey {}\nAuthorizedKeysFile {}\nStrictModes no\nPidFile none\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel ERROR\n",
            remote.path("host").display(),
            remote.path("authorized_keys").display()
        );
        std::fs::write(remote.path("sshd_config"), config).unwrap();
        remote.accept(forced, &[&remote.path("poll.pub")]);
        remote
    }
    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
    fn accept(&self, forced: &[String], keys: &[&Path]) {
        let lines: String = keys
            .iter()
            .map(|key| {
                format!(
                    "restrict,command=\"{}\" {}",
                    forced.join(" "),
                    std::fs::read_to_string(key).unwrap()
                )
            })
            .collect();
        std::fs::write(self.path("authorized_keys"), lines).unwrap();
    }
    /// What only this container needs: its server, its host key and the fake
    /// provider, which records any touch `ssh` would ask for.
    fn local(&self) -> Vec<String> {
        [
            format!(
                "ProxyCommand={} -i -f {}",
                image::SSHD,
                self.path("sshd_config").display()
            ),
            format!("UserKnownHostsFile={}", self.path("known_hosts").display()),
            "StrictHostKeyChecking=yes".into(),
            format!("SecurityKeyProvider={}", image::PROVIDER),
        ]
        .into_iter()
        .flat_map(|option| ["-o".into(), option])
        .collect()
    }
    /// The documented line with this container's names.
    fn documented(&self) -> Vec<String> {
        let line = PAGE
            .split_once("/usr/bin/ssh ")
            .and_then(|(_, rest)| rest.split_once("<user>@<host>"))
            .expect("the page documents one ssh line")
            .0;
        let options = line
            .replace("<poll key>", text(&self.path("poll")))
            .split_whitespace()
            .filter(|word| *word != "\\")
            .map(String::from)
            .collect::<Vec<_>>();
        assert!(options.len() > 10, "{options:?}");
        self.line(options)
    }
    fn line(&self, options: Vec<String>) -> Vec<String> {
        let mut command = vec![image::SSH.to_owned()];
        command.extend(options);
        command.extend(self.local());
        command
            .extend(["harness@builder", image::SIGNET, "approval", "exchange"].map(String::from));
        command
    }
}

#[test]
#[trace("FR-027-AC-2", "FR-027-AC-10")]
fn the_documented_ssh_line_carries_an_approval_and_asks_for_no_touch() {
    let signer = enrolled("yubikey-touch", false);
    let asker = Asker::of(&signer, "yubikey-touch");
    let forced = asker.local();
    let remote = Remote::new(&forced);
    configure(&signer, &remote.documented());
    let (child, _) = asker.ask("120");
    let before = signer.journal().len();
    let finished = review(&signer, QUESTION, "approve");
    assert_eq!(finished.exit, 0, "{}", finished.transcript);
    assert_eq!(ended(child).0, 0);
    // The approval's own signature is the only call.
    assert_eq!(signer.calls_since(before).len(), 1);

    // The person's security key at the default path, in the configuration and
    // in the agent of this account.
    let home = Path::new("/home/harness/.ssh");
    std::fs::create_dir_all(home).unwrap();
    let handle = signer.enrollment().primary().handle.clone();
    let key = home.join("id_ed25519_sk");
    let public = home.join("id_ed25519_sk.pub");
    std::fs::copy(&handle, &key).unwrap();
    std::fs::copy(handle.with_extension("pub"), &public).unwrap();
    let socket = remote.path("agent");
    std::fs::write(
        home.join("config"),
        format!(
            "IdentityFile {}\nIdentityAgent {}\n",
            key.display(),
            socket.display()
        ),
    )
    .unwrap();
    let sk = |program: &str| {
        let mut command = Command::new(program);
        command
            .env("SSH_SK_HELPER", image::SK_HELPER)
            .env("SSH_SK_PROVIDER", image::PROVIDER)
            .env(SCENARIO_ENV, signer.path(SCENARIO_FILE))
            .env("SSH_AUTH_SOCK", &socket)
            .stdin(Stdio::null());
        command
    };
    let mut agent = sk(image::SSH_AGENT)
        .args(["-D", "-P", image::PROVIDER, "-a"])
        .arg(&socket)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the agent", || socket.exists());
    let added = sk(image::SSH_ADD)
        .args(["-S", image::PROVIDER])
        .arg(&key)
        .status()
        .unwrap();
    assert!(added.success());

    let run = |line: &[String]| {
        let before = signer.journal().len();
        let document = remote.path("document");
        std::fs::write(&document, r#"{"version":1}"#).unwrap();
        let output = sk(&line[0])
            .args(&line[1..])
            .stdin(std::fs::File::open(&document).unwrap())
            .output()
            .unwrap();
        (output, signer.calls_since(before))
    };
    // The server accepts both keys: the poll key logs in without a touch.
    remote.accept(&forced, &[&public, &remote.path("poll.pub")]);
    let (output, calls) = run(&remote.documented());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(calls.is_empty(), "{calls:?}");
    // It accepts the security key alone: the line fails and asks for nothing.
    remote.accept(&forced, &[&public]);
    let (output, calls) = run(&remote.documented());
    assert!(!output.status.success());
    assert!(calls.is_empty(), "{calls:?}");
    // The same server does get a touch from a plain `ssh`.
    let (output, calls) = run(&remote.line(vec!["-T".into()]));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(calls
        .iter()
        .any(|call| call.operation == Operation::Sign && call.failure != Some(Failure::NoDevice)));

    let _ = agent.kill();
    agent.wait().unwrap();
}
