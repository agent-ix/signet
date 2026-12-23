// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! A machine that asks and a person's device, in two homes that share no file.
//! The link between them is the real `signet approval exchange`.
#![allow(dead_code)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ix_signet::acceptance::SystemClock;
use ix_signet::identity::LocalPolicy;
use ix_signet::keys::SignerMode;
use ix_signet::openssh::AuthenticatorClass;
use ix_signet::routing::inbox::Inbox;
use ix_signet::routing::outbox::Outbox;
use ix_signet::routing::{Decision, Delivery, Exchange, ExchangeReply};
use ix_signet::statement::{Request, Response};
use ix_signet::workflow::{self, Expectation};
use serde_json::Value;

use crate::common::Fixture;

pub const SIGNET: &str = env!("CARGO_BIN_EXE_signet");
/// Text no status line may hold.
pub const COMMAND: &str = "marker-command --release";
pub const DIRECTORY: &str = "/marker/directory";

/// Exit code, stdout document and stderr text of one command.
pub struct Ended {
    pub code: i32,
    pub payload: Option<Value>,
    pub stderr: String,
}

pub struct Pair {
    pub device: Fixture,
    asker: tempfile::TempDir,
}
impl Pair {
    pub fn new() -> Self {
        let pair = Self {
            device: Fixture::new(),
            asker: tempfile::tempdir().unwrap(),
        };
        pair.approver("phone", &pair.device);
        pair
    }
    /// Import the signer of `device` as one approver of the asking machine.
    pub fn approver(&self, name: &str, device: &Fixture) {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("enrollment.json");
        workflow::export_trust(&device.policy, &file).unwrap();
        let expectation = Expectation {
            fingerprint: device.fingerprint(),
            mode: SignerMode::Software,
            declared_class: AuthenticatorClass::Software,
            companion_fingerprint: None,
        };
        let policy = LocalPolicy::new(&self.asker().join("approvers").join(name));
        let tool = &device.tool;
        let preview = workflow::preview_trust(&policy, tool, &file, &expectation).unwrap();
        workflow::import_trust(&policy, tool, &file, &expectation, &preview.digest).unwrap();
    }
    pub fn asker(&self) -> PathBuf {
        let home = self.asker.path().canonicalize().unwrap().join("home");
        ix_signet::session::private_dir(&home, ix_signet::ErrorLayer::Session).unwrap();
        home
    }
    pub fn device_home(&self) -> PathBuf {
        self.device.directory.path().canonicalize().unwrap()
    }
    pub fn outbox(&self) -> Outbox<'static> {
        Outbox::new(&self.asker(), &SystemClock)
    }
    pub fn inbox(&self) -> Inbox<'static> {
        Inbox::new(&self.device_home(), &self.device.root, &SystemClock)
    }
    /// The argument vector a person would configure, without `ssh`.
    pub fn link(&self) -> Vec<String> {
        let home = self.asker();
        [
            SIGNET,
            "--json",
            "--home",
            home.to_str().unwrap(),
            "approval",
            "exchange",
        ]
        .map(String::from)
        .to_vec()
    }
    /// One command on the asking machine.
    pub fn command(&self, arguments: &[&str]) -> Command {
        command_at(&self.asker(), arguments)
    }
    pub fn run(&self, arguments: &[&str]) -> Ended {
        ended(self.command(arguments).spawn().unwrap())
    }
    /// Start `approval request`, and wait until the link would list it.
    pub fn ask(&self, lifetime: &str) -> (Child, Request) {
        let known = self.listed();
        let child = self
            .command(&[
                "--json",
                "approval",
                "request",
                "--command",
                COMMAND,
                "--working-directory",
                DIRECTORY,
                "--audience",
                "builder",
                "--lifetime",
                lifetime,
            ])
            .spawn()
            .unwrap();
        let request = until("a listed request", || {
            self.listed().into_iter().find(|r| !known.contains(r))
        });
        (child, request)
    }
    pub fn listed(&self) -> Vec<Request> {
        self.exchange(None).requests().to_vec()
    }
    pub fn exchange(&self, answer: Option<Response>) -> ExchangeReply {
        self.outbox().exchange(&Exchange::new(answer)).unwrap()
    }
    pub fn deliver(&self, answer: Response) -> Delivery {
        self.exchange(Some(answer)).delivery().unwrap()
    }
    /// One document through the real endpoint.
    pub fn serve(&self, document: &[u8]) -> Ended {
        let mut child = self
            .command(&["--json", "approval", "exchange"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        // An oversized document is refused before it is read to its end.
        let _ = child.stdin.take().unwrap().write_all(document);
        ended(child)
    }
}
pub fn command_at(home: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new(SIGNET);
    command
        .arg("--home")
        .arg(home)
        .args(arguments)
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("SIGNET_HOME")
        .env_remove("SIGNET_KEYGEN")
        .env_remove("SIGNET_VERIFIER_POLICY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}
/// `device` signs `decision` about `request`, without an inbox.
pub fn answer(device: &Fixture, request: &Request, decision: Decision) -> Response {
    let mut session = workflow::import_request(
        &device.root,
        &device.tool,
        &device.policy,
        decision.request(request).unwrap(),
    )
    .unwrap();
    device.sign_session(&mut session).unwrap();
    workflow::response(&session).unwrap()
}
pub fn request_id(request: &Request) -> &str {
    &request.statement().fields().request_id
}
pub fn ended(child: Child) -> Ended {
    let output = child.wait_with_output().unwrap();
    Ended {
        code: output.status.code().expect("the command exits"),
        payload: (!output.stdout.is_empty())
            .then(|| serde_json::from_slice(&output.stdout).unwrap()),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}
/// Look every 20 ms for at most 20 seconds.
pub fn until<T>(what: &str, look: impl Fn() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(found) = look() {
            return found;
        }
        assert!(Instant::now() < deadline, "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
/// A source whose reply is the content of `path`.
pub fn file_link(path: &Path) -> Vec<String> {
    vec!["/bin/cat".into(), path.to_str().unwrap().into()]
}
