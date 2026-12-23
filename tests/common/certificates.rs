// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! A certificate authority made of software keys and plain `ssh-keygen` calls,
//! and the directory of a receiver that trusts it. It issues whatever a test
//! asks for, malformed certificates included.
#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ix_signet::openssh::OpenSsh;
use ix_signet::statement::digest;
use ix_signet::{session, ErrorLayer};
use serde_json::{json, Value};

pub const ISSUER: &str = "https://login.example/realms/signet";
pub const PERSON: &str = "0b9d6a52-6a8e-4d6e-9d0d-000000000001";
const KEYGEN: &str = "/usr/bin/ssh-keygen";

fn run(command: &mut Command) {
    let output = command.stdin(Stdio::null()).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
/// Generate an unencrypted software key and return its line without a comment.
pub fn generate(handle: &Path, kind: &str) -> String {
    run(Command::new(KEYGEN)
        .args(["-q", "-t", kind, "-N", "", "-C", "", "-f"])
        .arg(handle));
    line(&handle.with_extension("pub"))
}
/// The type and key of a public key or certificate file.
pub fn line(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    text.split_ascii_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// How one certificate is made. The defaults are what `signet-ca` writes.
#[derive(Clone)]
pub struct Certificate {
    pub serial: u64,
    pub key_id: Option<String>,
    pub principals: Option<String>,
    pub valid: Option<(u64, u64)>,
    pub host: bool,
    pub extensions: Vec<(String, String)>,
    pub options: Vec<String>,
}
impl Certificate {
    /// A software primary of [`PERSON`], valid for one day around 150.
    pub fn software(serial: u64) -> Self {
        let extensions = [
            ("account-kind", "human"),
            ("class", "software"),
            ("device", "laptop-1"),
            ("issuer", ISSUER),
            ("mode", "software"),
            ("role", "primary"),
            ("subject", PERSON),
        ];
        Self {
            serial,
            key_id: None,
            principals: Some("operator".into()),
            valid: Some((100, 86_500)),
            host: false,
            extensions: extensions
                .iter()
                .map(|(name, value)| (format!("signet-{name}@agent-ix.dev"), (*value).to_owned()))
                .collect(),
            options: Vec::new(),
        }
    }
    pub fn with(mut self, name: &str, value: &str) -> Self {
        let name = format!("signet-{name}@agent-ix.dev");
        let entry = self
            .extensions
            .iter_mut()
            .find(|(known, _)| *known == name)
            .unwrap();
        entry.1 = value.to_owned();
        self
    }
    pub fn valid(mut self, from: u64, until: u64) -> Self {
        self.valid = Some((from, until));
        self
    }
}

/// The authority key and the receiver's authority directory.
pub struct Authority {
    pub key: PathBuf,
    pub public_key: String,
    pub fingerprint: String,
    pub directory: PathBuf,
    base: PathBuf,
}
impl Authority {
    /// An authority below `base` whose receiver holds a policy for one person
    /// and an empty list, number 1, current until `next_update`.
    pub fn new(base: &Path, tool: &OpenSsh, next_update: u64) -> Self {
        let key = base.join("authority-key");
        let public_key = generate(&key, "ed25519");
        let fingerprint = tool.fingerprint(&key.with_extension("pub")).unwrap();
        let directory = base.join("authority");
        session::private_dir(&directory, ErrorLayer::Policy).unwrap();
        let authority = Self {
            key,
            public_key,
            fingerprint,
            directory,
            base: base.to_owned(),
        };
        authority.write("organisation.json", &authority.policy());
        authority.write(
            "revocations-main.json",
            &authority.list(1, 0, next_update, ""),
        );
        authority
    }
    /// The receiver's policy: one person with a software key for every purpose
    /// that a test signs.
    pub fn policy(&self) -> Value {
        json!({
            "version": 1,
            "organisation": "example",
            "revision": 1,
            "providers": [],
            "authorities": [{
                "name": "main",
                "issuer": ISSUER,
                "public_key": self.public_key,
                "maximum_life_seconds": 2_592_000,
            }],
            "subjects": [{
                "issuer": ISSUER,
                "subject": PERSON,
                "principal": "operator",
                "account_kind": "human",
                "classified_by": "staff register",
                "purposes": ["cli_approval", "release"],
                "keys": [
                    {"role": "primary", "mode": "software", "declared_class": "software"},
                ],
            }],
        })
    }
    /// Write or replace a private file of the authority directory.
    pub fn write(&self, name: &str, document: &Value) {
        session::atomic_write(
            &self.directory.join(name),
            &serde_json::to_vec(document).unwrap(),
            ErrorLayer::Policy,
        )
        .unwrap();
    }
    /// Certify a public key file.
    pub fn certify(&self, public_key: &Path, how: &Certificate) -> String {
        let work = tempfile::tempdir_in(&self.base).unwrap();
        let copy = work.path().join("key.pub");
        std::fs::copy(public_key, &copy).unwrap();
        let key_id = how
            .key_id
            .clone()
            .unwrap_or_else(|| format!("signet-ca/{}", how.serial));
        let mut command = Command::new(KEYGEN);
        command.args(["-q", "-s"]).arg(&self.key).args([
            "-I",
            &key_id,
            "-z",
            &how.serial.to_string(),
            "-O",
            "clear",
        ]);
        if let Some(principals) = &how.principals {
            command.args(["-n", principals]);
        }
        if let Some((from, until)) = how.valid {
            command.arg("-V").arg(format!("0x{from:x}:0x{until:x}"));
        }
        if how.host {
            command.arg("-h");
        }
        for (name, value) in &how.extensions {
            command.arg("-O").arg(format!("extension:{name}={value}"));
        }
        for option in &how.options {
            command.args(["-O", option]);
        }
        run(command.arg(&copy));
        line(&work.path().join("key-cert.pub"))
    }
    /// A signed revocation list with the given `ssh-keygen` specification.
    pub fn list(&self, number: u64, issued_at: u64, next_update: u64, revoked: &str) -> Value {
        let work = tempfile::tempdir_in(&self.base).unwrap();
        let (specification, krl) = (work.path().join("spec"), work.path().join("krl"));
        std::fs::write(&specification, revoked).unwrap();
        run(Command::new(KEYGEN)
            .args(["-q", "-k", "-f"])
            .arg(&krl)
            .arg("-s")
            .arg(self.key.with_extension("pub"))
            .args(["-z", &number.to_string()])
            .arg(&specification));
        let krl = std::fs::read(krl).unwrap();
        let mut list = json!({
            "version": 1,
            "ca": self.fingerprint,
            "number": number,
            "issued_at": issued_at,
            "next_update": next_update,
            "krl_digest": digest(&krl),
        });
        // Sorted keys, ASCII text and integers: these bytes are canonical.
        let signature = sign(
            &self.key,
            "signet.ca-revocations.v1",
            &serde_json::to_vec(&list).unwrap(),
        );
        list["krl"] = json!(STANDARD.encode(&krl));
        list["signature"] = json!(signature);
        list
    }
}
/// One detached signature by an unencrypted key.
pub fn sign(key: &Path, namespace: &str, payload: &[u8]) -> String {
    let work = tempfile::tempdir().unwrap();
    let message = work.path().join("message");
    std::fs::write(&message, payload).unwrap();
    run(Command::new(KEYGEN)
        .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
        .arg(key)
        .arg(&message));
    std::fs::read_to_string(work.path().join("message.sig")).unwrap()
}
