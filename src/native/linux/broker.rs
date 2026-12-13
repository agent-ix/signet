// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One systemd instance per connected client. The login user cannot read the
//! wrapped key. There is no bearer token or general-purpose signing operation.
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use dbus::{
    blocking::{stdintf::org_freedesktop_dbus::Properties, Connection},
    message::MatchRule,
};
use ix_trace_rs::implements;
use rustix::net::{RecvFlags, UCred};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{receive, send, Operation, Reply, STANDARD};
use crate::{keys::KeyType, native::wire, statement::Request};

const CALL: Duration = Duration::from_secs(3);
const SERVICE: &str = "net.reactivated.Fprint";
const DEVICE: &str = "net.reactivated.Fprint.Device";
type Checked<T> = Result<T, Box<dyn std::error::Error>>;
type Object = dbus::Path<'static>;

/// Handle a single authenticated connection on the systemd socket.
#[implements("FR-018-AC-8", "FR-018-AC-9")]
pub fn serve() -> io::Result<()> {
    let input = io::stdin();
    let peer = rustix::net::sockopt::socket_peercred(input.as_fd())?;
    let request = receive(input.lock())?;
    let result = handle(request, peer).unwrap_or(Reply::Failed);
    send(io::stdout().lock(), &result)
}

#[implements("FR-018-AC-8")]
fn account(bus: &Connection, peer: UCred) -> Checked<(Object, String)> {
    let login = "org.freedesktop.login1";
    let manager = bus.with_proxy(login, "/org/freedesktop/login1", CALL);
    let (path,): (Object,) = manager.method_call(
        "org.freedesktop.login1.Manager",
        "GetSessionByPID",
        (peer.pid.as_raw_nonzero().get() as u32,),
    )?;
    let session = bus.with_proxy(login, path.clone(), CALL);
    let iface = "org.freedesktop.login1.Session";
    let (uid, _): (u32, Object) = session.get(iface, "User")?;
    let name: String = session.get(iface, "Name")?;
    if name.is_empty()
        || uid != peer.uid.as_raw()
        || !session.get::<bool>(iface, "Active")?
        || session.get::<bool>(iface, "Remote")?
    {
        return Err("inactive or foreign session".into());
    }
    Ok((path, name))
}
#[implements("FR-018-AC-8")]
fn owner(bus: &Connection) -> Checked<String> {
    let (name,): (String,) = bus
        .with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", CALL)
        .method_call("org.freedesktop.DBus", "GetNameOwner", (SERVICE,))?;
    Ok(name)
}
#[implements("FR-018-AC-8")]
fn connected() -> bool {
    matches!(
        rustix::net::recv(
            io::stdin().as_fd(),
            &mut [0u8; 1],
            RecvFlags::PEEK | RecvFlags::DONTWAIT
        ),
        Err(rustix::io::Errno::AGAIN)
    )
}

#[implements("FR-018-AC-8")]
fn decision(status: &str, done: bool) -> Option<bool> {
    match (status, done) {
        ("verify-match", true) => Some(true),
        (
            "verify-retry-scan"
            | "verify-swipe-too-short"
            | "verify-finger-not-centered"
            | "verify-remove-and-retry"
            | "verify-too-fast",
            false,
        ) => None,
        _ => Some(false),
    }
}

#[implements("FR-018-AC-8")]
fn verify(bus: &Connection, name: &str, end: Instant) -> Checked<bool> {
    let manager = bus.with_proxy(SERVICE, "/net/reactivated/Fprint/Manager", CALL);
    let iface = "net.reactivated.Fprint.Manager";
    let (path,): (Object,) = manager.method_call(iface, "GetDefaultDevice", ())?;
    let unique = owner(bus)?;
    let device = bus.with_proxy(unique.clone(), path.clone(), CALL);
    let (): () = device.method_call(DEVICE, "Claim", (name,))?;
    // Disconnect also releases the claim on an early D-Bus error.
    let rule = MatchRule::new_signal(DEVICE, "VerifyStatus")
        .with_strict_sender(unique.clone())
        .with_path(path);
    let (tx, rx) = std::sync::mpsc::channel();
    bus.add_match(rule, move |(s, done): (String, bool), _, _| {
        if let Some(result) = decision(&s, done) {
            let _ = tx.send(result);
        }
        true
    })?;
    let (): () = device.method_call(DEVICE, "VerifyStart", ("any",))?;
    let mut matched = false;
    while Instant::now() < end && connected() {
        bus.process(Duration::from_millis(120))?;
        if let Ok(result) = rx.try_recv() {
            matched = result;
            break;
        }
    }
    let (): () = device.method_call(DEVICE, "VerifyStop", ())?;
    let (): () = device.method_call(DEVICE, "Release", ())?;
    Ok(matched && owner(bus)? == unique && Instant::now() < end && connected())
}

#[implements("FR-018-AC-9")]
fn checked_input(data: &[u8], principal: &str, point: &[u8]) -> Checked<Vec<u8>> {
    let req = Request::decode(data)?;
    let statement = req.statement();
    let fields = statement.fields();
    let [first, last] = fields.signers.as_slice() else {
        return Err("missing companion".into());
    };
    let fp = STANDARD_NO_PAD.encode(Sha256::digest(wire::public(point, false)?));
    if req.signing_bytes()? != data
        || principal != fields.principal
        || first.key_type != KeyType::COMPANION
        || last.key_type != KeyType::Ecdsa
        || last.fingerprint != format!("SHA256:{fp}")
        || !crate::acceptance::window_open(
            statement,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )
    {
        return Err("wrong request".into());
    }
    Ok(wire::input(data, fields.purpose.namespace())?)
}

#[implements("FR-018-AC-8", "FR-018-AC-9", "FR-018-AC-11")]
fn handle(request: Operation, peer: UCred) -> Checked<Reply> {
    let bus = Connection::new_system()?;
    let local = account(&bus, peer)?;
    let end = Instant::now() + Duration::from_secs(50);
    let id = match &request {
        Operation::Enroll { id, .. } | Operation::Sign { id, .. } => id,
    };
    let dir = PathBuf::from(format!(
        "/var/lib/signet-fingerprint/{}-{id}",
        peer.uid.as_raw()
    ));
    let authorize = || -> Checked<Option<Reply>> {
        let matched = connected()
            && verify(&bus, &local.1, end)?
            && account(&bus, peer)? == local
            && connected();
        Ok(if Instant::now() >= end {
            Some(Reply::TimedOut)
        } else if !matched {
            Some(Reply::Refused)
        } else {
            None
        })
    };
    match request {
        Operation::Enroll { principal, .. } => {
            if principal.is_empty() || principal.len() > 256 || dir.exists() {
                return Err("invalid enrollment".into());
            }
            if let Some(refusal) = authorize()? {
                return Ok(refusal);
            }
            fs::create_dir(&dir)?;
            let point = generate(&dir)?;
            fs::write(dir.join("principal"), principal)?;
            fs::write(dir.join("point"), &point)?;
            Ok(Reply::Point(point))
        }
        Operation::Sign { payload, .. } => {
            let data = STANDARD.decode(payload)?;
            let principal = fs::read_to_string(dir.join("principal"))?;
            let point = fs::read(dir.join("point"))?;
            let input = checked_input(&data, &principal, &point)?;
            if let Some(refusal) = authorize()? {
                return Ok(refusal);
            }
            if checked_input(&data, &principal, &point)? != input || !connected() {
                return Err("request changed or disconnected".into());
            }
            if Instant::now() >= end {
                return Ok(Reply::TimedOut);
            }
            Ok(Reply::Signature(sign_digest(&dir, &input)?))
        }
    }
}

#[implements("FR-018-AC-6", "FR-018-AC-9")]
fn generate(dir: &Path) -> Checked<Vec<u8>> {
    tpm(
        dir,
        &[
            "genpkey",
            "-provider",
            "tpm2",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "group:P-256",
            "-out",
            "key.priv",
        ],
        None,
    )?;
    if !fs::read(dir.join("key.priv"))?.starts_with(b"-----BEGIN TSS2 PRIVATE KEY-----") {
        return Err("wrong provider".into());
    }
    let der = tpm(
        dir,
        &[
            "pkey",
            "-provider",
            "tpm2",
            "-provider",
            "base",
            "-in",
            "key.priv",
            "-pubout",
            "-outform",
            "DER",
        ],
        None,
    )?;
    use p256::pkcs8::DecodePublicKey;
    let key = p256::ecdsa::VerifyingKey::from_public_key_der(&der)?;
    Ok(key.to_sec1_point(false).as_bytes().to_vec())
}

#[implements("FR-018-AC-9")]
fn sign_digest(dir: &Path, input: &[u8]) -> Checked<Vec<u8>> {
    if !fs::read(dir.join("key.priv"))?.starts_with(b"-----BEGIN TSS2 PRIVATE KEY-----") {
        return Err("invalid wrapped key".into());
    }
    // The base provider supplies the file loader. Prefer TPM operations for
    // the digest and EC signature. No software private key is loaded.
    tpm(
        dir,
        &[
            "dgst",
            "-provider",
            "tpm2",
            "-provider",
            "base",
            "-propquery",
            "?provider=tpm2",
            "-sha256",
            "-sign",
            "key.priv",
        ],
        Some(input),
    )
}

#[cfg(not(test))]
const TCTI: &str = "device:/dev/tpmrm0";
#[cfg(test)]
const TCTI: &str = "swtpm:host=127.0.0.1,port=2321";

#[implements("FR-018-AC-9")]
fn tpm(dir: &Path, args: &[&str], data: Option<&[u8]>) -> Checked<Vec<u8>> {
    let mut child = Command::new("/usr/bin/openssl")
        .env_clear()
        .env("TPM2OPENSSL_TCTI", TCTI)
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(data) = data {
        child
            .stdin
            .take()
            .ok_or("stdin unavailable")?
            .write_all(data)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err("TPM operation failed".into());
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;
    #[test]
    #[ignore = "requires the isolated Docker image with a software TPM"]
    #[trace("FR-018-AC-6", "FR-018-AC-9", "NFR-002-AC-2")]
    fn software_tpm_generates_and_signs_without_a_device() {
        use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
        struct Emulator(std::process::Child);
        impl Drop for Emulator {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let state = tempfile::tempdir().unwrap();
        let mut emulator = Emulator(
            Command::new("/usr/bin/swtpm")
                .current_dir(state.path())
                .args([
                    "socket",
                    "--tpm2",
                    "--tpmstate",
                    "dir=.",
                    "--server",
                    "type=tcp,port=2321,bindaddr=127.0.0.1",
                    "--ctrl",
                    "type=tcp,port=2322,bindaddr=127.0.0.1",
                    "--flags",
                    "not-need-init,startup-clear",
                ])
                .spawn()
                .unwrap(),
        );
        let started = Instant::now();
        while std::net::TcpStream::connect("127.0.0.1:2321").is_err() {
            assert!(
                emulator.0.try_wait().unwrap().is_none()
                    && started.elapsed() < Duration::from_secs(5)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let point = generate(state.path()).unwrap();
        let input = wire::input(b"reviewed request", "signet.ea-approval.v2").unwrap();
        let der = sign_digest(state.path(), &input).unwrap();
        let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let sig = Signature::from_der(&der).unwrap();
        key.verify(&input, &sig).unwrap();
        assert!(key.verify(b"changed", &sig).is_err());
        fs::write(state.path().join("key.priv"), b"other").unwrap();
        assert!(sign_digest(state.path(), &input).is_err());
    }

    #[test]
    #[trace("FR-018-AC-9", "FR-018-AC-13", "NFR-002-AC-2")]
    fn broker_signs_only_a_canonical_live_request_for_the_enrolled_key_and_owner() {
        use crate::keys::KeyRole;
        use crate::statement::{Profile, SignerKey, Statement, StatementFields};
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../spec/assurance/golden-vectors-v2.json"
        ))
        .unwrap();
        let mut fields: StatementFields =
            serde_json::from_value(vectors["statements"][0]["statement"].clone()).unwrap();
        let (_, point) = crate::native::tests::fixture();
        let fp = STANDARD_NO_PAD.encode(Sha256::digest(wire::public(&point, false).unwrap()));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        fields.issued_at = now - 5;
        fields.expires_at = Some(now + 60);
        fields.signers[0].key_type = KeyType::COMPANION;
        fields.signers[0].role = KeyRole::Companion;
        fields.signers.push(SignerKey {
            role: KeyRole::Primary,
            key_type: KeyType::Ecdsa,
            fingerprint: format!("SHA256:{fp}"),
        });
        let encode = |fields: &StatementFields| {
            Request::new(
                Statement::try_from(fields.clone()).unwrap(),
                Profile::FullV2,
            )
            .unwrap()
            .signing_bytes()
            .unwrap()
        };
        let mut bytes = encode(&fields);
        assert_eq!(
            checked_input(&bytes, "operator", &point).unwrap(),
            wire::input(&bytes, fields.purpose.namespace()).unwrap()
        );
        assert!(checked_input(&bytes, "someone", &point).is_err());
        bytes.push(b' ');
        assert!(checked_input(&bytes, "operator", &point).is_err());
        fields.expires_at = Some(now - 1);
        assert!(checked_input(&encode(&fields), "operator", &point).is_err());
        fields.expires_at = Some(now + 60);
        fields.signers.remove(0);
        assert!(checked_input(&encode(&fields), "operator", &point).is_err());
    }

    #[test]
    #[trace("FR-018-AC-8")]
    fn only_a_terminal_match_can_authorize() {
        for value in [
            "verify-match",
            "verify-no-match",
            "verify-retry-scan",
            "verify-disconnected",
            "unknown",
            "",
        ] {
            for done in [false, true] {
                assert_eq!(
                    decision(value, done) == Some(true),
                    done && value == "verify-match"
                );
            }
        }
    }
}
