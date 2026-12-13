// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use super::*;
use ix_trace_rs::trace;
use p256::ecdsa::SigningKey;
#[cfg(unix)]
use p256::ecdsa::{signature::Signer, Signature};
use sha2::{Digest, Sha256};

#[test]
#[trace("FR-018-AC-11")]
fn interruption_and_timeout_preserve_the_cause_and_uncertain_completion() {
    let active = Duration::from_secs(1);
    for (stop, wait, code) in [
        (true, active, ErrorCode::Interrupted),
        (true, Duration::ZERO, ErrorCode::Interrupted),
        (false, Duration::ZERO, ErrorCode::Timeout),
    ] {
        let before: Result<()> = dispatch(
            || remaining(stop, wait),
            |_| panic!("a stopped operation must not reach the provider"),
        );
        assert_eq!(outcome(&before), ChildOutcome::Lost);
        assert_eq!(before.unwrap_err().code, code);

        for reply in [
            Ok(()),
            Err(Error::new(
                ErrorCode::Cancelled,
                ErrorLayer::Provider,
                "cancelled",
            )),
        ] {
            let mut first = true;
            let after = dispatch(
                || {
                    if std::mem::take(&mut first) {
                        Ok(active)
                    } else {
                        remaining(stop, wait)
                    }
                },
                |_| reply,
            );
            assert_eq!(outcome(&after), ChildOutcome::Lost);
            assert_eq!(after.unwrap_err().code, code);
        }
    }
    let refused: Result<()> = dispatch(|| remaining(false, active), |_| Err(invalid()));
    assert_eq!(refused.unwrap_err().code, ErrorCode::Identity);
}

pub(super) fn fixture() -> (SigningKey, Vec<u8>) {
    let key = SigningKey::from_slice(&[11; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    (key, point)
}

#[test]
#[trace("FR-018-AC-6", "FR-018-AC-10")]
fn hello_registration_requires_rp_credential_uv_and_es256() {
    let (_, point) = fixture();
    let mut auth = Sha256::digest(wire::RP).to_vec();
    auth.push(0x45);
    auth.extend([0; 20]);
    auth.extend([0, 2, 1, 2, 0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
    auth.extend(&point[1..33]);
    auth.extend([0x22, 0x58, 32]);
    auth.extend(&point[33..]);
    assert_eq!(wire::registration(&auth, &[1, 2]).unwrap(), point);
    for i in 0..auth.len() {
        assert!(wire::registration(&auth[..i], &[1, 2]).is_err());
    }
    for i in [0, 32, 54, 55, 61, 63] {
        let mut changed = auth.clone();
        changed[i] ^= 4;
        assert!(wire::registration(&changed, &[1, 2]).is_err(), "{i}");
    }
}

#[cfg(unix)]
#[test]
#[trace(
    "FR-018-AC-9",
    "FR-018-AC-10",
    "FR-018-AC-12",
    "FR-018-AC-13",
    "NFR-002-AC-2"
)]
fn native_signatures_verify_in_stock_openssh_and_reject_substitution() {
    use crate::openssh::OpenSsh;
    let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
    let (key, point) = fixture();
    let data = b"exact reviewed bytes";
    let ns = "signet.ea-approval.v2";
    let input = wire::input(data, ns).unwrap();
    for hello in [false, true] {
        let mut auth = Sha256::digest(wire::RP).to_vec();
        auth.extend([5, 0, 0, 0, 1]);
        let mut signed = auth.clone();
        signed.extend(Sha256::digest(wire::client("get", &input)));
        let der: Signature = key.sign(if hello { &signed } else { &input });
        let der = der.to_der();
        let sign = |bytes: &[u8], flags: &[u8]| {
            wire::signature(&point, bytes, ns, der.as_bytes(), hello.then_some(flags))
        };
        let ssh = sign(data, &auth).unwrap();
        let line = wire::line(&point, hello).unwrap();
        let allowed = [b"alice ".as_slice(), &line].concat();
        let verify = |bytes: &[u8], name: &str| {
            tool.observe_raw(bytes, &ssh, name, "alice", &allowed)
                .unwrap()
        };
        let result = verify(data, ns);
        assert!(
            result.signature_valid && result.principal_trusted,
            "{result:?}"
        );
        assert_eq!(result.flags.raw, hello.then_some(5));
        assert!(!verify(b"changed", ns).signature_valid);
        assert!(!verify(data, "other").principal_trusted);
        assert!(sign(b"changed", &auth).is_err());
        if hello {
            wire::check_hello(data, ns, &ssh).unwrap();
            assert!(wire::check_hello(b"changed", ns, &ssh).is_err());
            for end in 0..ssh.len() {
                assert!(wire::check_hello(data, ns, &ssh[..end]).is_err());
            }
            for flags in [0, 1, 4, 13, 0x85] {
                auth[32] = flags;
                assert!(sign(data, &auth).is_err());
            }
        } else {
            assert!(wire::check_hello(data, ns, &ssh).is_err());
        }
    }
}

#[cfg(all(target_os = "linux", feature = "cli"))]
pub(super) fn assertion(
    key: &Reference,
    data: &[u8],
    namespace: &str,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let (secret, point) = fixture();
    if key.point != point || key.credential != [42; 16] {
        return Err(invalid());
    }
    let input = wire::input(data, namespace)?;
    let (signed, auth) = if key.mode == SignerMode::WindowsHello {
        let mut auth = Sha256::digest(wire::RP).to_vec();
        auth.extend([5, 0, 0, 0, 1]);
        let mut signed = auth.clone();
        signed.extend(Sha256::digest(wire::client("get", &input)));
        (signed, Some(auth))
    } else {
        (input, None)
    };
    let sig: Signature = secret.sign(&signed);
    Ok((sig.to_der().as_bytes().to_vec(), auth))
}
