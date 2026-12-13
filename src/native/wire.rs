// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The two narrow native SSHSIG encodings. OpenSSH remains the final verifier.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ix_trace_rs::implements;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use super::{invalid, Result};

pub(super) const RP: &str = "signet.localhost";
const ORIGIN: &str = "https://signet.localhost";
const PLAIN: &[u8] = b"ecdsa-sha2-nistp256";
const SK: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";
const WEB: &[u8] = b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const END: &str = "-----END SSH SIGNATURE-----\n";

fn field(dst: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let n = u32::try_from(data.len()).map_err(|_| invalid())?;
    dst.extend(n.to_be_bytes());
    dst.extend(data);
    Ok(())
}
fn take<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (n, tail) = input.split_first_chunk::<4>().ok_or_else(invalid)?;
    *input = tail;
    input
        .split_off(..u32::from_be_bytes(*n) as usize)
        .ok_or_else(invalid)
}

#[implements("FR-018-AC-6")]
pub(super) fn public(point: &[u8], hello: bool) -> Result<Vec<u8>> {
    if point.len() != 65
        || point.first() != Some(&4)
        || VerifyingKey::from_sec1_bytes(point).is_err()
    {
        return Err(invalid());
    }
    let mut blob = Vec::new();
    field(&mut blob, if hello { SK } else { PLAIN })?;
    field(&mut blob, b"nistp256")?;
    field(&mut blob, point)?;
    if hello {
        field(&mut blob, RP.as_bytes())?;
    }
    Ok(blob)
}
#[implements("FR-018-AC-6")]
pub(super) fn line(point: &[u8], hello: bool) -> Result<Vec<u8>> {
    let blob = public(point, hello)?;
    let name = std::str::from_utf8(take(&mut blob.as_slice())?).map_err(|_| invalid())?;
    Ok(format!("{name} {}\n", STANDARD.encode(&blob)).into_bytes())
}

#[implements("FR-018-AC-7", "FR-018-AC-10")]
pub(super) fn input(payload: &[u8], namespace: &str) -> Result<Vec<u8>> {
    let mut data = b"SSHSIG".to_vec();
    header(&mut data, namespace)?;
    field(&mut data, &Sha512::digest(payload))?;
    Ok(data)
}

fn header(data: &mut Vec<u8>, namespace: &str) -> Result<()> {
    field(data, namespace.as_bytes())?;
    field(data, b"")?;
    field(data, b"sha512")
}

#[implements("FR-018-AC-10")]
pub(super) fn client(action: &str, challenge: &[u8]) -> Vec<u8> {
    format!(r#"{{"type":"webauthn.{action}","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#, URL_SAFE_NO_PAD.encode(challenge)).into_bytes()
}

fn mpint(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let start = bytes.iter().position(|b| *b != 0).ok_or_else(invalid)?;
    let mut value = Vec::with_capacity(33);
    if bytes[start] >= 128 {
        value.push(0);
    }
    value.extend(&bytes[start..]);
    field(buf, &value)
}

/// Verify the returned DER signature before constructing the SSHSIG. Only
/// assertions without extensions or backup eligibility are admitted.
#[implements("FR-018-AC-9", "FR-018-AC-10", "FR-018-AC-13")]
pub(super) fn signature(
    point: &[u8],
    payload: &[u8],
    namespace: &str,
    der: &[u8],
    auth: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let data = input(payload, namespace)?;
    let key = VerifyingKey::from_sec1_bytes(point).map_err(|_| invalid())?;
    let sig = Signature::from_der(der).map_err(|_| invalid())?;
    let mut pair = Vec::new();
    let (r, s) = sig.split_bytes();
    mpint(&mut pair, &r)?;
    mpint(&mut pair, &s)?;
    let mut inner = Vec::new();
    field(&mut inner, if auth.is_some() { WEB } else { PLAIN })?;
    field(&mut inner, &pair)?;
    if let Some(auth) = auth {
        if auth.len() != 37 || auth[..32] != Sha256::digest(RP)[..] || auth[32] != 5 {
            return Err(invalid());
        }
        let json = client("get", &data);
        let mut signed = auth.to_vec();
        signed.extend(Sha256::digest(&json));
        key.verify(&signed, &sig).map_err(|_| invalid())?;
        inner.extend(&auth[32..]);
        field(&mut inner, ORIGIN.as_bytes())?;
        field(&mut inner, &json)?;
        field(&mut inner, b"")?;
    } else {
        key.verify(&data, &sig).map_err(|_| invalid())?;
    }
    let mut outer = b"SSHSIG\0\0\0\x01".to_vec();
    field(&mut outer, &public(point, auth.is_some())?)?;
    header(&mut outer, namespace)?;
    field(&mut outer, &inner)?;
    let mut result = BEGIN.as_bytes().to_vec();
    for part in STANDARD.encode(outer).as_bytes().chunks(70) {
        result.extend(part);
        result.push(b'\n');
    }
    result.extend(END.as_bytes());
    Ok(result)
}

/// OpenSSH verifies the cryptography. Additionally pin the RP, expected
/// WebAuthn wrapper and flags, even for a correctly signed foreign assertion.
#[implements("FR-018-AC-10", "FR-018-AC-12")]
pub(super) fn check_hello(payload: &[u8], namespace: &str, signature: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(signature).map_err(|_| invalid())?;
    let encoded = text
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .ok_or_else(invalid)?;
    let bytes = STANDARD
        .decode(encoded.replace('\n', ""))
        .map_err(|_| invalid())?;
    let mut outer = bytes
        .strip_prefix(b"SSHSIG\0\0\0\x01")
        .ok_or_else(invalid)?;
    let mut pk = take(&mut outer)?;
    if take(&mut pk)? != SK
        || take(&mut pk)? != b"nistp256"
        || take(&mut pk)?.len() != 65
        || take(&mut pk)? != RP.as_bytes()
        || !pk.is_empty()
        || take(&mut outer)? != namespace.as_bytes()
        || !take(&mut outer)?.is_empty()
        || take(&mut outer)? != b"sha512"
    {
        return Err(invalid());
    }
    let mut sig = take(&mut outer)?;
    if !outer.is_empty()
        || take(&mut sig)? != WEB
        || take(&mut sig)?.is_empty()
        || sig.split_off(..5).is_none_or(|h| h[0] != 5)
        || take(&mut sig)? != ORIGIN.as_bytes()
        || take(&mut sig)? != client("get", &input(payload, namespace)?)
        || !take(&mut sig)?.is_empty()
        || !sig.is_empty()
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(any(windows, test))]
#[implements("FR-018-AC-6", "FR-018-AC-10")]
pub(super) fn registration(auth: &[u8], id: &[u8]) -> Result<Vec<u8>> {
    use ciborium::Value;
    if auth.len() < 55
        || auth[..32] != Sha256::digest(RP)[..]
        || auth[32] != 0x45
        || id.is_empty()
        || id.len() > 1024
        || usize::from(u16::from_be_bytes([auth[53], auth[54]])) != id.len()
    {
        return Err(invalid());
    }
    let mut rest = &auth[55..];
    if rest.split_off(..id.len()) != Some(id) {
        return Err(invalid());
    }
    let Value::Map(entries) =
        ciborium::de::from_reader_with_recursion_limit(&mut rest, 4).map_err(|_| invalid())?
    else {
        return Err(invalid());
    };
    if !rest.is_empty() || entries.len() != 5 {
        return Err(invalid());
    }
    let get = |n: i32| {
        entries
            .iter()
            .find(|(k, _)| *k == Value::Integer(n.into()))
            .map(|(_, v)| v)
            .ok_or_else(invalid)
    };
    for (n, value) in [(1, 2), (3, -7), (-1, 1)] {
        if get(n)? != &Value::Integer(value.into()) {
            return Err(invalid());
        }
    }
    let mut point = vec![4];
    for n in [-2, -3] {
        let v = get(n)?
            .as_bytes()
            .filter(|v| v.len() == 32)
            .ok_or_else(invalid)?;
        point.extend(v);
    }
    public(&point, true)?;
    Ok(point)
}
