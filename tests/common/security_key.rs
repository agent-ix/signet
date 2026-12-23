// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! A FIDO Ed25519 security key in software. It signs what OpenSSH verifies as
//! an `ed25519-sk` signature, with whatever presence flags a test asks for. It
//! shows nothing about hardware.
#![allow(dead_code)]
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk};
use jsonwebtoken::{Algorithm, EncodingKey};
use sha2::{Digest, Sha256, Sha512};

const TYPE: &str = "sk-ssh-ed25519@openssh.com";
const APPLICATION: &[u8] = b"ssh:";
/// User presence.
pub const TOUCHED: u8 = 0x01;
/// User presence and verification.
pub const VERIFIED: u8 = 0x05;

fn field(out: &mut Vec<u8>, data: &[u8]) {
    out.extend(u32::try_from(data.len()).unwrap().to_be_bytes());
    out.extend(data);
}

pub struct SecurityKey(EncodingKey);
impl SecurityKey {
    /// A key derived from one byte, so a test can have several.
    pub fn new(seed: u8) -> Self {
        // RFC 8410: a fixed prefix, then the 32-byte seed.
        let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
        der.extend([seed; 32]);
        Self(EncodingKey::from_ed_der(&der))
    }
    fn blob(&self) -> Vec<u8> {
        let key = Jwk::from_encoding_key(&self.0, Algorithm::EdDSA).unwrap();
        let AlgorithmParameters::OctetKeyPair(key) = key.algorithm else {
            panic!("an Ed25519 key is an octet key pair")
        };
        let mut blob = Vec::new();
        field(&mut blob, TYPE.as_bytes());
        field(&mut blob, &URL_SAFE_NO_PAD.decode(key.x).unwrap());
        field(&mut blob, APPLICATION);
        blob
    }
    /// The public key line without a comment.
    pub fn public_key(&self) -> String {
        format!("{TYPE} {}", STANDARD.encode(self.blob()))
    }
    /// One armored SSHSIG with these flags.
    pub fn sign(&self, namespace: &str, payload: &[u8], flags: u8) -> String {
        let head = |out: &mut Vec<u8>| {
            field(out, namespace.as_bytes());
            field(out, b"");
            field(out, b"sha512");
        };
        let mut message = b"SSHSIG".to_vec();
        head(&mut message);
        field(&mut message, &Sha512::digest(payload));

        let counter = 1_u32.to_be_bytes();
        let mut signed = Sha256::digest(APPLICATION).to_vec();
        signed.push(flags);
        signed.extend(counter);
        signed.extend(Sha256::digest(&message));
        let signature = jsonwebtoken::crypto::sign(&signed, &self.0, Algorithm::EdDSA).unwrap();
        let mut inner = Vec::new();
        field(&mut inner, TYPE.as_bytes());
        field(&mut inner, &URL_SAFE_NO_PAD.decode(signature).unwrap());
        inner.push(flags);
        inner.extend(counter);

        let mut outer = b"SSHSIG\0\0\0\x01".to_vec();
        field(&mut outer, &self.blob());
        head(&mut outer);
        field(&mut outer, &inner);
        let mut text = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for part in STANDARD.encode(outer).as_bytes().chunks(70) {
            text.push_str(std::str::from_utf8(part).unwrap());
            text.push('\n');
        }
        text.push_str("-----END SSH SIGNATURE-----\n");
        text
    }
}
