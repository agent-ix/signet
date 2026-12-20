// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

#![allow(unsafe_code)]

use std::cell::Cell;
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::ptr::{self, NonNull};

use base64::prelude::*;
use ix_trace_rs::implements;
use sha2::{Digest, Sha256};

use super::protocol::{put_string, string, Channel, Kind, MAX_CANDIDATE, MAX_PUBLIC};
use super::{failed, Request, Secret};
use crate::keys::{KeyChoice, KeyType, SignerMode};
use crate::Result;

const ROUNDS: c_int = 32;
const BEGIN: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----\n";
const END: &[u8] = b"-----END OPENSSH PRIVATE KEY-----\n";
const MAGIC: &[u8] = b"openssh-key-v1\0";

const FIDO_ERR_PIN_INVALID: c_int = 0x31;
const FIDO_ERR_PIN_REQUIRED: c_int = 0x36;

#[derive(Clone, Copy)]
enum MakeCredential {
    None,
    Once(c_int),
    Ambiguous,
}

thread_local! {
    static MAKE_CREDENTIAL: Cell<MakeCredential> = const { Cell::new(MakeCredential::None) };
}

// The build links these exact signatures from pinned OpenSSH portable 10.6p2.
// Both key and buffer representations remain opaque to Rust.
unsafe extern "C" {
    fn sshbuf_new() -> *mut c_void;
    fn sshbuf_from(data: *const u8, len: usize) -> *mut c_void;
    fn sshbuf_free(buf: *mut c_void);
    fn sshbuf_len(buf: *const c_void) -> usize;
    fn sshbuf_ptr(buf: *const c_void) -> *const u8;
    fn sshkey_type_from_name(name: *const c_char) -> c_int;
    fn sshkey_generate(kind: c_int, bits: c_uint, key: *mut *mut c_void) -> c_int;
    fn sshkey_free(key: *mut c_void);
    fn sshkey_format_text(key: *const c_void, buffer: *mut c_void) -> c_int;
    fn sshkey_private_serialize(key: *mut c_void, buffer: *mut c_void) -> c_int;
    fn sshkey_private_to_fileblob(
        key: *mut c_void,
        buffer: *mut c_void,
        passphrase: *const c_char,
        comment: *const c_char,
        format: c_int,
        cipher: *const c_char,
        rounds: c_int,
    ) -> c_int;
    fn sshkey_parse_private_fileblob(
        buffer: *mut c_void,
        passphrase: *const c_char,
        key: *mut *mut c_void,
        comment: *mut *mut c_char,
    ) -> c_int;
    fn sshsk_enroll(
        kind: c_int,
        provider: *const c_char,
        device: *const c_char,
        application: *const c_char,
        user: *const c_char,
        flags: u8,
        pin: *const c_char,
        challenge: *mut c_void,
        key: *mut *mut c_void,
        attest: *mut c_void,
    ) -> c_int;
    fn fido_dev_make_cred(
        device: *mut c_void,
        credential: *mut c_void,
        pin: *const c_char,
    ) -> c_int;
}

// The package renames only sk-usbhid.o's reference at compile time.
// This forwards the same call and preserves its result before OpenSSH
// maps several distinct FIDO results to one SSH error.
#[unsafe(no_mangle)]
unsafe extern "C" fn signet_fido_dev_make_cred(
    device: *mut c_void,
    credential: *mut c_void,
    pin: *const c_char,
) -> c_int {
    // SAFETY: OpenSSH passes live libfido2-owned objects and either a null
    // pointer or the NUL-terminated PIN borrowed for the duration of this call.
    let result = unsafe { fido_dev_make_cred(device, credential, pin) };
    signet_registration_fido_result(result);
    result
}

#[unsafe(no_mangle)]
extern "C" fn signet_registration_fido_result(result: c_int) {
    MAKE_CREDENTIAL.with(|state| {
        state.set(match state.get() {
            MakeCredential::None => MakeCredential::Once(result),
            _ => MakeCredential::Ambiguous,
        });
    });
}

struct Buffer(NonNull<c_void>);

impl Buffer {
    fn new() -> Result<Self> {
        // SAFETY: this constructor returns an independent OpenSSH buffer.
        let ptr = unsafe { sshbuf_new() };
        NonNull::new(ptr).map(Self).ok_or_else(failed)
    }

    fn bytes(&self, limit: usize) -> Result<&[u8]> {
        // SAFETY: both operations observe a live buffer borrowed for the slice.
        let len = unsafe { sshbuf_len(self.0.as_ptr()) };
        if len == 0 || len > limit {
            return Err(failed());
        }
        // SAFETY: a live, nonempty OpenSSH buffer exposes len initialized bytes.
        Ok(unsafe { std::slice::from_raw_parts(sshbuf_ptr(self.0.as_ptr()), len) })
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: this is the sole owner and OpenSSH clears owned storage.
        unsafe { sshbuf_free(self.0.as_ptr()) };
    }
}

struct Key(NonNull<c_void>);

impl Key {
    fn result(rc: c_int, key: *mut c_void) -> Result<Self> {
        let key = NonNull::new(key).map(Key);
        if rc == 0 {
            key.ok_or_else(failed)
        } else {
            Err(failed())
        }
    }

    fn public_key(&self, choice: KeyChoice) -> Result<Vec<u8>> {
        let buffer = Buffer::new()?;
        // SAFETY: key and buffer remain live, exclusively owned OpenSSH objects.
        let rc = unsafe { sshkey_format_text(self.0.as_ptr(), buffer.0.as_ptr()) };
        if rc != 0 {
            return Err(failed());
        }
        let bytes = buffer.bytes(MAX_PUBLIC - 1)?;
        let mut public = bytes.to_vec();
        public.push(b'\n');
        public_blob(&public, choice.key_type()).ok_or_else(failed)?;
        Ok(public)
    }

    fn validate_provider(&mut self, choice: KeyChoice) -> Result<()> {
        let Some(expected_flags) = provider_flags(choice.mode()) else {
            return Ok(());
        };
        let buffer = Buffer::new()?;
        // SAFETY: serializes to an owned clearing C buffer in the isolated
        // worker. No unencrypted bytes cross the worker boundary.
        if unsafe { sshkey_private_serialize(self.0.as_ptr(), buffer.0.as_ptr()) } != 0 {
            return Err(failed());
        }
        let mut bytes = buffer.bytes(MAX_CANDIDATE)?;
        let kind = string(&mut bytes).ok_or_else(failed)?;
        if !choice
            .key_type()
            .public_names()
            .iter()
            .any(|name| name.as_bytes() == kind)
        {
            return Err(failed());
        }
        // ECDSA-SK includes a curve name before its public point.
        if matches!(choice.key_type(), KeyType::EcdsaSk | KeyType::Ecdsa384Sk) {
            string(&mut bytes).ok_or_else(failed)?;
        }
        string(&mut bytes).ok_or_else(failed)?;
        if string(&mut bytes) != Some(b"ssh:") {
            return Err(failed());
        }
        let (&flags, rest) = bytes.split_first().ok_or_else(failed)?;
        bytes = rest;
        let handle = string(&mut bytes).ok_or_else(failed)?;
        let reserved = string(&mut bytes).ok_or_else(failed)?;
        if flags != expected_flags || handle.is_empty() || !reserved.is_empty() || !bytes.is_empty()
        {
            return Err(failed());
        }
        Ok(())
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: this is the sole owner of the OpenSSH key allocation.
        unsafe { sshkey_free(self.0.as_ptr()) };
    }
}

pub(super) fn supports(choice: KeyChoice) -> bool {
    match choice.mode() {
        SignerMode::Software => matches!(
            choice.key_type(),
            KeyType::Ed25519 | KeyType::Mldsa44Ed25519
        ),
        SignerMode::YubikeyTouch | SignerMode::YubikeyUv | SignerMode::YubikeyNoTouch => {
            matches!(choice.key_type(), KeyType::Ed25519Sk | KeyType::EcdsaSk)
        }
        SignerMode::MacosNative => choice.key_type() == KeyType::EcdsaSk,
        SignerMode::LinuxFingerprint | SignerMode::WindowsHello => false,
    }
}

const fn provider_flags(mode: SignerMode) -> Option<u8> {
    match mode {
        SignerMode::YubikeyTouch => Some(0x01),
        SignerMode::YubikeyUv => Some(0x05),
        SignerMode::YubikeyNoTouch => Some(0x00),
        _ => None,
    }
}

#[implements("NFR-001-AC-4", "NFR-001-AC-5", "FR-007-AC-27")]
pub(super) fn generate(channel: &mut Channel<'_>, request: Request) -> Result<()> {
    let first = prompt(channel, Kind::Passphrase)?;
    let second = prompt(channel, Kind::Confirm)?;
    if !first.matches(&second) {
        return Err(failed());
    }
    drop(second);
    if !supports(request.choice) || request.choice.mode() == SignerMode::MacosNative {
        return Err(failed());
    }
    let name = request
        .choice
        .key_type()
        .public_names()
        .first()
        .ok_or_else(failed)?;
    let name = CString::new(*name).map_err(|_| failed())?;
    // SAFETY: name is a live NUL-terminated public identifier.
    let kind = unsafe { sshkey_type_from_name(name.as_ptr()) };
    let mut key = if let Some(flags) = provider_flags(request.choice.mode()) {
        let result = enroll(channel, kind, flags)?;
        let Some(key) = result else {
            return Ok(());
        };
        key
    } else {
        let mut key = ptr::null_mut();
        // SAFETY: output is writable, initially null and consumed by Key::result.
        let rc = unsafe { sshkey_generate(kind, 0, &mut key) };
        Key::result(rc, key)?
    };
    key.validate_provider(request.choice)?;
    let public = key.public_key(request.choice)?;
    let buffer = Buffer::new()?;
    channel.check()?;
    // SAFETY: all objects are live owned OpenSSH buffers or terminated strings.
    // The nonempty matched passphrase is required before this call.
    let rc = unsafe {
        sshkey_private_to_fileblob(
            key.0.as_ptr(),
            buffer.0.as_ptr(),
            first.as_c_ptr(),
            c"".as_ptr(),
            0,
            c"aes256-ctr".as_ptr(),
            ROUNDS,
        )
    };
    drop(first);
    drop(key);
    if rc != 0 {
        return Err(failed());
    }
    let private = buffer.bytes(MAX_CANDIDATE)?;
    validate_envelope(private, &public, request.choice.key_type())?;
    let mut candidate = Vec::with_capacity(8 + private.len() + public.len());
    put_string(&mut candidate, private)?;
    put_string(&mut candidate, &public)?;
    channel.send(Kind::Candidate, &candidate)
}

fn prompt(channel: &mut Channel<'_>, kind: Kind) -> Result<Secret> {
    channel.send(kind, &[])?;
    Secret::from_wire(&channel.expect(Kind::Secret)?)
}

fn enroll(channel: &mut Channel<'_>, kind: c_int, flags: u8) -> Result<Option<Key>> {
    let (result, key, fido) = provider_call(channel, kind, flags, None)?;
    let requested_pin =
        result != 0 && key.is_null() && matches!(fido, MakeCredential::Once(FIDO_ERR_PIN_REQUIRED));
    let (result, key, fido) = if requested_pin {
        let pin = prompt(channel, Kind::Pin)?;
        provider_call(channel, kind, flags, Some(pin))?
    } else {
        (result, key, fido)
    };
    match Key::result(result, key) {
        Ok(key) => {
            channel.send(Kind::ProviderDone, &[])?;
            channel.expect_empty(Kind::Continue)?;
            Ok(Some(key))
        }
        Err(_) => {
            let status =
                if requested_pin && matches!(fido, MakeCredential::Once(FIDO_ERR_PIN_INVALID)) {
                    Kind::PinRejected
                } else {
                    Kind::DeviceFailure
                };
            channel.send(status, &[])?;
            Ok(None)
        }
    }
}

fn provider_call(
    channel: &mut Channel<'_>,
    kind: c_int,
    flags: u8,
    pin: Option<Secret>,
) -> Result<(c_int, *mut c_void, MakeCredential)> {
    let mut key = ptr::null_mut();
    channel.send(Kind::ProviderStarted, &[])?;
    // Wait for the UI to install its hardware-only input epoch before invoking
    // the provider. A terminal cancel or missing broker cannot authorize it.
    channel.expect_empty(Kind::Continue)?;
    MAKE_CREDENTIAL.with(|state| state.set(MakeCredential::None));
    // SAFETY: only the statically linked upstream internal provider is
    // admitted, with no device, resident key, attestation or file options.
    // OpenSSH borrows the optional PIN for this call only.
    let rc = unsafe {
        sshsk_enroll(
            kind,
            c"internal".as_ptr(),
            ptr::null(),
            c"ssh:".as_ptr(),
            ptr::null(),
            flags,
            pin.as_ref().map_or(ptr::null(), Secret::as_c_ptr),
            ptr::null_mut(),
            &mut key,
            ptr::null_mut(),
        )
    };
    drop(pin);
    let outcome = MAKE_CREDENTIAL.with(|state| state.replace(MakeCredential::None));
    Ok((rc, key, outcome))
}

#[implements("NFR-001-AC-5")]
pub(super) fn verify(channel: &mut Channel<'_>, request: Request) -> Result<()> {
    let payload = channel.expect(Kind::Verify)?;
    let mut fields = payload.as_slice();
    let secret = Secret::from_wire(string(&mut fields).ok_or_else(failed)?)?;
    let private = string(&mut fields).ok_or_else(failed)?;
    let public = string(&mut fields)
        .filter(|_| fields.is_empty())
        .ok_or_else(failed)?;
    let mut key = open_verified(request, &secret, private, public)?;
    key.validate_provider(request.choice)?;
    let derived = key.public_key(request.choice)?;
    drop(key);
    drop(secret);
    if derived != public {
        return Err(failed());
    }
    let mut response = Sha256::digest(private).to_vec();
    response.extend_from_slice(&derived);
    channel.send(Kind::Verified, &response)
}

fn open_verified(request: Request, secret: &Secret, private: &[u8], public: &[u8]) -> Result<Key> {
    if !supports(request.choice) || request.choice.mode() == SignerMode::MacosNative {
        return Err(failed());
    }
    validate_envelope(private, public, request.choice.key_type())?;
    // SAFETY: this read-only buffer borrows private for this function. It is
    // freed before that slice can become invalid.
    let buffer = NonNull::new(unsafe { sshbuf_from(private.as_ptr(), private.len()) })
        .map(Buffer)
        .ok_or_else(failed)?;
    let mut key = ptr::null_mut();
    // SAFETY: the parser borrows a live buffer and a live NUL-terminated secret,
    // populating the writable pointer. No comment allocation is requested.
    let rc = unsafe {
        sshkey_parse_private_fileblob(
            buffer.0.as_ptr(),
            secret.as_c_ptr(),
            &mut key,
            ptr::null_mut(),
        )
    };
    Key::result(rc, key)
}

pub(super) fn validate_envelope(private: &[u8], public: &[u8], kind: KeyType) -> Result<()> {
    if private.len() > MAX_CANDIDATE {
        return Err(failed());
    }
    let encoded = private
        .strip_prefix(BEGIN)
        .and_then(|bytes| bytes.strip_suffix(END))
        .ok_or_else(failed)?;
    let encoded = encoded
        .iter()
        .copied()
        .filter(|&byte| byte != b'\n')
        .collect::<Vec<_>>();
    let decoded = BASE64_STANDARD.decode(&encoded).map_err(|_| failed())?;
    let mut fields = decoded.strip_prefix(MAGIC).ok_or_else(failed)?;
    if string(&mut fields) != Some(b"aes256-ctr") || string(&mut fields) != Some(b"bcrypt") {
        return Err(failed());
    }
    let mut kdf = string(&mut fields).ok_or_else(failed)?;
    if string(&mut kdf).is_none_or(|salt| salt.len() != 16) || kdf != ROUNDS.to_be_bytes() {
        return Err(failed());
    }
    let mut fields = fields
        .strip_prefix(&1_u32.to_be_bytes())
        .ok_or_else(failed)?;
    let expected = public_blob(public, kind).ok_or_else(failed)?;
    if string(&mut fields) != Some(expected.as_slice())
        || string(&mut fields)
            .is_none_or(|ciphertext| ciphertext.is_empty() || ciphertext.len() % 16 != 0)
        || !fields.is_empty()
    {
        return Err(failed());
    }
    Ok(())
}

fn public_blob(public: &[u8], kind: KeyType) -> Option<Vec<u8>> {
    if public.len() > MAX_PUBLIC {
        return None;
    }
    let line = std::str::from_utf8(public.strip_suffix(b"\n")?).ok()?;
    let (name, encoded) = line.split_once(' ')?;
    if !kind.public_names().contains(&name) {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(encoded).ok()?;
    (string(&mut decoded.as_slice()) == Some(name.as_bytes())).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    use ix_trace_rs::trace;
    use uuid::Uuid;

    use super::*;
    use crate::enrollment::EnrollmentRoute;
    use crate::registration::WorkerPhase;

    #[test]
    #[trace("NFR-001-AC-5")]
    fn verifier_requires_approved_encryption_and_the_exact_pair() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let plan = EnrollmentRoute::new(SignerMode::Software)
            .plan("encrypted-envelope-test")
            .unwrap();
        let request = Request {
            attempt: Uuid::new_v4(),
            scope: Uuid::new_v4(),
            choice: *plan.keys().primary(),
            deadline,
        };
        let secret = Secret::from_wire(b"synthetic-verifier-entry").unwrap();
        let wrong = Secret::from_wire(b"synthetic-wrong-entry").unwrap();
        let cancelled = AtomicBool::new(false);
        let (broker, worker) = UnixStream::pair().unwrap();
        let build_channel = |stream| {
            Channel::new(
                stream,
                request,
                WorkerPhase::Generation,
                deadline,
                &cancelled,
            )
            .unwrap()
        };
        let mut broker = build_channel(broker);
        let mut worker = build_channel(worker);
        let candidate = std::thread::scope(|scope| {
            let worker = scope.spawn(|| generate(&mut worker, request));
            for prompt in [Kind::Passphrase, Kind::Confirm] {
                broker.expect_empty(prompt).unwrap();
                broker.send(Kind::Secret, secret.wire()).unwrap();
            }
            let bytes = broker.expect(Kind::Candidate).unwrap();
            worker.join().unwrap().unwrap();
            bytes
        });
        let mut fields = candidate.as_slice();
        let private = string(&mut fields).unwrap();
        let public = string(&mut fields).unwrap();
        assert!(fields.is_empty());
        assert!(open_verified(request, &secret, private, public).is_ok());
        assert!(open_verified(request, &wrong, private, public).is_err());

        let original_blob = public_blob(public, request.choice.key_type()).unwrap();
        let mut changed_blob = original_blob;
        *changed_blob.last_mut().unwrap() ^= 1;
        let wrong_public = format!(
            "{} {}\n",
            request.choice.key_type().public_names()[0],
            BASE64_STANDARD.encode(changed_blob),
        );
        assert!(open_verified(request, &secret, private, wrong_public.as_bytes()).is_err());

        let encoded = private
            .strip_prefix(BEGIN)
            .unwrap()
            .strip_suffix(END)
            .unwrap()
            .iter()
            .copied()
            .filter(|&byte| byte != b'\n')
            .collect::<Vec<_>>();
        let decoded = BASE64_STANDARD.decode(encoded).unwrap();
        let mut parameters = decoded.strip_prefix(MAGIC).unwrap();
        assert_eq!(string(&mut parameters), Some(b"aes256-ctr".as_slice()));
        let mut refused = MAGIC.to_vec();
        put_string(&mut refused, b"none").unwrap();
        refused.extend_from_slice(parameters);
        let refused = [
            BEGIN,
            BASE64_STANDARD.encode(refused).as_bytes(),
            b"\n",
            END,
        ]
        .concat();
        assert!(open_verified(request, &secret, &refused, public).is_err());
    }
}
