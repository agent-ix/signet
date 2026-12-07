// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The OpenSSH security key provider interface (`sk-api.h`, version 10), loaded
//! by `ssh-sk-helper`. Everything returned is allocated with `malloc`, because
//! OpenSSH releases it with `free`.
use std::{
    ffi::{c_char, c_int, c_void, CStr},
    path::PathBuf,
    ptr,
    time::Duration,
};

use ix_trace_rs::implements;

use crate::{
    authenticator::{self, Assertion, Enrolled, Refusal, Signed, ERR_GENERAL, ERR_UNSUPPORTED},
    scenario::{self, Failure, JournalEntry, Operation, Scenario, SCENARIO_ENV},
};

const API_VERSION: u32 = 0x000a_0000;
/// How long a removed authenticator takes to be noticed.
const REMOVAL_DELAY: Duration = Duration::from_millis(200);

/// `struct sk_enroll_response`.
#[repr(C)]
pub struct EnrollResponse {
    flags: u8,
    public_key: *mut u8,
    public_key_len: usize,
    key_handle: *mut u8,
    key_handle_len: usize,
    signature: *mut u8,
    signature_len: usize,
    attestation_cert: *mut u8,
    attestation_cert_len: usize,
    authdata: *mut u8,
    authdata_len: usize,
}

/// `struct sk_sign_response`.
#[repr(C)]
pub struct SignResponse {
    flags: u8,
    counter: u32,
    sig_r: *mut u8,
    sig_r_len: usize,
    sig_s: *mut u8,
    sig_s_len: usize,
}

/// # Safety
/// `data` is null, or valid for reads of `length` bytes for the whole call.
unsafe fn bytes<'a>(data: *const u8, length: usize) -> &'a [u8] {
    if data.is_null() {
        &[]
    } else {
        // SAFETY: non-null, and the caller guarantees `length` readable bytes.
        unsafe { std::slice::from_raw_parts(data, length) }
    }
}

/// # Safety
/// `text` is null, or a NUL-terminated string valid for the whole call.
unsafe fn string<'a>(text: *const c_char) -> Option<&'a [u8]> {
    // SAFETY: non-null, and the caller guarantees NUL termination.
    (!text.is_null()).then(|| unsafe { CStr::from_ptr(text) }.to_bytes())
}

/// A `malloc` copy of `data`; null for an empty slice or a failed allocation.
fn copy_out(data: &[u8]) -> *mut u8 {
    if data.is_empty() {
        return ptr::null_mut();
    }
    // SAFETY: a nonzero size; the result is checked before it is written.
    let target = unsafe { libc::malloc(data.len()) }.cast::<u8>();
    if !target.is_null() {
        // SAFETY: `target` is a fresh allocation of exactly `data.len()` bytes.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), target, data.len()) };
    }
    target
}

/// Run one scripted operation: read the scenario, decide, journal, and wait
/// forever if the script says the authenticator never answers.
#[implements("NFR-002-AC-7")]
fn scripted<T>(
    operation: Operation,
    request_flags: u8,
    pin_given: bool,
    reported_flags: impl Fn(&T) -> Option<u8>,
    decide: impl FnOnce(&Scenario) -> Result<T, Refusal>,
) -> Result<T, c_int> {
    let Some(path) = std::env::var_os(SCENARIO_ENV).map(PathBuf::from) else {
        eprintln!("fake FIDO provider: no scenario selected");
        return Err(ERR_GENERAL);
    };
    let scenario = Scenario::read(&path).map_err(|error| {
        eprintln!("fake FIDO provider: unreadable scenario: {error}");
        ERR_GENERAL
    })?;
    let result = decide(&scenario);
    let entry = JournalEntry {
        operation,
        request_flags,
        pin_given,
        failure: result.as_ref().err().map(|refusal| refusal.failure),
        reported_flags: result.as_ref().ok().and_then(reported_flags),
        pid: std::process::id(),
    };
    scenario::record(&path, &entry).map_err(|error| {
        eprintln!("fake FIDO provider: cannot journal: {error}");
        ERR_GENERAL
    })?;
    result.map_err(|refusal| {
        match refusal.failure {
            Failure::Unresponsive => loop {
                std::thread::sleep(Duration::from_secs(3600));
            },
            Failure::Removed => std::thread::sleep(REMOVAL_DELAY),
            _ => {}
        }
        refusal.code
    })
}

/// Interface version OpenSSH checks before loading anything else.
#[no_mangle]
pub extern "C" fn sk_api_version() -> u32 {
    API_VERSION
}

/// Create a credential.
///
/// # Safety
/// The arguments follow `sk-api.h`: `challenge` holds `challenge_len` bytes,
/// `pin` is null or NUL-terminated, and `response` is a writable slot.
#[no_mangle]
pub unsafe extern "C" fn sk_enroll(
    algorithm: u32,
    challenge: *const u8,
    challenge_len: usize,
    _application: *const c_char,
    flags: u8,
    pin: *const c_char,
    _options: *mut *mut c_void,
    response: *mut *mut EnrollResponse,
) -> c_int {
    if response.is_null() {
        return ERR_GENERAL;
    }
    // SAFETY: `response` is a non-null writable slot by the interface contract.
    unsafe { response.write(ptr::null_mut()) };
    // SAFETY: the interface contract gives `challenge_len` bytes and a C string.
    let (challenge, pin) = unsafe { (bytes(challenge, challenge_len), string(pin)) };
    let enrolled: Enrolled = match scripted(
        Operation::Enroll,
        flags,
        pin.is_some(),
        |_| None,
        |scenario| authenticator::enroll(scenario, algorithm, challenge, flags, pin),
    ) {
        Ok(enrolled) => enrolled,
        Err(code) => return code,
    };
    // SAFETY: a zeroed `EnrollResponse` is valid: integers and null pointers.
    let out =
        unsafe { libc::calloc(1, std::mem::size_of::<EnrollResponse>()) }.cast::<EnrollResponse>();
    if out.is_null() {
        return ERR_GENERAL;
    }
    // SAFETY: `out` is a fresh zeroed allocation of the response's size, and
    // `response` is the writable slot checked above. OpenSSH frees both.
    unsafe {
        (*out).flags = flags;
        (*out).public_key = copy_out(&enrolled.public_key);
        (*out).public_key_len = enrolled.public_key.len();
        (*out).key_handle = copy_out(&enrolled.key_handle);
        (*out).key_handle_len = enrolled.key_handle.len();
        response.write(out);
    }
    0
}

/// Sign one message.
///
/// # Safety
/// The arguments follow `sk-api.h`: each pointer and length describe readable
/// memory, the strings are null or NUL-terminated, and `response` is writable.
#[no_mangle]
pub unsafe extern "C" fn sk_sign(
    algorithm: u32,
    data: *const u8,
    data_len: usize,
    application: *const c_char,
    key_handle: *const u8,
    key_handle_len: usize,
    flags: u8,
    pin: *const c_char,
    _options: *mut *mut c_void,
    response: *mut *mut SignResponse,
) -> c_int {
    if response.is_null() {
        return ERR_GENERAL;
    }
    // SAFETY: `response` is a non-null writable slot by the interface contract.
    unsafe { response.write(ptr::null_mut()) };
    // SAFETY: the interface contract gives each length and NUL-terminated text.
    let assertion = unsafe {
        Assertion {
            algorithm,
            data: bytes(data, data_len),
            application: string(application).unwrap_or_default(),
            key_handle: bytes(key_handle, key_handle_len),
            flags,
            pin: string(pin),
        }
    };
    let signed: Signed = match scripted(
        Operation::Sign,
        flags,
        assertion.pin.is_some(),
        |signed: &Signed| Some(signed.flags),
        |scenario| authenticator::sign(scenario, assertion),
    ) {
        Ok(signed) => signed,
        Err(code) => return code,
    };
    // SAFETY: a zeroed `SignResponse` is valid: integers and null pointers.
    let out =
        unsafe { libc::calloc(1, std::mem::size_of::<SignResponse>()) }.cast::<SignResponse>();
    if out.is_null() {
        return ERR_GENERAL;
    }
    // SAFETY: `out` is a fresh zeroed allocation of the response's size, and
    // `response` is the writable slot checked above. OpenSSH frees both.
    unsafe {
        (*out).flags = signed.flags;
        (*out).counter = signed.counter;
        (*out).sig_r = copy_out(&signed.sig_r);
        (*out).sig_r_len = signed.sig_r.len();
        (*out).sig_s = copy_out(&signed.sig_s);
        (*out).sig_s_len = signed.sig_s.len();
        response.write(out);
    }
    0
}

/// Resident keys are not modelled.
#[no_mangle]
pub extern "C" fn sk_load_resident_keys(
    _pin: *const c_char,
    _options: *mut *mut c_void,
    _keys: *mut *mut *mut c_void,
    _count: *mut usize,
) -> c_int {
    ERR_UNSUPPORTED
}
