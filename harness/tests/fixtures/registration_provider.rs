// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Statically linked only into the isolated Docker registration fixture.
//! OpenSSH still constructs the handle and its public representation.
#![no_std]

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

const ERR_GENERAL: c_int = -1;
const ERR_UNSUPPORTED: c_int = -2;
const ERR_PIN_REQUIRED: c_int = -3;
const PIN_REQUIRED: c_int = 0x36;
const PIN_INVALID: c_int = 0x31;
const OPERATION_DENIED: c_int = 0x27;
const SK_ED25519: c_int = 1;
// A public Ed25519 test vector; the private fixture value is never needed.
const PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const HANDLE: &[u8] = b"signet-registration-docker-fixture";
const DEVICE: &core::ffi::CStr = c"/tmp/signet-registration-device";
const EXPECTED_PIN: &core::ffi::CStr = c"321";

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

extern "C" {
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void;
    fn fgetc(file: *mut c_void) -> c_int;
    fn fclose(file: *mut c_void) -> c_int;
    fn usleep(microseconds: u32) -> c_int;
    fn strcmp(left: *const c_char, right: *const c_char) -> c_int;
    fn calloc(count: usize, size: usize) -> *mut c_void;
    fn malloc(size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
    fn signet_registration_fido_result(result: c_int);
}

fn gesture() -> bool {
    for _ in 0..600 {
        // SAFETY: both arguments are static NUL-terminated strings.
        let state = unsafe { fopen(DEVICE.as_ptr(), c"r".as_ptr()) };
        if !state.is_null() {
            // SAFETY: the checked stream is live for the read and then closed.
            let command = unsafe {
                let command = fgetc(state);
                fclose(state);
                command
            };
            if command == c_int::from(b't') {
                return true;
            }
            if command == c_int::from(b'd') {
                return false;
            }
        }
        // SAFETY: the fixture worker sleeps for a bounded interval.
        unsafe { usleep(25_000) };
    }
    false
}

fn copy(data: &[u8]) -> *mut u8 {
    // SAFETY: each caller supplies a nonempty slice; allocation checked below.
    let out = unsafe { malloc(data.len()) }.cast::<u8>();
    if !out.is_null() {
        // SAFETY: the allocation is disjoint and has exactly data.len() bytes.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    }
    out
}

fn report(result: c_int) {
    // SAFETY: integer status uses the registration adapter’s matching C ABI.
    unsafe { signet_registration_fido_result(result) };
}

/// The internal OpenSSH enrollment entry point for the Docker fixture.
///
/// # Safety
/// The caller follows the pinned OpenSSH `ssh-sk.c` built-in enrollment ABI.
#[no_mangle]
pub unsafe extern "C" fn ssh_sk_enroll(
    algorithm: c_int,
    _challenge: *const u8,
    _challenge_len: usize,
    _application: *const c_char,
    flags: u8,
    pin: *const c_char,
    _options: *mut *mut c_void,
    response: *mut *mut EnrollResponse,
) -> c_int {
    if response.is_null() || algorithm != SK_ED25519 {
        return ERR_UNSUPPORTED;
    }
    // SAFETY: response is the caller-owned output slot, checked above.
    unsafe { response.write(ptr::null_mut()) };
    if !gesture() {
        report(OPERATION_DENIED);
        return ERR_GENERAL;
    }
    if pin.is_null() {
        report(PIN_REQUIRED);
        return ERR_PIN_REQUIRED;
    }
    // SAFETY: the pinned ABI supplies a live NUL-terminated PIN when non-null.
    if unsafe { strcmp(pin, EXPECTED_PIN.as_ptr()) } != 0 {
        report(PIN_INVALID);
        return ERR_GENERAL;
    }
    // SAFETY: an all-zero EnrollResponse is valid and starts with null pointers.
    let out = unsafe { calloc(1, core::mem::size_of::<EnrollResponse>()) }.cast::<EnrollResponse>();
    if out.is_null() {
        return ERR_GENERAL;
    }
    let public_key = copy(&PUBLIC_KEY);
    let key_handle = copy(HANDLE);
    if public_key.is_null() || key_handle.is_null() {
        // SAFETY: each pointer is null or owned by this call's libc allocator.
        unsafe {
            free(public_key.cast());
            free(key_handle.cast());
            free(out.cast());
        }
        return ERR_GENERAL;
    }
    // SAFETY: out is uniquely owned and response points to a writable slot.
    // OpenSSH takes ownership of out and both malloc allocations.
    unsafe {
        (*out).flags = flags;
        (*out).public_key = public_key;
        (*out).public_key_len = PUBLIC_KEY.len();
        (*out).key_handle = key_handle;
        (*out).key_handle_len = HANDLE.len();
        response.write(out);
    }
    report(0);
    0
}

/// The registration fixture does not offer signatures.
#[no_mangle]
pub extern "C" fn ssh_sk_sign(
    _algorithm: c_int,
    _message: *const u8,
    _message_len: usize,
    _application: *const c_char,
    _handle: *const u8,
    _handle_len: usize,
    _flags: u8,
    _pin: *const c_char,
    _options: *mut *mut c_void,
    _response: *mut *mut c_void,
) -> c_int {
    ERR_UNSUPPORTED
}

/// The registration fixture does not expose resident keys.
#[no_mangle]
pub extern "C" fn ssh_sk_load_resident_keys(
    _pin: *const c_char,
    _options: *mut *mut c_void,
    _keys: *mut *mut *mut c_void,
    _count: *mut usize,
) -> c_int {
    ERR_UNSUPPORTED
}
