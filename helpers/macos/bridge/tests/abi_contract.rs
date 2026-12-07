// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use ix_signet::statement::{Profile, Request, Statement, MAX_INPUT};
use ix_trace_rs::trace;
use signet_macos_bridge::*;

fn code(result: &SignetHelperResult) -> &str {
    std::str::from_utf8(&result.code[..usize::try_from(result.code_len).unwrap()]).unwrap()
}

#[test]
#[trace(
    "FR-009-AC-2",
    "FR-009-AC-3",
    "FR-009-AC-4",
    "FR-009-AC-5",
    "FR-009-AC-6",
    "FR-011-AC-7"
)]
fn generated_abi_refuses_bad_ranges_and_stale_operations_without_partial_output() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../spec/assurance/golden-vectors-v2.json"
    ))
    .unwrap();
    let statement: Statement =
        serde_json::from_value(vectors["statements"][0]["statement"].clone()).unwrap();
    let fingerprint = statement.fields().signers[0].fingerprint.clone();
    let request = Request::new(statement, Profile::FullV2).unwrap();
    let bytes = request.signing_bytes().unwrap();
    // SAFETY: Unknown ABI is required to refuse before reading either input.
    let wrong_abi = unsafe {
        signet_helper_v1_prepare(0, std::ptr::null(), u32::MAX, std::ptr::null(), u32::MAX)
    };
    assert_eq!(code(&wrong_abi), "invalid");
    // SAFETY: Oversize and null ranges are required to refuse before reading.
    let oversized = unsafe {
        signet_helper_v1_prepare(
            1,
            std::ptr::null(),
            u32::try_from(MAX_INPUT + 1).unwrap(),
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(code(&oversized), "oversized");
    // SAFETY: Null, nonempty input is a documented checked refusal.
    let null = unsafe { signet_helper_v1_prepare(1, std::ptr::null(), 1, std::ptr::null(), 0) };
    assert_eq!(code(&null), "invalid");
    // SAFETY: Both owned immutable slices are live for this synchronous call.
    let prepared = unsafe {
        signet_helper_v1_prepare(
            1,
            bytes.as_ptr(),
            u32::try_from(bytes.len()).unwrap(),
            fingerprint.as_ptr(),
            u32::try_from(fingerprint.len()).unwrap(),
        )
    };
    assert!(prepared.ok, "{}", code(&prepared));
    // SAFETY: Null zero-capacity output queries size without writing.
    let size = unsafe {
        signet_helper_v1_copy_view(
            prepared.handle,
            SIGNET_HELPER_VIEW_REQUEST,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(code(&size), "oversized");
    assert_eq!(usize::try_from(size.required).unwrap(), bytes.len());
    let mut sentinel = vec![0xa5; bytes.len()];
    // SAFETY: The owned output is live and writable for more than the declared capacity.
    let short = unsafe {
        signet_helper_v1_copy_view(
            prepared.handle,
            SIGNET_HELPER_VIEW_REQUEST,
            sentinel.as_mut_ptr(),
            size.required - 1,
        )
    };
    assert_eq!(code(&short), "oversized");
    assert_eq!(sentinel, vec![0xa5; bytes.len()]);
    // SAFETY: The owned output is live for exactly the advertised capacity.
    let copied = unsafe {
        signet_helper_v1_copy_view(
            prepared.handle,
            SIGNET_HELPER_VIEW_REQUEST,
            sentinel.as_mut_ptr(),
            size.required,
        )
    };
    assert!(copied.ok);
    assert_eq!(sentinel, bytes);
    // SAFETY: Unknown selector must refuse before writing any output.
    let selector =
        unsafe { signet_helper_v1_copy_view(prepared.handle, u32::MAX, std::ptr::null_mut(), 0) };
    assert_eq!(code(&selector), "invalid");
    assert_eq!(code(&signet_helper_v1_sign(prepared.handle)), "unqualified");
    assert!(signet_helper_v1_cancel(prepared.handle).ok);
    assert!(signet_helper_v1_cancel(prepared.handle).ok);
    assert_eq!(code(&signet_helper_v1_sign(prepared.handle)), "cancelled");
    assert!(signet_helper_v1_release(prepared.handle).ok);
    assert_eq!(code(&signet_helper_v1_release(prepared.handle)), "invalid");
    let domain = b"com.apple.LocalAuthentication";
    // SAFETY: The static domain bytes are live and immutable for this call.
    let failure = unsafe {
        signet_helper_v1_native_error(domain.as_ptr(), u32::try_from(domain.len()).unwrap(), -8)
    };
    assert_eq!(code(&failure), "biometric_lockout");
}
