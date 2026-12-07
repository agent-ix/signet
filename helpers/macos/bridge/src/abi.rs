// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::sync::{Mutex, MutexGuard, OnceLock};

use ix_signet::statement::MAX_INPUT;
use ix_signet::{Error, ErrorCode, ErrorLayer, Result};
use ix_trace_rs::implements;

use crate::registry::{self, Registry};

/// C ABI version, independent of the version-one file protocol.
pub const SIGNET_HELPER_ABI_VERSION: u32 = 1;
/// Locally rendered UTF-8 text.
pub const SIGNET_HELPER_VIEW_RENDERED: u32 = 0;
/// RFC8785 Request bytes that a future qualified signer must sign.
pub const SIGNET_HELPER_VIEW_REQUEST: u32 = 1;
/// RFC8785 Statement bytes used by the common renderer.
pub const SIGNET_HELPER_VIEW_STATEMENT: u32 = 2;
/// Digest of the exact selected rendering.
pub const SIGNET_HELPER_VIEW_BINDING: u32 = 3;
/// Common purpose-specific standalone namespace.
pub const SIGNET_HELPER_VIEW_NAMESPACE: u32 = 4;

/// Caller-owned value returned by every fallible ABI operation.
///
/// `code[..code_len]` is an existing core ErrorCode spelling on failure. It is
/// empty on success. `required` reports the exact copy-view size, including on an
/// insufficient buffer. Byte output has no NUL terminator. No pointer is owned
/// or returned by this structure.
#[repr(C)]
pub struct SignetHelperResult {
    /// Whether the operation completed successfully.
    pub ok: bool,
    /// Opaque admitted generation, or zero when no generation was admitted.
    pub handle: u64,
    /// Required output capacity, in bytes.
    pub required: u32,
    /// Length of the common error spelling.
    pub code_len: u32,
    /// Core error spelling bytes, never a native description or caller input.
    pub code: [u8; 32],
}

impl SignetHelperResult {
    fn success(handle: u64, required: u32) -> Self {
        Self {
            ok: true,
            handle,
            required,
            code_len: 0,
            code: [0; 32],
        }
    }

    fn failure(code: ErrorCode, required: u32) -> Self {
        let mut result = Self::success(0, required);
        result.ok = false;
        let bytes = code.as_str().as_bytes();
        // All current core codes fit. A future oversized code fails closed as
        // Storage instead of emitting a truncated machine discriminant.
        let bytes = if bytes.len() <= result.code.len() {
            bytes
        } else {
            ErrorCode::Storage.as_str().as_bytes()
        };
        result.code[..bytes.len()].copy_from_slice(bytes);
        result.code_len = u32::try_from(bytes.len()).unwrap_or(0);
        result
    }
}

fn registry() -> Result<MutexGuard<'static, Registry>> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| Mutex::new(Registry::new()))
        .lock()
        .map_err(|_| {
            Error::new(
                ErrorCode::Storage,
                ErrorLayer::Session,
                "helper registry lock failed",
            )
        })
}

/// Report the loaded ABI's version before preparing any operation.
#[no_mangle]
pub extern "C" fn signet_helper_v1_abi_version() -> u32 {
    SIGNET_HELPER_ABI_VERSION
}

/// Common input bound, queried without mirroring the portable constant in Swift.
#[no_mangle]
pub extern "C" fn signet_helper_v1_input_limit() -> u32 {
    u32::try_from(MAX_INPUT).unwrap_or(0)
}

/// Negotiate the generated ABI using the shared invalid-input refusal.
#[no_mangle]
#[implements("FR-009-AC-2")]
pub extern "C" fn signet_helper_v1_check_version(version: u32) -> SignetHelperResult {
    if version == SIGNET_HELPER_ABI_VERSION {
        SignetHelperResult::success(0, 0)
    } else {
        SignetHelperResult::failure(ErrorCode::Invalid, 0)
    }
}

/// Prepare one immutable request through the common Signet implementation.
///
/// The expected fingerprint comes from the client's independently selected
/// identity; preparation checks equality but does not establish enrollment trust.
/// Inputs are borrowed only during this synchronous call. Unknown versions and
/// oversized inputs are rejected before reading their buffers.
///
/// # Safety
/// Each nonnull input must point to its stated number of initialized readable
/// bytes for the call. Null is permitted only when its length is zero. Inputs
/// cannot be mutated concurrently. Callers must use the generated ABI layout.
#[no_mangle]
#[implements("FR-009-AC-1", "FR-009-AC-2", "FR-009-AC-3")]
pub unsafe extern "C" fn signet_helper_v1_prepare(
    abi_version: u32,
    request: *const u8,
    request_len: u32,
    expected_fingerprint: *const u8,
    expected_fingerprint_len: u32,
) -> SignetHelperResult {
    if abi_version != SIGNET_HELPER_ABI_VERSION {
        return SignetHelperResult::failure(ErrorCode::Invalid, 0);
    }
    // SAFETY: This function's caller guarantees both input lifetimes and valid
    // byte ranges. read_input also checks null/length and bounds before reading.
    let inputs = unsafe {
        read_input(request, request_len, MAX_INPUT).and_then(|request| {
            read_input(expected_fingerprint, expected_fingerprint_len, 256)
                .map(|fingerprint| (request, fingerprint))
        })
    };
    let result = inputs.and_then(|(request, expected)| registry()?.prepare(request, expected));
    match result {
        Ok(handle) => SignetHelperResult::success(handle, 0),
        Err(error) => SignetHelperResult::failure(error.code, 0),
    }
}

/// Copy one prepared view into a caller-owned buffer without partial output.
///
/// A null, zero-capacity buffer queries size: an oversized refusal reports the
/// exact required capacity. Selector values come from the generated constants.
///
/// # Safety
/// A nonnull output must point to `capacity` writable bytes for this call. Null
/// is permitted only with zero capacity. The output cannot alias other active
/// inputs or be concurrently accessed. Rust retains no output pointer.
#[no_mangle]
#[implements("FR-009-AC-3", "FR-009-AC-4")]
pub unsafe extern "C" fn signet_helper_v1_copy_view(
    handle: u64,
    selector: u32,
    output: *mut u8,
    capacity: u32,
) -> SignetHelperResult {
    if (output.is_null() && capacity != 0)
        || usize::try_from(capacity).map_or(true, |v| v > MAX_INPUT)
    {
        return SignetHelperResult::failure(ErrorCode::Invalid, 0);
    }
    let guard = match registry() {
        Ok(guard) => guard,
        Err(error) => return SignetHelperResult::failure(error.code, 0),
    };
    let bytes = match guard.view(handle, selector) {
        Ok(bytes) => bytes,
        Err(error) => return SignetHelperResult::failure(error.code, 0),
    };
    let required = match u32::try_from(bytes.len()) {
        Ok(size) => size,
        Err(_) => return SignetHelperResult::failure(ErrorCode::Oversized, 0),
    };
    if capacity < required {
        return SignetHelperResult::failure(ErrorCode::Oversized, required);
    }
    if !bytes.is_empty() {
        // SAFETY: The caller guarantees capacity writable bytes, checked above
        // against the view. The registry owns the nonoverlapping source bytes and
        // its lock keeps that allocation alive through the synchronous copy.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
    }
    SignetHelperResult::success(handle, required)
}

/// Cancel one admitted operation; repeated cancellation succeeds until release.
#[no_mangle]
#[implements("FR-009-AC-4")]
pub extern "C" fn signet_helper_v1_cancel(handle: u64) -> SignetHelperResult {
    status(registry().and_then(|mut registry| registry.cancel(handle)))
}

/// Release the operation and its prepared bytes; stale generations refuse.
///
/// This preparation-only boundary starts no worker or callback to join.
#[no_mangle]
#[implements("FR-009-AC-4")]
pub extern "C" fn signet_helper_v1_release(handle: u64) -> SignetHelperResult {
    status(registry().and_then(|mut registry| registry.release(handle)))
}

/// Refuse signing before any native key access, prompt or journal transition.
///
/// No configuration flag can enable a signer in this qualification artifact.
#[no_mangle]
#[implements("FR-009-AC-5")]
pub extern "C" fn signet_helper_v1_sign(handle: u64) -> SignetHelperResult {
    status(registry().and_then(|registry| registry.sign(handle)))
}

/// Translate a native failure to a common error spelling without authentication.
///
/// This classifies a native failure reason only. It does not establish absence of
/// a signature; a future native attempt must use the common guarded journal to
/// distinguish cancellation from OutcomeUnknown.
///
/// # Safety
/// The domain pointer follows the same borrowed readable-buffer contract as
/// prepare; its length is at most 128 bytes. Descriptions/userInfo are not inputs.
#[no_mangle]
#[implements("FR-009-AC-6")]
pub unsafe extern "C" fn signet_helper_v1_native_error(
    domain: *const u8,
    domain_len: u32,
    code: i64,
) -> SignetHelperResult {
    // SAFETY: Caller guarantees the borrowed domain's valid readable range;
    // read_input rejects null nonempty and oversized ranges before reading.
    match unsafe { read_input(domain, domain_len, 128) } {
        Ok(domain) => SignetHelperResult::failure(registry::native_error(domain, code), 0),
        Err(error) => SignetHelperResult::failure(error.code, 0),
    }
}

fn status(result: Result<()>) -> SignetHelperResult {
    match result {
        Ok(()) => SignetHelperResult::success(0, 0),
        Err(error) => SignetHelperResult::failure(error.code, 0),
    }
}

/// Caller supplies a live readable range; the returned borrow lasts one call.
unsafe fn read_input<'call>(
    pointer: *const u8,
    length: u32,
    maximum: usize,
) -> Result<&'call [u8]> {
    let length = usize::try_from(length).map_err(|_| {
        Error::new(
            ErrorCode::Oversized,
            ErrorLayer::Request,
            "input length does not fit",
        )
    })?;
    if length > maximum {
        return Err(Error::new(
            ErrorCode::Oversized,
            ErrorLayer::Request,
            "input exceeds its bound",
        ));
    }
    if length == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "nonempty input needs a buffer",
        ));
    }
    // SAFETY: read_input's caller promises a live initialized readable range.
    // Null, length conversion and the maximum have been checked before slicing.
    Ok(unsafe { std::slice::from_raw_parts(pointer, length) })
}
