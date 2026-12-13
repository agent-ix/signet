// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use super::wide;
use ix_trace_rs::implements;
use std::{io, ptr, time::Duration};
use windows_sys::Win32::{Networking::WindowsWebServices::*, System::Console::GetConsoleWindow};

fn status(hr: i32) -> io::Result<()> {
    if hr < 0 {
        Err(io::Error::from_raw_os_error(hr))
    } else {
        Ok(())
    }
}

#[implements("FR-018-AC-1", "FR-018-AC-3")]
pub fn available() -> bool {
    let mut ok = 0;
    // SAFETY: writable BOOL, no retained pointers or user interaction.
    unsafe { WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&mut ok) == 0 && ok != 0 }
}

fn client(data: &mut [u8]) -> io::Result<WEBAUTHN_CLIENT_DATA> {
    Ok(WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: data
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        pbClientDataJSON: data.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    })
}

// SAFETY contract: ptr and len must be a byte array owned by a live WebAuthn response.
unsafe fn copy(ptr: *const u8, len: u32) -> io::Result<Vec<u8>> {
    if ptr.is_null() || !(1..=16384).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: checked lengths and the live allocation are guaranteed by the caller.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec())
}
/// Cancellation identifiers are unique to a single synchronous operation.
/// Closing the sender stops the monitor even if the call returns an error.
#[implements("FR-018-AC-5", "FR-018-AC-11")]
fn cancellation(
    wait: Duration,
    interrupted: fn() -> bool,
) -> io::Result<(windows_sys::core::GUID, std::sync::mpsc::Sender<()>)> {
    let mut id = windows_sys::core::GUID::default();
    // SAFETY: writable GUID passed for the duration of the call.
    status(unsafe { WebAuthNGetCancellationId(&mut id) })?;
    let (tx, rx) = std::sync::mpsc::channel();
    let start = std::time::Instant::now();
    std::thread::Builder::new().spawn(move || {
        while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
            rx.recv_timeout(Duration::from_millis(80))
        {
            if interrupted() || start.elapsed() >= wait {
                // SAFETY: this thread holds a copy of this operation's unique GUID.
                unsafe {
                    WebAuthNCancelCurrentOperation(&id);
                }
                return;
            }
        }
    })?;
    Ok((id, tx))
}

fn timeout(wait: Duration) -> u32 {
    wait.as_millis().clamp(1, 60000) as u32
}

#[implements("FR-018-AC-6", "FR-018-AC-10", "FR-018-AC-15")]
pub fn create(
    rp: &str,
    principal: &str,
    user_id: &[u8],
    json: &[u8],
    wait: Duration,
    interrupted: fn() -> bool,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let rp = wide(rp)?;
    let name = wide(principal)?;
    let mut id = user_id.to_vec();
    let mut json = json.to_vec();
    let data = client(&mut json)?;
    let relying = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: 1,
        pwszId: rp.as_ptr(),
        pwszName: windows_sys::core::w!("Signet"),
        ..Default::default()
    };
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: 1,
        cbId: id
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        pbId: id.as_mut_ptr(),
        pwszName: name.as_ptr(),
        pwszDisplayName: name.as_ptr(),
        ..Default::default()
    };
    let mut es256 = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: 1,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: -7,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: 1,
        pCredentialParameters: &mut es256,
    };
    let (mut cancel, _monitor) = cancellation(wait, interrupted)?;
    let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: 3,
        pCancellationId: &mut cancel,
        dwTimeoutMilliseconds: timeout(wait),
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    let mut raw = ptr::null_mut();
    // SAFETY: all pointers refer to live buffers for the synchronous call. The
    // returned allocation belongs to WebAuthn and is released after both copies.
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        status(WebAuthNAuthenticatorMakeCredential(
            hwnd, &relying, &user, &params, &data, &opts, &mut raw,
        ))?;
        let result = raw.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        let id = copy(result.pbCredentialId, result.cbCredentialId);
        let auth = copy(result.pbAuthenticatorData, result.cbAuthenticatorData);
        WebAuthNFreeCredentialAttestation(raw);
        Ok((id?, auth?))
    }
}

#[implements("FR-018-AC-7", "FR-018-AC-10", "FR-018-AC-15")]
pub fn assertion(
    rp: &str,
    credential: &[u8],
    json: &[u8],
    wait: Duration,
    interrupted: fn() -> bool,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let rp = wide(rp)?;
    let mut id = credential.to_vec();
    let mut json = json.to_vec();
    let data = client(&mut json)?;
    let mut allowed = WEBAUTHN_CREDENTIAL {
        dwVersion: 1,
        cbId: id
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        pbId: id.as_mut_ptr(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    };
    let (mut cancel, _monitor) = cancellation(wait, interrupted)?;
    let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: 3,
        pCancellationId: &mut cancel,
        dwTimeoutMilliseconds: timeout(wait),
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: 1,
            pCredentials: &mut allowed,
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        ..Default::default()
    };
    let mut raw = ptr::null_mut();
    // SAFETY: all request buffers live until the call returns. Copy the
    // credential, signature and authenticator data before releasing the assertion.
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        status(WebAuthNAuthenticatorGetAssertion(
            hwnd,
            rp.as_ptr(),
            &data,
            &opts,
            &mut raw,
        ))?;
        let result = raw.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        let received = copy(result.Credential.pbId, result.Credential.cbId);
        let sig = copy(result.pbSignature, result.cbSignature);
        let auth = copy(result.pbAuthenticatorData, result.cbAuthenticatorData);
        WebAuthNFreeAssertion(raw);
        if received? != credential {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((sig?, auth?))
    }
}
