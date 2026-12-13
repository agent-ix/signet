// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Native signing after durable admission. No private credential in a request.
use crate::attempt::ChildOutcome;
use crate::keys::{KeyRole, SignerMode};
use crate::session::{self, Session};
use crate::workflow::SignSelection;
use crate::{Error, ErrorCode, ErrorLayer, Result};
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "linux", feature = "cli"))]
pub(crate) static SIMULATED: std::sync::OnceLock<SignerMode> = std::sync::OnceLock::new();
mod wire;
#[cfg(all(target_os = "linux", feature = "fingerprint-broker"))]
pub use linux::broker::serve;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    mode: SignerMode,
    principal: String,
    credential: Vec<u8>,
    point: Vec<u8>,
}

#[implements("FR-018-AC-2", "FR-018-AC-15")]
pub(crate) fn instruction(mode: SignerMode) -> Option<&'static str> {
    match mode {
        SignerMode::LinuxFingerprint => Some("Scan your enrolled finger on the local reader."),
        SignerMode::WindowsHello => Some(
            "Approve in Windows Hello. Use your PIN, face or fingerprint in the Windows dialog.",
        ),
        _ => None,
    }
}

fn interrupted() -> bool {
    #[cfg(feature = "cli")]
    return crate::interrupt::interrupted();
    #[cfg(not(feature = "cli"))]
    false
}

#[implements("FR-018-AC-11")]
fn remaining(stopped: bool, wait: Duration) -> Result<Duration> {
    if stopped {
        Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Provider,
            "Platform operation interrupted",
        ))
    } else if wait.is_zero() {
        Err(timed_out())
    } else {
        Ok(wait)
    }
}

#[implements("FR-018-AC-11")]
fn timed_out() -> Error {
    Error::new(
        ErrorCode::Timeout,
        ErrorLayer::Provider,
        "Platform operation timed out",
    )
}

#[implements("FR-018-AC-11")]
fn budget_until(deadline: Instant) -> impl Fn() -> Result<Duration> + Copy {
    move || {
        remaining(
            interrupted(),
            deadline.saturating_duration_since(Instant::now()),
        )
    }
}

// A provider may report cancellation in response to our own interrupt or
// deadline. Preserve that cause before interpreting its return value.
#[implements("FR-018-AC-11")]
fn dispatch<T>(
    mut budget: impl FnMut() -> Result<Duration>,
    call: impl FnOnce(Duration) -> Result<T>,
) -> Result<T> {
    let reply = call(budget()?);
    budget()?;
    reply
}

fn invalid() -> Error {
    Error::new(
        ErrorCode::Identity,
        ErrorLayer::Provider,
        "Platform credential or signature does not match the enrolled identity",
    )
}
fn unavailable() -> Error {
    Error::new(
        ErrorCode::Unavailable,
        ErrorLayer::Provider,
        "Platform signing is unavailable. Check the local provider and account settings.",
    )
}

#[implements("FR-018-AC-1", "FR-018-AC-3")]
pub(crate) fn available(mode: SignerMode) -> bool {
    #[cfg(all(test, target_os = "linux", feature = "cli"))]
    if SIMULATED.get() == Some(&mode) {
        return true;
    }
    match mode {
        #[cfg(target_os = "linux")]
        SignerMode::LinuxFingerprint => linux::available(),
        #[cfg(windows)]
        SignerMode::WindowsHello => signet_win32::available(),
        _ => false,
    }
}

#[implements("FR-018-AC-6")]
pub(crate) fn reference(
    path: &Path,
    mode: SignerMode,
    principal: &str,
    public: &[u8],
) -> Result<()> {
    read(path, mode, principal, public).map(drop)
}
#[implements("FR-018-AC-6")]
fn read(path: &Path, mode: SignerMode, principal: &str, public: &[u8]) -> Result<Reference> {
    let bytes = session::read_private(path, ErrorLayer::Identity)?;
    if bytes.len() > 8192 {
        return Err(invalid());
    }
    let key: Reference = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if key.mode != mode
        || key.principal != principal
        || key.credential.is_empty()
        || key.credential.len() > 1024
        || wire::line(&key.point, mode == SignerMode::WindowsHello)? != public
    {
        return Err(invalid());
    }
    Ok(key)
}

#[cfg(windows)]
#[implements("FR-018-AC-11")]
fn hello_error(error: std::io::Error) -> Error {
    match error.raw_os_error().map(|code| code as u32) {
        Some(0x800704c7 | 0x80090036) => Error::new(
            ErrorCode::Cancelled,
            ErrorLayer::Provider,
            "Windows Hello was cancelled",
        ),
        Some(0x800705b4) => Error::new(
            ErrorCode::Timeout,
            ErrorLayer::Provider,
            "Windows Hello timed out",
        ),
        _ => unavailable(),
    }
}

#[implements("FR-018-AC-6", "FR-018-AC-10", "FR-018-AC-11")]
pub(crate) fn enroll(session: &Session, mode: SignerMode, deadline: Instant) -> Result<()> {
    let principal = &session.record().enrolling()?.principal;
    let budget = budget_until(deadline);
    let (credential, point) = dispatch(budget, |wait| {
        if let Some(text) = instruction(mode) {
            eprintln!("{text}");
        }
        create(mode, principal, wait)
    })?;
    let key = Reference {
        mode,
        principal: principal.clone(),
        credential,
        point,
    };
    let public = wire::line(&key.point, mode == SignerMode::WindowsHello)?;
    let bytes = serde_json::to_vec(&key).map_err(|_| invalid())?;
    budget()?;
    session::write_new(
        &session.key_path(KeyRole::Primary),
        &bytes,
        ErrorLayer::Identity,
    )?;
    session::write_new(
        &session.public_path(KeyRole::Primary),
        &public,
        ErrorLayer::Identity,
    )
}
#[implements("FR-018-AC-6")]
fn create(
    mode: SignerMode,
    _principal: &str,
    _wait: std::time::Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    #[cfg(all(test, target_os = "linux", feature = "cli"))]
    if SIMULATED.get() == Some(&mode) {
        return Ok((vec![42; 16], tests::fixture().1));
    }
    match mode {
        #[cfg(target_os = "linux")]
        SignerMode::LinuxFingerprint => linux::create(_principal, _wait),
        #[cfg(windows)]
        SignerMode::WindowsHello => {
            let json = wire::client("create", uuid::Uuid::new_v4().as_bytes());
            let (id, auth) = signet_win32::create(
                wire::RP,
                _principal,
                uuid::Uuid::new_v4().as_bytes(),
                &json,
                _wait,
                interrupted,
            )
            .map_err(hello_error)?;
            let point = wire::registration(&auth, &id)?;
            Ok((id, point))
        }
        _ => Err(unavailable()),
    }
}

#[implements("FR-018-AC-7", "FR-018-AC-10", "FR-018-AC-11")]
pub(crate) fn sign(selection: &SignSelection, payload: &Path, deadline: Instant) -> Result<()> {
    let data = selection.signing_bytes();
    let request = crate::statement::Request::decode(data)?;
    let key = read(
        selection.handle(),
        selection.mode(),
        &request.statement().fields().principal,
        selection.public_key(),
    )?;
    let budget = budget_until(deadline);
    if session::read_private(payload, ErrorLayer::Session)? != data {
        return Err(invalid());
    }
    let (der, auth) = dispatch(budget, |wait| {
        if let Some(text) = instruction(key.mode) {
            eprintln!("{text}");
        }
        invoke(&key, data, selection.namespace(), wait)
    })?;
    let bytes = wire::signature(
        &key.point,
        data,
        selection.namespace(),
        &der,
        auth.as_deref(),
    )?;
    budget()?;
    session::write_new(
        &crate::openssh::signature_path(payload),
        &bytes,
        ErrorLayer::Session,
    )
}

#[implements("FR-018-AC-7")]
fn invoke(
    key: &Reference,
    _data: &[u8],
    _namespace: &str,
    _wait: std::time::Duration,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    #[cfg(all(test, target_os = "linux", feature = "cli"))]
    if SIMULATED.get() == Some(&key.mode) {
        return tests::assertion(key, _data, _namespace);
    }
    match key.mode {
        #[cfg(target_os = "linux")]
        SignerMode::LinuxFingerprint => Ok((linux::sign(key, _data, _wait)?, None)),
        #[cfg(windows)]
        SignerMode::WindowsHello => {
            let client = wire::client("get", &wire::input(_data, _namespace)?);
            let (der, auth) =
                signet_win32::assertion(wire::RP, &key.credential, &client, _wait, interrupted)
                    .map_err(hello_error)?;
            Ok((der, Some(auth)))
        }
        _ => Err(unavailable()),
    }
}

/// Preserve uncertain completion on provider loss, timeouts or storage faults.
#[implements("FR-018-AC-11")]
pub(crate) fn outcome(result: &Result<()>) -> ChildOutcome {
    match result {
        Ok(()) => ChildOutcome::Exited {
            code: 0,
            class: None,
        },
        Err(e)
            if matches!(
                e.code,
                ErrorCode::Cancelled | ErrorCode::BiometricLockout | ErrorCode::Presence
            ) =>
        {
            ChildOutcome::Exited {
                code: 1,
                class: Some(crate::attempt::FailureClass::UnknownFailure),
            }
        }
        Err(_) => ChildOutcome::Lost,
    }
}

#[implements("FR-018-AC-10", "FR-018-AC-12")]
pub(crate) fn check(
    mode: SignerMode,
    role: KeyRole,
    payload: &[u8],
    namespace: &str,
    sig: &[u8],
) -> Result<()> {
    if mode == SignerMode::WindowsHello && role == KeyRole::Primary {
        wire::check_hello(payload, namespace, sig).map_err(|_| {
            Error::new(
                ErrorCode::Signature,
                ErrorLayer::Provider,
                "Windows assertion does not match the requested operation or relying party",
            )
        })?;
    }
    Ok(())
}
