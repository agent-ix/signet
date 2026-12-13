// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Read-only OS observations for FR-018. Never issue a credential or an authorization.
use ix_trace_rs::implements;
use serde::Serialize;

use crate::openssh::OpenSsh;

// Qualification model only. A model transition never enables an OS signing route.
#[cfg(any(test, kani))]
mod attempt;

/// A system observation independent of OpenSSH and the signing capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Probe {
    /// The service reports a device or account verification method.
    Available,
    /// No device reported.
    Absent,
    /// Account setup is incomplete.
    NotConfigured,
    /// Local policy prohibits verification.
    Disabled,
    /// The system is busy.
    Busy,
    /// The probe could not establish the result.
    Unknown,
}

/// A platform verifier does not establish key provenance or a particular gesture.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum LocalVerification {
    /// OS-managed account verification, including PIN-only accounts.
    Windows {
        /// Result of the account availability query.
        hello: Probe,
    },
    /// Separate reader enumeration and TPM resource manager observations.
    Linux {
        /// Reader visibility through fprintd.
        fingerprint: Probe,
        /// Kernel resource manager device node presence only.
        tpm: Probe,
    },
}

#[implements("FR-018-AC-16")]
pub(super) fn inspect(_tool: &OpenSsh) -> Option<LocalVerification> {
    #[cfg(windows)]
    return Some(LocalVerification::Windows { hello: hello() });
    #[cfg(target_os = "linux")]
    return Some(LocalVerification::Linux {
        fingerprint: fingerprint(_tool),
        tpm: tpm(),
    });
    #[cfg(not(any(windows, target_os = "linux")))]
    None
}

#[cfg(windows)]
#[implements("FR-018-AC-15", "FR-018-AC-16")]
fn hello() -> Probe {
    use std::time::{Duration, Instant};
    use windows::Security::Credentials::UI::UserConsentVerifier;
    use windows_future::AsyncStatus;

    let deadline = Instant::now() + Duration::from_secs(2);
    let Ok(check) = UserConsentVerifier::CheckAvailabilityAsync() else {
        return Probe::Unknown;
    };
    loop {
        match check.Status() {
            Ok(AsyncStatus::Completed) if Instant::now() < deadline => break,
            Ok(AsyncStatus::Started) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = check.Cancel();
                return Probe::Unknown;
            }
        }
    }
    check.GetResults().map_or(Probe::Unknown, availability)
}

#[cfg(windows)]
#[implements("FR-018-AC-16")]
fn availability(
    value: windows::Security::Credentials::UI::UserConsentVerifierAvailability,
) -> Probe {
    use windows::Security::Credentials::UI::UserConsentVerifierAvailability as Availability;
    match value {
        Availability::Available => Probe::Available,
        Availability::DeviceNotPresent => Probe::Absent,
        Availability::NotConfiguredForUser => Probe::NotConfigured,
        Availability::DisabledByPolicy => Probe::Disabled,
        Availability::DeviceBusy => Probe::Busy,
        _ => Probe::Unknown,
    }
}

#[cfg(target_os = "linux")]
#[implements("FR-018-AC-16")]
fn tpm() -> Probe {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata("/dev/tpmrm0") {
        Ok(meta) if meta.file_type().is_char_device() => Probe::Available,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::Absent,
        _ => Probe::Unknown,
    }
}

#[cfg(target_os = "linux")]
#[implements("FR-018-AC-16")]
fn fingerprint(tool: &OpenSsh) -> Probe {
    use std::process::{Command, Stdio};
    use std::time::Duration;
    // Query the running service only. Do not open a reader or activate the daemon.
    let mut command = Command::new("/usr/bin/busctl");
    command.env_clear().stdin(Stdio::null()).args([
        "--system",
        "--auto-start=no",
        "--allow-interactive-authorization=no",
        "--timeout=1s",
        "--json=short",
        "call",
        "net.reactivated.Fprint",
        "/net/reactivated/Fprint/Manager",
        "net.reactivated.Fprint.Manager",
        "GetDevices",
    ]);
    match tool
        .clone()
        .with_limits(Duration::from_secs(2), 16_384)
        .capture(command)
    {
        Ok((Some(0), bytes, _)) => readers(&bytes),
        _ => Probe::Unknown,
    }
}

#[cfg(any(target_os = "linux", test))]
#[implements("FR-018-AC-16")]
fn readers(bytes: &[u8]) -> Probe {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Devices<'a> {
        #[serde(rename = "type")]
        signature: &'a str,
        #[serde(borrow)]
        data: [Vec<&'a str>; 1],
    }
    let Ok(Devices {
        signature: "ao",
        data: [paths],
    }) = serde_json::from_slice(bytes)
    else {
        return Probe::Unknown;
    };
    if paths.is_empty() {
        return Probe::Absent;
    }
    if paths.iter().all(|path| {
        path.strip_prefix("/net/reactivated/Fprint/Device/")
            .is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
    }) {
        Probe::Available
    } else {
        Probe::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;

    #[cfg(windows)]
    #[test]
    #[trace("FR-018-AC-3", "FR-018-AC-4", "FR-018-AC-5", "FR-018-AC-19")]
    fn unqualified_windows_stops_before_storage_or_a_prompt() {
        use crate::{
            attempt, enrollment::EnrollmentRoute, identity::LocalPolicy, keys::SignerMode,
            workflow, ErrorCode,
        };
        assert_eq!(
            attempt::require_local_terminal().unwrap_err().code,
            ErrorCode::Terminal
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh-keygen.exe");
        std::fs::write(&path, []).unwrap();
        let tool = OpenSsh::new(&path).unwrap();
        let root = dir.path().join("sessions");
        let policy = LocalPolicy::new(&dir.path().join("policy"));
        let plan = EnrollmentRoute::new(SignerMode::Software)
            .plan("alice")
            .unwrap();
        assert!(matches!(
            workflow::begin_enrollment(&root, &tool, &plan, &policy, None),
            Err(error) if error.code == ErrorCode::Unqualified
        ));
        assert!(!root.try_exists().unwrap());
        assert!(!policy.directory().try_exists().unwrap());
    }

    #[cfg(windows)]
    #[test]
    #[trace("FR-018-AC-16", "NFR-002-AC-2")]
    fn windows_account_status_is_conservative_for_unknown_values() {
        use windows::Security::Credentials::UI::UserConsentVerifierAvailability as Status;
        for (status, expected) in [
            (Status::Available, Probe::Available),
            (Status::DeviceNotPresent, Probe::Absent),
            (Status::NotConfiguredForUser, Probe::NotConfigured),
            (Status::DisabledByPolicy, Probe::Disabled),
            (Status::DeviceBusy, Probe::Busy),
            (Status(i32::MAX), Probe::Unknown),
        ] {
            assert_eq!(availability(status), expected);
        }
    }

    #[test]
    #[trace("FR-018-AC-16", "NFR-002-AC-2")]
    fn only_complete_device_arrays_establish_reader_visibility() {
        assert_eq!(readers(br#"{"type":"ao","data":[[]]}"#), Probe::Absent);
        assert_eq!(readers(br#"{"type":"ao","data":[["/net/reactivated/Fprint/Device/0","/net/reactivated/Fprint/Device/1"]]}"#), Probe::Available);
        for output in [
            "",
            "null",
            "{}",
            r#"{"type":"as","data":[[]]}"#,
            r#"{"type":"ao","data":[[],[]]}"#,
            r#"{"type":"ao","data":[["/"]]}"#,
            r#"{"type":"ao","data":[["/net/reactivated/Fprint/Device/0","bad"]]}"#,
            r#"{"type":"ao","data":[[]],"extra":0}"#,
            r#"{"type":"ao","data":[[]],"data":[[]]}"#,
        ] {
            assert_eq!(readers(output.as_bytes()), Probe::Unknown, "{output}");
        }
    }
}
