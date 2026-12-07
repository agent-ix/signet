// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What a test scripts and what the fake provider records. Tests write the
//! scenario and read the journal; the provider reads and writes the same types.
use std::{
    io::Write,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

/// Scenario file name, in the installation directory beside `bin`.
pub const SCENARIO_FILE: &str = "scenario.json";
/// Milliseconds the stand-in waits before it runs the tool; absent for no wait.
pub const DELAY_FILE: &str = "delay-ms";
/// Journal file name, beside the scenario.
pub const JOURNAL_FILE: &str = "journal.jsonl";
/// Variable the stand-in uses to tell the provider where the scenario is.
pub const SCENARIO_ENV: &str = "SIGNET_FIDO_SCENARIO";

/// Whether an authenticator is there to answer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Device {
    /// One authenticator is plugged in.
    Present,
    /// No authenticator is plugged in.
    Absent,
    /// The authenticator is pulled out while it waits for the user.
    RemovedDuringOperation,
    /// The authenticator never answers.
    Unresponsive,
}

/// PIN state of the authenticator. The values are fixtures, not secrets.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pin {
    /// No PIN has been set.
    NotSet,
    /// This PIN is accepted and every other is wrong.
    Set(String),
    /// The retry counter is used up.
    Blocked,
}

/// Protocol the authenticator speaks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// CTAP2, with PIN and user verification.
    Fido2,
    /// CTAP1 only: touch and ECDSA keys, no PIN, whatever `pin` says.
    U2fOnly,
}

/// What the user does when asked to touch.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Touch {
    /// The authenticator is touched.
    Granted,
    /// The user refuses the action.
    Declined,
    /// Nobody touches it before the authenticator gives up.
    TimedOut,
}

/// One authenticator's scripted behaviour, read afresh on every provider call.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Presence of the authenticator.
    pub device: Device,
    /// Protocol it speaks.
    pub protocol: Protocol,
    /// Which authenticator is plugged in; a key works only with its maker.
    pub authenticator: String,
    /// PIN state.
    pub pin: Pin,
    /// The user's answer to a touch request.
    pub touch: Touch,
    /// Flag byte a signature reports in place of the honest one.
    pub reported_flags: Option<u8>,
    /// Sign other data than asked, so the signature does not verify.
    pub corrupt_signature: bool,
}

impl Default for Scenario {
    /// A cooperative authenticator with PIN `123456`.
    fn default() -> Self {
        Self {
            device: Device::Present,
            protocol: Protocol::Fido2,
            authenticator: "primary".into(),
            pin: Pin::Set("123456".into()),
            touch: Touch::Granted,
            reported_flags: None,
            corrupt_signature: false,
        }
    }
}

impl Scenario {
    /// Replace the scenario of an installation.
    pub fn write(&self, installation: &Path) -> std::io::Result<()> {
        std::fs::write(installation.join(SCENARIO_FILE), serde_json::to_vec(self)?)
    }

    /// Read a scenario file; an unreadable or unknown field is an error.
    pub fn read(path: &Path) -> std::io::Result<Self> {
        Ok(serde_json::from_slice(&std::fs::read(path)?)?)
    }
}

/// Which provider entry point OpenSSH called.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// `sk_enroll`.
    Enroll,
    /// `sk_sign`.
    Sign,
}

/// Why the fake refused, or did not answer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// No authenticator holds the credential or none is plugged in.
    NoDevice,
    /// Another authenticator was asked for a credential it does not hold.
    ForeignCredential,
    /// A PIN is needed and none was given.
    PinMissing,
    /// The PIN given is not the authenticator's.
    PinWrong,
    /// The PIN retry counter is used up.
    PinBlocked,
    /// User verification was asked of an authenticator with no PIN.
    PinNotSet,
    /// The user declined.
    TouchDeclined,
    /// The touch request expired on the authenticator.
    TouchTimedOut,
    /// The authenticator was removed during the operation.
    Removed,
    /// The authenticator never answers; journalled before the wait begins.
    Unresponsive,
    /// An algorithm or request the authenticator or the fake does not support.
    Unsupported,
}

/// One provider call.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    /// Entry point.
    pub operation: Operation,
    /// Flag byte OpenSSH asked for.
    pub request_flags: u8,
    /// Whether OpenSSH passed a PIN; the PIN itself is never recorded.
    pub pin_given: bool,
    /// `None` for success.
    pub failure: Option<Failure>,
    /// Flag byte of a produced signature.
    pub reported_flags: Option<u8>,
    /// Process the provider was loaded into.
    pub pid: u32,
}

fn journal_path(scenario: &Path) -> PathBuf {
    scenario.with_file_name(JOURNAL_FILE)
}

/// Append one entry to the journal beside `scenario`.
pub fn record(scenario: &Path, entry: &JournalEntry) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path(scenario))?
        .write_all(&line)
}

/// Every entry recorded for an installation, oldest first.
pub fn journal(installation: &Path) -> std::io::Result<Vec<JournalEntry>> {
    let text = match std::fs::read_to_string(installation.join(JOURNAL_FILE)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    text.lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}
