// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The one interactive generation or signing child: its terminal, its stderr
//! relay and failure class, its wait limit and its end.
use std::io::{ErrorKind, IsTerminal, Read, Seek, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Longest stderr line compared with the class lines.
const MAX_LINE: usize = 4096;
/// How long the relay may take to drain after the child ended.
const DRAIN: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(10);
/// The signal a terminal interrupt sends.
const SIGINT: i32 = 2;

/// Why OpenSSH said a generation or signing child failed. A class informs the
/// operator and selects no transition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// No security key provider.
    ProviderMissing,
    /// The build has no security key support.
    ProviderUnsupported,
    /// No authenticator answered.
    DeviceNotFound,
    /// The authenticator refused the PIN or the user action.
    PinOrActionRefused,
    /// A key file refused its passphrase.
    KeyFileRefused,
    /// The authenticator does not support the request.
    UnsupportedFeature,
    /// No class line, or two different ones.
    UnknownFailure,
}
impl FailureClass {
    /// The class name of the signing machine's table.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderMissing => "provider_missing",
            Self::ProviderUnsupported => "provider_unsupported",
            Self::DeviceNotFound => "device_not_found",
            Self::PinOrActionRefused | Self::KeyFileRefused => "pin_or_action_refused",
            Self::UnsupportedFeature => "unsupported_feature",
            Self::UnknownFailure => "unknown_failure",
        }
    }
    /// The layer a failure of this class reports.
    pub const fn layer(self) -> ErrorLayer {
        match self {
            Self::ProviderMissing | Self::ProviderUnsupported => ErrorLayer::Provider,
            Self::DeviceNotFound | Self::PinOrActionRefused | Self::UnsupportedFeature => {
                ErrorLayer::Device
            }
            Self::KeyFileRefused => ErrorLayer::Identity,
            Self::UnknownFailure => ErrorLayer::Tool,
        }
    }
    /// What the operator is told.
    pub const fn advice(self) -> &'static str {
        match self {
            Self::ProviderMissing | Self::ProviderUnsupported => {
                "the selected OpenSSH has no security key provider"
            }
            Self::DeviceNotFound => "no matching authenticator answered",
            Self::PinOrActionRefused => {
                "the authenticator refused; a wrong PIN spends one of its retries"
            }
            Self::KeyFileRefused => "the key file passphrase was refused",
            Self::UnsupportedFeature => "the authenticator does not support this request",
            Self::UnknownFailure => "OpenSSH did not say why",
        }
    }
    /// The class of one whole stderr line, without its line ending.
    #[implements("FR-012-AC-6")]
    fn of_line(line: &[u8]) -> Option<Self> {
        match line {
            b"No FIDO SecurityKeyProvider specified" => Some(Self::ProviderMissing),
            b"internal security key support not enabled" => Some(Self::ProviderUnsupported),
            b"Couldn't sign message: device not found"
            | b"Key enrollment failed: device not found" => Some(Self::DeviceNotFound),
            b"Couldn't sign message: incorrect passphrase supplied to decrypt private key" => {
                Some(Self::PinOrActionRefused)
            }
            b"Couldn't sign message: requested feature not supported" => {
                Some(Self::UnsupportedFeature)
            }
            // The quoted path is escaped by OpenSSH, so only the ends match.
            _ if line.starts_with(b"Load key \"")
                && line.ends_with(b"\": incorrect passphrase supplied to decrypt private key") =>
            {
                Some(Self::KeyFileRefused)
            }
            _ => None,
        }
    }
}

/// Classify a stderr stream line by line in a bounded buffer that keeps no text.
#[derive(Debug, Default)]
pub struct Classifier {
    line: Vec<u8>,
    overlong: bool,
    seen: Option<FailureClass>,
    conflicting: bool,
}
impl Classifier {
    /// Take the next bytes as they arrived.
    pub fn push(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if byte == b'\n' {
                self.end_line();
            } else if self.line.len() < MAX_LINE {
                self.line.push(byte);
            } else {
                self.overlong = true;
            }
        }
    }
    fn end_line(&mut self) {
        let line = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
        let found = (!self.overlong)
            .then(|| FailureClass::of_line(line))
            .flatten();
        if let Some(class) = found {
            if self.seen.is_some_and(|seen| seen != class) {
                self.conflicting = true;
            }
            self.seen = Some(class);
        }
        self.line.clear();
        self.overlong = false;
    }
    /// Exactly one distinct class line has that class; otherwise unknown.
    #[implements("FR-012-AC-6")]
    pub fn class(mut self) -> FailureClass {
        self.end_line();
        match self.seen {
            Some(class) if !self.conflicting => class,
            _ => FailureClass::UnknownFailure,
        }
    }
}

/// How one child ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildOutcome {
    /// The operating system did not start it.
    NotSpawned,
    /// It exited; a nonzero exit has a class.
    Exited {
        /// Exit status.
        code: i32,
        /// Class of a nonzero exit.
        class: Option<FailureClass>,
    },
    /// A signal ended it.
    Signalled {
        /// The signal number.
        signal: i32,
    },
    /// The wait limit expired; it and its descendants were killed and reaped.
    TimedOut,
    /// Waiting for it failed.
    Lost,
}
impl ChildOutcome {
    /// The refusal of an attempt that produced no accepted result.
    #[implements("FR-012-AC-6", "FR-006-AC-7", "NFR-001-AC-3")]
    pub fn refusal(self) -> Error {
        match self {
            Self::NotSpawned => Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "OpenSSH could not be started; nothing was signed or generated",
            ),
            Self::Exited { code: 0, .. } => Error::new(
                ErrorCode::AttemptFailed,
                ErrorLayer::Tool,
                "OpenSSH reported success but left no result",
            ),
            Self::Exited { class, .. } => {
                let class = class.unwrap_or(FailureClass::UnknownFailure);
                let mut error = Error::new(
                    ErrorCode::AttemptFailed,
                    class.layer(),
                    format!("OpenSSH failed: {}", class.advice()),
                );
                error
                    .context
                    .insert("failure_class".into(), class.as_str().into());
                error
            }
            Self::Signalled { signal: SIGINT } => Error::new(
                ErrorCode::Cancelled,
                ErrorLayer::Terminal,
                "interrupted at the terminal; whether the device acted is unknown",
            ),
            Self::Signalled { .. } => Error::new(
                ErrorCode::AttemptFailed,
                ErrorLayer::Tool,
                "a signal ended OpenSSH",
            ),
            Self::TimedOut => Error::new(
                ErrorCode::Timeout,
                ErrorLayer::Tool,
                "the wait limit expired; OpenSSH was stopped",
            ),
            Self::Lost => Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Tool,
                "the result of OpenSSH could not be observed",
            ),
        }
    }
}

#[implements("NFR-001-AC-2", "FR-018-AC-5")]
fn controlling_terminal() -> Option<std::fs::File> {
    #[cfg(unix)]
    return std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok();
    #[cfg(windows)]
    return std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .ok()
        .filter(|file| file.is_terminal() && signet_win32::console::local());
    #[cfg(not(any(windows, unix)))]
    None
}

/// Refuse unless OpenSSH can read secrets from a local terminal with echo off:
/// the three standard streams are terminals and the controlling terminal opens.
#[implements("NFR-001-AC-2")]
pub(crate) fn require_local_terminal() -> Result<()> {
    let streams = std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal();
    if streams && controlling_terminal().is_some() {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::Terminal,
        ErrorLayer::Terminal,
        "secret prompts require a local terminal",
    ))
}

/// Run one child with the inherited terminal, relaying its stderr byte for byte
/// to `relay`, until it ends or `deadline` passes.
#[implements("NFR-001-AC-2", "NFR-001-AC-3", "FR-018-AC-5")]
pub(crate) fn run(
    mut command: Command,
    deadline: Instant,
    relay: impl Write + Send + 'static,
) -> ChildOutcome {
    if Instant::now() >= deadline {
        return ChildOutcome::NotSpawned;
    }
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped());
    // A prompt killed while reading leaves echo off.
    let terminal = controlling_terminal().and_then(platform::TerminalModes::save);
    #[cfg(windows)]
    let Ok((child, job)) = signet_win32::console::spawn(&mut command) else {
        return ChildOutcome::NotSpawned;
    };
    #[cfg(not(windows))]
    let Ok(child) = command.spawn() else {
        return ChildOutcome::NotSpawned;
    };
    let mut child = Guarded(child);
    let class = Arc::new(Mutex::new(Classifier::default()));
    let drained = child.0.stderr.take().map(|pipe| {
        let class = Arc::clone(&class);
        let (done, drained) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            forward(pipe, relay, &class);
            // The waiting parent may already have given up.
            let _ = done.send(());
        });
        drained
    });
    let status = loop {
        match child.0.try_wait() {
            Ok(Some(status)) => break Some(Ok(status)),
            Ok(None) if Instant::now() >= deadline => break None,
            Ok(None) => std::thread::sleep(POLL),
            Err(_) => break Some(Err(())),
        }
    };
    if !matches!(status, Some(Ok(_))) {
        platform::kill_tree(&mut child.0);
    }
    #[cfg(windows)]
    drop(job);
    if let Some(drained) = drained {
        // A surviving holder of the pipe cannot hang the parent.
        let _ = drained.recv_timeout(DRAIN);
    }
    if let Some(terminal) = terminal {
        terminal.restore();
    }
    match status {
        None => ChildOutcome::TimedOut,
        Some(Err(())) => ChildOutcome::Lost,
        Some(Ok(status)) => match status.code() {
            Some(code) => {
                let seen =
                    std::mem::take(&mut *class.lock().unwrap_or_else(PoisonError::into_inner));
                ChildOutcome::Exited {
                    code,
                    class: (code != 0).then(|| seen.class()),
                }
            }
            None => platform::signal_of(status).map_or(ChildOutcome::Lost, |signal| {
                ChildOutcome::Signalled { signal }
            }),
        },
    }
}

#[implements("NFR-001-AC-2")]
fn forward(mut pipe: impl Read, mut relay: impl Write, class: &Mutex<Classifier>) {
    let mut buffer = [0u8; 1024];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                let bytes = buffer.get(..count).unwrap_or_default();
                class
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(bytes);
                // A closed terminal must not stop the child from being drained.
                let _ = relay.write_all(bytes);
                let _ = relay.flush();
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// What bounds a noninteractive child.
pub(crate) struct Bounds<'a> {
    /// Most bytes of stdout, and of stderr.
    pub(crate) output: u64,
    /// Whether a child started at this instant has run too long.
    pub(crate) expired: &'a dyn Fn(Instant) -> bool,
    /// Give the child its own process group and end the whole group with it.
    /// It then neither reads the terminal nor receives its interrupt.
    pub(crate) group: bool,
}
/// Run one noninteractive child to its end and return its exit code and output.
/// Every other end stops and reaps it.
#[implements(
    "FR-003-AC-5",
    "FR-011-AC-5",
    "FR-018-AC-5",
    "NFR-001-AC-3",
    "FR-027-AC-3"
)]
pub(crate) fn capture(
    mut command: Command,
    bounds: Bounds<'_>,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
    let refused = |code, message| Error::new(code, ErrorLayer::Tool, message);
    if (bounds.expired)(Instant::now()) {
        return Err(refused(
            ErrorCode::Timeout,
            "the operation deadline expired before the command started",
        ));
    }
    let storage = Error::io_at(ErrorLayer::Tool);
    let mut stdout = tempfile::tempfile().map_err(&storage)?;
    let mut stderr = tempfile::tempfile().map_err(&storage)?;
    command
        .stdout(stdout.try_clone().map_err(&storage)?)
        .stderr(stderr.try_clone().map_err(&storage)?);
    let oversized = || -> Result<bool> {
        Ok(stdout.metadata().map_err(&storage)?.len() > bounds.output
            || stderr.metadata().map_err(&storage)?.len() > bounds.output)
    };
    #[cfg(unix)]
    if bounds.group {
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
    }
    #[cfg(windows)]
    let (child, _job) = signet_win32::console::spawn(&mut command).map_err(&storage)?;
    #[cfg(not(windows))]
    let child = command
        .spawn()
        .map_err(|_| refused(ErrorCode::Unavailable, "the command could not start"))?;
    let _group = platform::Group::of(&child, bounds.group);
    let mut child = Guarded(child);
    let started = Instant::now();
    let status = loop {
        if oversized()? {
            return Err(refused(
                ErrorCode::Oversized,
                "the command exceeded its output bound",
            ));
        }
        if (bounds.expired)(started) {
            return Err(refused(
                ErrorCode::Timeout,
                "the command exceeded its time limit",
            ));
        }
        if let Some(status) = child.0.try_wait().map_err(&storage)? {
            break status;
        }
        std::thread::sleep(POLL);
    };
    if oversized()? {
        return Err(refused(
            ErrorCode::Oversized,
            "the command exceeded its output bound",
        ));
    }
    let read = |file: &mut std::fs::File| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        file.rewind().map_err(&storage)?;
        file.read_to_end(&mut bytes).map_err(&storage)?;
        Ok(bytes)
    };
    Ok((status.code(), read(&mut stdout)?, read(&mut stderr)?))
}

/// Every path out kills what still runs and reaps it.
struct Guarded(Child);
impl Drop for Guarded {
    #[implements("NFR-001-AC-3")]
    fn drop(&mut self) {
        platform::kill_tree(&mut self.0);
        // Reaping an already reaped child reports its saved status.
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
mod platform {
    use std::fs::File;
    use std::os::unix::process::ExitStatusExt;

    use ix_trace_rs::implements;
    use rustix::process::{kill_process, kill_process_group, Pid, Signal};
    use rustix::termios::{tcgetattr, tcsetattr, OptionalActions, Termios};
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    use super::{Child, ExitStatus};

    /// The controlling terminal's modes before a child used it.
    pub(super) struct TerminalModes(File, Termios);
    impl TerminalModes {
        pub(super) fn save(tty: File) -> Option<Self> {
            let modes = tcgetattr(&tty).ok()?;
            Some(Self(tty, modes))
        }
        #[implements("NFR-001-AC-3")]
        pub(super) fn restore(self) {
            // The terminal may be gone; there is then nothing to restore.
            let _ = tcsetattr(&self.0, OptionalActions::Now, &self.1);
        }
    }

    pub(super) fn signal_of(status: ExitStatus) -> Option<i32> {
        status.signal()
    }

    fn send(pid: u32, signal: Signal) {
        if let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
            // The process may already have ended.
            let _ = kill_process(pid, signal);
        }
    }

    /// A child's own process group, ended when dropped.
    pub(super) struct Group(Option<Pid>);
    impl Group {
        pub(super) fn of(child: &Child, own: bool) -> Self {
            Self(
                i32::try_from(child.id())
                    .ok()
                    .and_then(Pid::from_raw)
                    .filter(|_| own),
            )
        }
    }
    impl Drop for Group {
        #[implements("FR-027-AC-3")]
        fn drop(&mut self) {
            if let Some(group) = self.0 {
                // The group usually ended with its leader. Its number stays
                // taken while any member lives.
                let _ = kill_process_group(group, Signal::KILL);
            }
        }
    }

    /// Stop the child and every process it started, until no new one appears,
    /// then kill and reap.
    #[implements("NFR-001-AC-3")]
    pub(super) fn kill_tree(child: &mut Child) {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        let mut tree = vec![child.id()];
        send(child.id(), Signal::STOP);
        let mut system = System::new().ok();
        while let Some(system) = system.as_mut() {
            system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing().without_tasks(),
            );
            let found: Vec<u32> = system
                .processes()
                .values()
                .filter(|process| {
                    process
                        .parent()
                        .is_some_and(|parent| tree.contains(&parent.as_u32()))
                        && !tree.contains(&process.pid().as_u32())
                })
                .map(|process| process.pid().as_u32())
                .collect();
            if found.is_empty() {
                break;
            }
            for pid in found {
                send(pid, Signal::STOP);
                tree.push(pid);
            }
        }
        for pid in tree.into_iter().rev() {
            send(pid, Signal::KILL);
        }
        // The wait only reaps; the kill above already ended it.
        let _ = child.wait();
    }
}

#[cfg(not(unix))]
mod platform {
    use super::{Child, ExitStatus};
    #[cfg(windows)]
    pub(super) use signet_win32::console::TerminalModes;
    #[cfg(not(windows))]
    use std::fs::File;

    #[cfg(not(windows))]
    pub(super) struct TerminalModes;
    #[cfg(not(windows))]
    impl TerminalModes {
        pub(super) fn save(_: File) -> Option<Self> {
            None
        }
        pub(super) fn restore(self) {}
    }
    pub(super) fn signal_of(_: ExitStatus) -> Option<i32> {
        None
    }
    /// The job object of the child ends its descendants on Windows.
    pub(super) struct Group;
    impl Group {
        pub(super) const fn of(_: &Child, _: bool) -> Self {
            Self
        }
    }
    pub(super) fn kill_tree(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }
}
