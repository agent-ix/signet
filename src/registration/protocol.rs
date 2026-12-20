// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use super::memory::LockedBytes;
use super::{failed, Request, WorkerPhase};
use crate::{
    authenticator::AuthenticatorClass,
    keys::{self, KeyRole, KeyType, SignerMode},
    Error, ErrorCode, ErrorLayer, Result,
};
use uuid::Uuid;

pub(super) const MAX_CANDIDATE: usize = 16_384;
pub(super) const MAX_PUBLIC: usize = 8_192;
const BINDING: usize = 38;
const HEADER: usize = BINDING + 3;
const VERSION: u8 = 1;
const MAX_PAYLOAD: usize = MAX_CANDIDATE + MAX_PUBLIC + super::MAX_SECRET + 12;
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const MODES: &[SignerMode] = &[
    SignerMode::Software,
    SignerMode::YubikeyTouch,
    SignerMode::YubikeyUv,
    SignerMode::YubikeyNoTouch,
];
const CLASSES: &[AuthenticatorClass] = &[
    AuthenticatorClass::Software,
    AuthenticatorClass::YubikeyFido2,
    AuthenticatorClass::WindowsHelloTpm,
];

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Kind {
    Start = 1,
    Passphrase = 2,
    Confirm = 3,
    Secret = 4,
    ProviderStarted = 5,
    Pin = 6,
    ProviderDone = 7,
    Candidate = 8,
    Verify = 9,
    Verified = 10,
    DeviceFailure = 11,
    Continue = 12,
    Cancel = 13,
    PinRejected = 14,
}

pub(super) struct Channel<'a> {
    stream: UnixStream,
    binding: [u8; BINDING],
    sequence: u16,
    deadline: Instant,
    cancelled: &'a AtomicBool,
}

impl<'a> Channel<'a> {
    pub(super) fn new(
        stream: UnixStream,
        request: Request,
        phase: WorkerPhase,
        deadline: Instant,
        cancelled: &'a AtomicBool,
    ) -> Result<Self> {
        let mut binding = [0; BINDING];
        binding[0] = VERSION;
        binding[1..17].copy_from_slice(request.attempt.as_bytes());
        binding[17..33].copy_from_slice(request.scope.as_bytes());
        binding[33] = u8::from(request.choice.role() == KeyRole::Companion);
        binding[34] = index(MODES, request.choice.mode())?;
        binding[35] = index(KeyType::ALL, request.choice.key_type())?;
        binding[36] = u8::from(phase == WorkerPhase::Verification);
        binding[37] = index(CLASSES, request.choice.declared_class())?;
        Self::bound(stream, binding, deadline, cancelled)
    }

    fn bound(
        stream: UnixStream,
        binding: [u8; BINDING],
        deadline: Instant,
        cancelled: &'a AtomicBool,
    ) -> Result<Self> {
        stream
            .set_read_timeout(Some(POLL_INTERVAL))
            .map_err(|_| failed())?;
        stream
            .set_write_timeout(Some(POLL_INTERVAL))
            .map_err(|_| failed())?;
        Ok(Self {
            stream,
            binding,
            sequence: 0,
            deadline,
            cancelled,
        })
    }

    pub(super) fn accept(
        stream: UnixStream,
        cancelled: &'a AtomicBool,
    ) -> Result<(Self, Request, WorkerPhase)> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut channel = Self::bound(stream, [0; BINDING], deadline, cancelled)?;
        let mut header = [0; HEADER];
        let payload = channel.read_frame(&mut header)?;
        if header[0] != VERSION
            || header[BINDING..HEADER - 1] != [0, 0]
            || header[HEADER - 1] != Kind::Start as u8
        {
            return Err(failed());
        }
        let role = match header[33] {
            0 => KeyRole::Primary,
            1 => KeyRole::Companion,
            _ => return Err(failed()),
        };
        let mode = *MODES.get(usize::from(header[34])).ok_or_else(failed)?;
        let key_type = *KeyType::ALL
            .get(usize::from(header[35]))
            .ok_or_else(failed)?;
        let phase = match header[36] {
            0 => WorkerPhase::Generation,
            1 => WorkerPhase::Verification,
            _ => return Err(failed()),
        };
        let class = *CLASSES.get(usize::from(header[37])).ok_or_else(failed)?;
        let remaining = Duration::from_millis(u64::from_be_bytes(
            payload.as_slice().try_into().map_err(|_| failed())?,
        ));
        if remaining.is_zero() {
            return Err(timeout());
        }
        let deadline = Instant::now().checked_add(remaining).ok_or_else(timeout)?;
        let request = Request {
            attempt: Uuid::from_slice(&header[1..17]).map_err(|_| failed())?,
            scope: Uuid::from_slice(&header[17..33]).map_err(|_| failed())?,
            choice: keys::admit(mode, class, role, Some(key_type)).map_err(|_| failed())?,
            deadline,
        };
        channel.deadline = deadline;
        channel.binding.copy_from_slice(&header[..BINDING]);
        channel.sequence = 1;
        Ok((channel, request, phase))
    }

    pub(super) const fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(super) fn send(&mut self, kind: Kind, payload: &[u8]) -> Result<()> {
        self.send_parts(kind, &[payload])
    }

    pub(super) fn send_parts(&mut self, kind: Kind, payload: &[&[u8]]) -> Result<()> {
        let size = payload
            .iter()
            .map(|part| part.len())
            .try_fold(0usize, usize::checked_add);
        let Some(size) = size.filter(|&len| len <= MAX_PAYLOAD) else {
            return Err(failed());
        };
        let len = u32::try_from(HEADER + size)
            .map_err(|_| failed())?
            .to_be_bytes();
        let mut header = [0; HEADER];
        header[..BINDING].copy_from_slice(&self.binding);
        header[BINDING..HEADER - 1].copy_from_slice(&self.sequence.to_be_bytes());
        header[HEADER - 1] = kind as u8;
        self.write(&len)?;
        self.write(&header)?;
        for part in payload {
            self.write(part)?;
        }
        self.advance()
    }

    pub(super) fn expect(&mut self, kind: Kind) -> Result<LockedBytes> {
        let (actual, payload) = self.receive()?;
        if actual == kind as u8 {
            Ok(payload)
        } else {
            Err(failed())
        }
    }

    pub(super) fn expect_empty(&mut self, kind: Kind) -> Result<()> {
        self.expect(kind)?
            .is_empty()
            .then_some(())
            .ok_or_else(failed)
    }

    pub(super) fn receive(&mut self) -> Result<(u8, LockedBytes)> {
        let mut header = [0; HEADER];
        let payload = self.read_frame(&mut header)?;
        if header[..BINDING] != self.binding
            || header[BINDING..HEADER - 1] != self.sequence.to_be_bytes()
        {
            return Err(failed());
        }
        self.advance()?;
        if header[HEADER - 1] == Kind::Cancel as u8 && payload.is_empty() {
            return Err(cancelled());
        }
        Ok((header[HEADER - 1], payload))
    }

    fn read_frame(&mut self, header: &mut [u8; HEADER]) -> Result<LockedBytes> {
        let mut length = [0; 4];
        self.read(&mut length)?;
        let len = usize::try_from(u32::from_be_bytes(length)).map_err(|_| failed())?;
        let len = len
            .checked_sub(HEADER)
            .filter(|&len| len <= MAX_PAYLOAD)
            .ok_or_else(failed)?;
        self.read(header)?;
        let mut payload = LockedBytes::new(len).ok_or_else(failed)?;
        self.read(payload.as_mut_slice())?;
        Ok(payload)
    }

    fn advance(&mut self) -> Result<()> {
        self.sequence = self.sequence.checked_add(1).ok_or_else(failed)?;
        Ok(())
    }

    fn read(&mut self, mut buffer: &mut [u8]) -> Result<()> {
        while !buffer.is_empty() {
            self.check()?;
            match self.stream.read(buffer) {
                Ok(0) => return self.channel_failure(),
                Ok(n) => buffer = &mut buffer[n..],
                Err(error) if retry(&error) => (),
                Err(_) => return self.channel_failure(),
            }
        }
        Ok(())
    }

    fn write(&mut self, mut buffer: &[u8]) -> Result<()> {
        while !buffer.is_empty() {
            self.check()?;
            match self.stream.write(buffer) {
                Ok(0) => return self.channel_failure(),
                Ok(n) => buffer = &buffer[n..],
                Err(error) if retry(&error) => (),
                Err(_) => return self.channel_failure(),
            }
        }
        Ok(())
    }

    pub(super) fn check(&self) -> Result<()> {
        check_attempt(self.deadline, self.cancelled)
    }

    fn channel_failure(&self) -> Result<()> {
        self.check()?;
        Err(failed())
    }
}

pub(super) fn check_attempt(deadline: Instant, revoked: &AtomicBool) -> Result<()> {
    if Instant::now() >= deadline {
        Err(timeout())
    } else if revoked.load(Ordering::Acquire) {
        Err(cancelled())
    } else {
        Ok(())
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn index<T: Eq>(items: &[T], value: T) -> Result<u8> {
    items
        .iter()
        .position(|item| *item == value)
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(failed)
}

pub(super) fn cancelled() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        ErrorLayer::Terminal,
        "registration cancelled",
    )
}

pub(super) fn timeout() -> Error {
    Error::new(
        ErrorCode::Timeout,
        ErrorLayer::Tool,
        "the registration attempt expired",
    )
}

pub(super) fn device_failure() -> Error {
    Error::new(
        ErrorCode::AttemptFailed,
        ErrorLayer::Device,
        "the security key didn’t complete registration",
    )
}

pub(super) fn pin_rejected() -> Error {
    Error::new(
        ErrorCode::Identity,
        ErrorLayer::Device,
        "the security key rejected the PIN",
    )
}

/// One SSH wire string, retaining the following bytes in the same slice.
pub(super) fn string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(u32::from_be_bytes(input.get(..4)?.try_into().ok()?)).ok()?;
    let (field, rest) = input.get(4..)?.split_at_checked(len)?;
    *input = rest;
    Some(field)
}

pub(super) fn put_string(output: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    output.extend_from_slice(
        &u32::try_from(bytes.len())
            .map_err(|_| failed())?
            .to_be_bytes(),
    );
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests;
