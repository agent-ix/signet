// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Fixed system socket. Each connection carries exactly one bounded exchange.
use super::{invalid, unavailable, Reference, Result};
use crate::{Error, ErrorCode, ErrorLayer};
use base64::{engine::general_purpose::STANDARD, Engine};
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::unix::{
    fs::{FileTypeExt, MetadataExt},
    net::UnixStream,
};
use std::time::Duration;
use uuid::Uuid;

#[cfg(feature = "fingerprint-broker")]
pub mod broker;

const SOCKET: &str = "/run/signet-fingerprint.sock";
const LIMIT: usize = 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
enum Operation {
    Enroll { principal: String, id: Uuid },
    Sign { id: Uuid, payload: String },
}
#[derive(Deserialize, Serialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
enum Reply {
    Point(Vec<u8>),
    Signature(Vec<u8>),
    Refused,
    TimedOut,
    Failed,
}

#[implements("FR-018-AC-8")]
fn send(mut out: impl Write, message: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    if bytes.len() > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(&bytes)?;
    out.flush()
}

#[implements("FR-018-AC-8")]
fn receive<T: serde::de::DeserializeOwned>(mut input: impl Read) -> io::Result<T> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let n = u32::from_be_bytes(header) as usize;
    if n > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; n];
    input.read_exact(&mut data)?;
    Ok(serde_json::from_slice(&data)?)
}

#[implements("FR-018-AC-1", "FR-018-AC-3")]
pub(super) fn available() -> bool {
    std::fs::symlink_metadata("/dev/tpmrm0").is_ok_and(|m| m.file_type().is_char_device())
        && std::fs::symlink_metadata(SOCKET)
            .is_ok_and(|m| m.uid() == 0 && m.file_type().is_socket() && m.mode() & 7 == 0)
        && rustix::fs::access(SOCKET, rustix::fs::Access::WRITE_OK).is_ok()
}

#[implements("FR-018-AC-8", "FR-018-AC-11")]
fn exchange(op: Operation, wait: Duration) -> Result<Reply> {
    if !available() {
        return Err(unavailable());
    }
    let stream = UnixStream::connect(SOCKET).map_err(|_| unavailable())?;
    if rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|_| unavailable())?
        .uid
        .as_raw()
        != 0
    {
        return Err(invalid());
    }
    stream
        .set_write_timeout(Some(wait))
        .map_err(|_| unavailable())?;
    stream
        .set_read_timeout(Some(wait))
        .map_err(|_| unavailable())?;
    send(&stream, &op).map_err(|_| unavailable())?;
    // A native scan owns no terminal child. Closing this stream revokes it.
    let started = std::time::Instant::now();
    loop {
        super::remaining(super::interrupted(), wait.saturating_sub(started.elapsed()))?;
        match rustix::net::recv(
            &stream,
            &mut [0u8; 1],
            rustix::net::RecvFlags::DONTWAIT | rustix::net::RecvFlags::PEEK,
        ) {
            Ok(_) => break,
            Err(rustix::io::Errno::AGAIN) => std::thread::sleep(Duration::from_millis(60)),
            Err(_) => return Err(unavailable()),
        }
    }
    provider_reply(receive(&stream).map_err(|_| unavailable())?)
}

#[implements("FR-018-AC-11")]
fn provider_reply(reply: Reply) -> Result<Reply> {
    match reply {
        Reply::Failed => Err(unavailable()),
        Reply::TimedOut => Err(super::timed_out()),
        Reply::Refused => Err(Error::new(
            ErrorCode::Presence,
            ErrorLayer::Provider,
            "Fingerprint verification refused. Check your enrolled fingers and try again.",
        )),
        ok => Ok(ok),
    }
}

#[implements("FR-018-AC-6")]
pub(super) fn create(principal: &str, wait: Duration) -> Result<(Vec<u8>, Vec<u8>)> {
    let id = Uuid::new_v4();
    match exchange(
        Operation::Enroll {
            principal: principal.into(),
            id,
        },
        wait,
    )? {
        Reply::Point(point) => Ok((id.as_bytes().to_vec(), point)),
        _ => Err(invalid()),
    }
}
#[implements("FR-018-AC-9")]
pub(super) fn sign(key: &Reference, data: &[u8], wait: Duration) -> Result<Vec<u8>> {
    let id = Uuid::from_slice(&key.credential).map_err(|_| invalid())?;
    match exchange(
        Operation::Sign {
            id,
            payload: STANDARD.encode(data),
        },
        wait,
    )? {
        Reply::Signature(sig) => Ok(sig),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;

    #[test]
    #[trace("FR-018-AC-11")]
    fn broker_expiry_is_distinct_from_rejection_and_provider_loss() {
        for (reply, code) in [
            (Reply::TimedOut, ErrorCode::Timeout),
            (Reply::Refused, ErrorCode::Presence),
            (Reply::Failed, ErrorCode::Unavailable),
        ] {
            let mut frame = Vec::new();
            send(&mut frame, &reply).unwrap();
            let error = provider_reply(receive(frame.as_slice()).unwrap()).unwrap_err();
            assert_eq!(error.code, code);
        }
    }

    #[test]
    #[trace("FR-018-AC-8", "FR-018-AC-11")]
    fn incomplete_oversize_and_wrong_direction_frames_fail_closed() {
        let mut buf = Vec::new();
        send(&mut buf, &Reply::Refused).unwrap();
        for end in 0..buf.len() {
            assert!(receive::<Reply>(&buf[..end]).is_err());
        }
        assert!(receive::<Reply>(u32::MAX.to_be_bytes().as_slice()).is_err());
        assert!(receive::<Operation>(buf.as_slice()).is_err());
        assert_eq!(receive::<Reply>(buf.as_slice()).unwrap(), Reply::Refused);
    }
}
