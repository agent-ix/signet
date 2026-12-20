// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::net::Shutdown;

use ix_trace_rs::trace;

use super::*;
use crate::enrollment::EnrollmentRoute;

fn request() -> Request {
    let plan = EnrollmentRoute::new(SignerMode::Software)
        .plan("protocol-contract")
        .unwrap();
    Request {
        attempt: Uuid::from_u128(1),
        scope: Uuid::from_u128(2),
        choice: *plan.keys().primary(),
        timeout: Duration::from_secs(2),
    }
}

fn channels(cancelled: &AtomicBool) -> (Channel<'_>, Channel<'_>) {
    let request = request();
    let deadline = Instant::now() + request.timeout;
    let (one, two) = UnixStream::pair().unwrap();
    (
        Channel::new(one, request, WorkerPhase::Generation, deadline, cancelled).unwrap(),
        Channel::new(two, request, WorkerPhase::Generation, deadline, cancelled).unwrap(),
    )
}

#[test]
#[trace("FR-004-AC-28", "NFR-001-AC-4")]
fn every_changed_binding_byte_and_wrong_sequence_refuses() {
    let cancelled = AtomicBool::new(false);
    for byte in 0..BINDING {
        for bit in 0..u8::BITS {
            let (mut sender, mut receiver) = channels(&cancelled);
            sender.binding[byte] ^= 1 << bit;
            sender.send(Kind::Passphrase, &[]).unwrap();
            assert_eq!(
                receiver.expect_empty(Kind::Passphrase).unwrap_err().code,
                ErrorCode::AttemptFailed,
                "binding byte {byte}, bit {bit}"
            );
        }
    }
    for sequence in [1, u16::MAX] {
        let (mut sender, mut receiver) = channels(&cancelled);
        sender.sequence = sequence;
        let _ = sender.send(Kind::Passphrase, &[]);
        assert_eq!(
            receiver.expect_empty(Kind::Passphrase).unwrap_err().code,
            ErrorCode::AttemptFailed
        );
    }
}

#[test]
#[trace("NFR-001-AC-4")]
fn invalid_wire_lengths_truncated_frames_and_wrong_frame_types_refuse() {
    let cancelled = AtomicBool::new(false);
    let header = u32::try_from(HEADER).unwrap();
    let max = u32::try_from(HEADER + MAX_PAYLOAD).unwrap();
    for length in [0, header - 1, max + 1, u32::MAX] {
        let (mut sender, mut receiver) = channels(&cancelled);
        sender.stream.write_all(&length.to_be_bytes()).unwrap();
        assert_eq!(
            receiver.expect(Kind::Secret).err().unwrap().code,
            ErrorCode::AttemptFailed,
            "length {length}"
        );
    }
    for surviving in 0..HEADER {
        let (mut sender, mut receiver) = channels(&cancelled);
        sender.stream.write_all(&header.to_be_bytes()).unwrap();
        sender.stream.write_all(&[0; HEADER][..surviving]).unwrap();
        sender.stream.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            receiver.expect(Kind::Secret).err().unwrap().code,
            ErrorCode::AttemptFailed,
            "truncated after {surviving} bytes"
        );
    }
    let (mut sender, mut receiver) = channels(&cancelled);
    sender.send(Kind::Confirm, &[]).unwrap();
    assert_eq!(
        receiver.expect(Kind::Secret).err().unwrap().code,
        ErrorCode::AttemptFailed
    );
}

#[test]
#[trace("FR-004-AC-28", "NFR-001-AC-4")]
fn launch_gate_validates_protocol_and_separates_explicit_cancel_from_eof() {
    let cancelled = AtomicBool::new(false);
    let req = request();
    let deadline = Instant::now() + req.timeout;
    for (offset, invalid) in [(0, 2), (33, 2), (34, 255), (35, 255), (36, 2), (37, 255)] {
        let (outgoing, incoming) = UnixStream::pair().unwrap();
        let mut sender = Channel::new(
            outgoing,
            req,
            WorkerPhase::Verification,
            deadline,
            &cancelled,
        )
        .unwrap();
        sender.binding[offset] = invalid;
        sender.send(Kind::Start, &500u64.to_be_bytes()).unwrap();
        assert!(
            Channel::accept(incoming, &cancelled).is_err(),
            "gate byte {offset}"
        );
    }
    let (outgoing, incoming) = UnixStream::pair().unwrap();
    let mut broker = Channel::new(
        outgoing,
        req,
        WorkerPhase::Verification,
        deadline,
        &cancelled,
    )
    .unwrap();
    broker.send(Kind::Start, &500u64.to_be_bytes()).unwrap();
    let (mut worker, observed, phase) = Channel::accept(incoming, &cancelled).unwrap();
    assert_eq!(observed.attempt, req.attempt);
    assert_eq!(observed.scope, req.scope);
    assert_eq!(observed.choice, req.choice);
    assert_eq!(phase, WorkerPhase::Verification);
    broker.send(Kind::Verify, b"synthetic frame").unwrap();
    assert_eq!(
        worker.expect(Kind::Verify).unwrap().as_slice(),
        b"synthetic frame"
    );
    worker.send(Kind::Cancel, &[]).unwrap();
    assert_eq!(
        broker.expect(Kind::Verified).err().unwrap().code,
        ErrorCode::Cancelled
    );

    let (outgoing, incoming) = UnixStream::pair().unwrap();
    drop(outgoing);
    assert!(Channel::accept(incoming, &cancelled).is_err());
}
