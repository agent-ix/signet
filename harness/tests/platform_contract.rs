// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! ADR-007 qualification models. Public deterministic fixtures, no native
//! transport, OS credentials or production wire format. See PM-265..PM-270.
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use ix_trace_rs::trace;
use sha2::{Digest, Sha256};

const INPUT: &[u8] = b"reviewed request, primary namespace";
const OTHER: &[u8] = b"other request";
const DEADLINE: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Operation(u64);

mod linux {
    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Claim {
        account: u32,
        reader: u32,
        service_owner: u32,
        operation: Operation,
    }

    const REQUEST: Claim = Claim {
        account: 1001,
        reader: 2,
        service_owner: 17,
        operation: Operation(41),
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Scan {
        Claimed(Claim),
        Scanning(Claim, Command),
        Closed,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Outcome {
        Matched,
        Declined,
        Locked,
        Cancelled,
        Disconnected,
    }

    /// One reader. The account comes from the authenticated connection.
    struct Broker {
        authority: SigningKey,
        scan: Scan,
        last: Operation,
    }

    impl Broker {
        fn new() -> Self {
            Self {
                authority: SigningKey::from_bytes(&[1; 32]),
                scan: Scan::Closed,
                last: Operation(0),
            }
        }

        fn claim(&mut self, peer: Option<u32>, active: u32, request: Claim) -> bool {
            if self.scan != Scan::Closed
                || peer != Some(active)
                || active != request.account
                || request.operation.0 <= self.last.0
            {
                return false;
            }
            self.last = request.operation;
            self.scan = Scan::Claimed(request);
            true
        }

        fn start(&mut self, reviewed: Command) -> bool {
            let Scan::Claimed(claim) = self.scan else {
                return false;
            };
            if claim.operation != reviewed.operation {
                self.scan = Scan::Closed;
                return false;
            }
            self.scan = Scan::Scanning(claim, reviewed);
            true
        }

        fn finish(
            &mut self,
            source: Claim,
            result: Outcome,
            now: u64,
            command: &Command,
        ) -> Result<Signature, Outcome> {
            // Consume and release the claim on every terminal event.
            let state = std::mem::replace(&mut self.scan, Scan::Closed);
            if state != Scan::Scanning(source, *command)
                || source.operation != command.operation
                || now >= command.expires
                || command.expires > DEADLINE
            {
                return Err(Outcome::Disconnected);
            }
            match result {
                Outcome::Matched => Ok(self.authority.sign(&command.bytes())),
                other => Err(other),
            }
        }
    }

    // Fixed-width fixture fields. The signature binds a single TPM challenge
    // to the selected key, operation, exact input and bounded lifetime.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Command {
        operation: Operation,
        key: [u8; 32],
        nonce: u64,
        digest: [u8; 32],
        expires: u64,
    }

    impl Command {
        fn bytes(&self) -> Vec<u8> {
            [
                b"test-only:platform-primary".as_slice(),
                &self.operation.0.to_be_bytes(),
                &self.key,
                &self.nonce.to_be_bytes(),
                &self.digest,
                &self.expires.to_be_bytes(),
            ]
            .concat()
        }
    }

    struct Device {
        key: SigningKey,
        broker: VerifyingKey,
        pending: Option<Command>,
    }

    impl Device {
        fn new(broker: &Broker) -> Self {
            let key = SigningKey::from_bytes(&[2; 32]);
            let command = Command {
                operation: REQUEST.operation,
                nonce: 7,
                expires: DEADLINE,
                key: key.verifying_key().to_bytes(),
                digest: Sha256::digest(INPUT).into(),
            };
            Self {
                key,
                broker: broker.authority.verifying_key(),
                pending: Some(command),
            }
        }

        fn invoke(
            &mut self,
            input: &[u8],
            now: u64,
            grant: Option<Signature>,
        ) -> Option<Signature> {
            let command = self.pending.take()?;
            if now >= command.expires
                || command.digest != <[u8; 32]>::from(Sha256::digest(input))
                || command.key != self.key.verifying_key().to_bytes()
            {
                return None;
            }
            self.broker.verify_strict(&command.bytes(), &grant?).ok()?;
            Some(self.key.sign(input))
        }
    }

    #[test]
    #[trace("FR-018-AC-8", "FR-018-AC-11", "NFR-002-AC-2")]
    fn only_a_live_exclusive_scan_can_produce_one_grant() {
        let mut broker = Broker::new();
        let command = Device::new(&broker).pending.unwrap();
        let user = REQUEST.account;
        for (peer, active) in [(None, user), (Some(0), user), (Some(user), 0), (Some(0), 0)] {
            assert!(!broker.claim(peer, active, REQUEST));
            assert_eq!(broker.scan, Scan::Closed);
        }
        assert!(!broker.start(command));
        assert!(broker.claim(Some(user), user, REQUEST));
        assert!(broker
            .finish(REQUEST, Outcome::Matched, 1, &command)
            .is_err());
        assert_eq!(broker.scan, Scan::Closed);
        for source in [
            Claim {
                account: 0,
                ..REQUEST
            },
            Claim {
                reader: 3,
                ..REQUEST
            },
            Claim {
                service_owner: 18,
                ..REQUEST
            },
            Claim {
                operation: Operation(40),
                ..REQUEST
            },
            REQUEST,
        ] {
            for outcome in [
                Outcome::Matched,
                Outcome::Cancelled,
                Outcome::Disconnected,
                Outcome::Locked,
                Outcome::Declined,
            ] {
                let mut broker = Broker::new();
                assert!(broker.claim(Some(user), user, REQUEST));
                assert!(broker.start(command));
                assert!(!broker.start(command));
                let next = Claim {
                    operation: Operation(42),
                    ..REQUEST
                };
                assert!(!broker.claim(Some(user), user, next));
                let reply = broker.finish(source, outcome, 1, &command);
                if source != REQUEST {
                    assert_eq!(reply, Err(Outcome::Disconnected));
                } else if outcome == Outcome::Matched {
                    assert!(reply.is_ok());
                } else {
                    assert_eq!(reply, Err(outcome));
                }
                assert_eq!(broker.scan, Scan::Closed);
                assert!(broker
                    .finish(REQUEST, Outcome::Matched, 2, &command)
                    .is_err());
                assert!(!broker.claim(Some(user), user, REQUEST));
                assert!(broker.claim(Some(user), user, next));
                assert!(broker.start(Command {
                    operation: next.operation,
                    nonce: 8,
                    ..command
                }));
                assert!(broker
                    .finish(REQUEST, Outcome::Matched, 3, &command)
                    .is_err());
            }
        }
    }

    #[test]
    #[trace("FR-018-AC-8", "FR-018-AC-9", "NFR-002-AC-2")]
    fn one_challenge_one_key_one_input_and_no_direct_signing() {
        let mut broker = Broker::new();
        let mut device = Device::new(&broker);
        let command = device.pending.unwrap();
        assert!(broker.claim(Some(1001), 1001, REQUEST));
        assert!(broker.start(command));
        let grant = broker
            .finish(REQUEST, Outcome::Matched, 1, &command)
            .unwrap();
        let signature = device.invoke(INPUT, DEADLINE - 1, Some(grant)).unwrap();
        device
            .key
            .verifying_key()
            .verify_strict(INPUT, &signature)
            .unwrap();
        assert!(device.invoke(INPUT, DEADLINE - 1, Some(grant)).is_none());
        for changed in [
            Command {
                key: [0; 32],
                ..command
            },
            Command {
                operation: Operation(42),
                ..command
            },
            Command {
                nonce: 8,
                ..command
            },
            Command {
                digest: Sha256::digest(OTHER).into(),
                ..command
            },
            Command {
                expires: DEADLINE + 1,
                ..command
            },
        ] {
            let other = broker.authority.sign(&changed.bytes());
            assert!(Device::new(&broker).invoke(INPUT, 1, Some(other)).is_none());
            let mut scan = Broker::new();
            assert!(scan.claim(Some(1001), 1001, REQUEST));
            assert!(scan.start(command));
            assert!(scan.finish(REQUEST, Outcome::Matched, 1, &changed).is_err());
        }
        let mut fresh = Device::new(&broker);
        fresh.pending = Some(Command {
            nonce: 8,
            ..command
        });
        assert!(fresh.invoke(INPUT, 1, Some(grant)).is_none());
        let foreign = SigningKey::from_bytes(&[3; 32]).sign(&command.bytes());
        for (input, time, token) in [
            (INPUT, 1, None),
            (INPUT, 1, Some(foreign)),
            (OTHER, 1, Some(grant)),
            (INPUT, DEADLINE, Some(grant)),
            (INPUT, u64::MAX, Some(grant)),
        ] {
            let mut target = Device::new(&broker);
            assert!(target.invoke(input, time, token).is_none());
            assert!(target.invoke(INPUT, 1, Some(grant)).is_none());
        }
        let mut broker = Broker::new();
        assert!(broker.claim(Some(1001), 1001, REQUEST));
        assert!(broker.start(command));
        assert!(broker
            .finish(REQUEST, Outcome::Matched, DEADLINE, &command)
            .is_err());
        assert_eq!(broker.scan, Scan::Closed);
    }
}

mod windows {
    use super::*;
    use ix_signet::keys::KeyType;
    use p256::ecdsa::{Signature, SigningKey};

    // The platform source and credential id come from the simulated OS.
    // Client and authenticator data are signed. No gesture is an input.
    #[derive(Clone, Copy)]
    struct Assertion {
        platform_bound: bool,
        credential: u64,
        algorithm: KeyType,
        origin: &'static str,
        rp: &'static str,
        challenge: Operation,
        input: &'static [u8],
        flags: u8,
    }

    const EXPECTED: Assertion = Assertion {
        platform_bound: true,
        credential: 123,
        algorithm: KeyType::EcdsaSk,
        origin: "https://signet.invalid",
        rp: "signet.invalid",
        challenge: Operation(19),
        input: INPUT,
        flags: 5,
    };

    impl Assertion {
        fn message(&self) -> Vec<u8> {
            let client = Sha256::new()
                .chain_update(self.origin)
                .chain_update(self.challenge.0.to_be_bytes())
                .chain_update(Sha256::digest(self.input))
                .finalize();
            [
                &Sha256::digest(self.rp)[..],
                &[self.flags],
                &[0; 4],
                &client,
            ]
            .concat()
        }

        fn accepts(&self, key: &p256::ecdsa::VerifyingKey, signature: Option<&Signature>) -> bool {
            self.platform_bound
                && self.credential == EXPECTED.credential
                && self.algorithm == KeyType::EcdsaSk
                && self.rp == EXPECTED.rp
                && self.origin == EXPECTED.origin
                && self.challenge == EXPECTED.challenge
                && self.input == EXPECTED.input
                && self.flags & 5 == 5
                && signature.is_some_and(|sig| key.verify(&self.message(), sig).is_ok())
        }
    }

    #[test]
    #[trace("FR-018-AC-10", "FR-018-AC-12", "NFR-002-AC-2")]
    fn signed_but_misbound_assertions_and_consent_alone_are_insufficient() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let public = key.verifying_key();
        assert!(!EXPECTED.accepts(public, None));
        let signature = key.sign(&EXPECTED.message());
        assert!(EXPECTED.accepts(public, Some(&signature)));
        let altered = Assertion {
            flags: 0x85,
            ..EXPECTED
        };
        assert!(!altered.accepts(public, Some(&signature)));
        let other = SigningKey::from_slice(&[8; 32]).unwrap();
        assert!(!EXPECTED.accepts(other.verifying_key(), Some(&signature)));
        for changed in [
            Assertion {
                platform_bound: false,
                ..EXPECTED
            },
            Assertion {
                credential: 124,
                ..EXPECTED
            },
            Assertion {
                algorithm: KeyType::Ed25519Sk,
                ..EXPECTED
            },
            Assertion {
                origin: "https://other.invalid",
                ..EXPECTED
            },
            Assertion {
                rp: "other.invalid",
                ..EXPECTED
            },
            Assertion {
                challenge: Operation(20),
                ..EXPECTED
            },
            Assertion {
                input: OTHER,
                ..EXPECTED
            },
            Assertion {
                flags: 0,
                ..EXPECTED
            },
            Assertion {
                flags: 1,
                ..EXPECTED
            },
            Assertion {
                flags: 4,
                ..EXPECTED
            },
        ] {
            let signed = key.sign(&changed.message());
            assert!(!changed.accepts(public, Some(&signed)));
            assert!(!changed.accepts(public, Some(&signature)));
        }
    }
}
