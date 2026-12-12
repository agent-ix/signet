// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The fake authenticator's decisions and keys, with no FFI. Refusals follow the
//! order and provider codes of OpenSSH's `sk-usbhid.c`.
//!
//! Keys are derived from public inputs and protect nothing.
use ed25519_dalek::Signer as _;
use ix_trace_rs::implements;
use sha2::{Digest, Sha256};

use crate::scenario::{Device, Failure, Pin, Protocol, Scenario, Touch};

/// `SSH_SK_ECDSA` of `sk-api.h`.
pub const ALG_ECDSA: u32 = 0;
/// `SSH_SK_ED25519` of `sk-api.h`.
pub const ALG_ED25519: u32 = 1;
/// `SSH_SK_USER_PRESENCE_REQD`, also the user-presence bit of a signature.
pub const USER_PRESENCE: u8 = 0x01;
/// `SSH_SK_USER_VERIFICATION_REQD`, also the user-verification bit.
pub const USER_VERIFICATION: u8 = 0x04;
/// `SSH_SK_ERR_GENERAL`.
pub const ERR_GENERAL: i32 = -1;
/// `SSH_SK_ERR_UNSUPPORTED`.
pub const ERR_UNSUPPORTED: i32 = -2;
/// `SSH_SK_ERR_PIN_REQUIRED`.
pub const ERR_PIN_REQUIRED: i32 = -3;
/// `SSH_SK_ERR_DEVICE_NOT_FOUND`.
pub const ERR_DEVICE_NOT_FOUND: i32 = -4;

const HANDLE_MAGIC: &[u8; 4] = b"SFK1";
const HANDLE_LENGTH: usize = 4 + 32 + 32;
const COUNTER: u32 = 1;

/// A refusal with the code the provider returns for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refusal {
    /// What the journal records.
    pub failure: Failure,
    /// Provider return code; unused for `Unresponsive`, which never returns.
    pub code: i32,
}

const fn refusal(failure: Failure, code: i32) -> Refusal {
    Refusal { failure, code }
}

/// A new credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enrolled {
    /// Raw Ed25519 key, or an uncompressed P-256 point.
    pub public_key: Vec<u8>,
    /// Names the authenticator that made the key.
    pub key_handle: Vec<u8>,
}

/// An assertion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signed {
    /// Reported flag byte, covered by the signature.
    pub flags: u8,
    /// Signature counter.
    pub counter: u32,
    /// Ed25519 signature, or the ECDSA `r`.
    pub sig_r: Vec<u8>,
    /// The ECDSA `s`; empty for Ed25519.
    pub sig_s: Vec<u8>,
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

fn seed(tag: &[u8], nonce: &[u8]) -> [u8; 32] {
    hash(&[b"signet-fido-harness key", tag, nonce])
}

/// Device and PIN checks shared by both operations.
fn reachable(scenario: &Scenario) -> Result<(), Refusal> {
    match scenario.device {
        Device::Unresponsive => Err(refusal(Failure::Unresponsive, ERR_GENERAL)),
        Device::Absent => Err(refusal(Failure::NoDevice, ERR_DEVICE_NOT_FOUND)),
        Device::Present | Device::RemovedDuringOperation => Ok(()),
    }
}

fn check_pin(scenario: &Scenario, pin: Option<&[u8]>) -> Result<(), Refusal> {
    match (&scenario.pin, pin) {
        (_, None) => Err(refusal(Failure::PinMissing, ERR_PIN_REQUIRED)),
        // libfido2's "PIN not set" has no provider code of its own.
        (Pin::NotSet, Some(_)) => Err(refusal(Failure::PinNotSet, ERR_GENERAL)),
        (Pin::Blocked, Some(_)) => Err(refusal(Failure::PinBlocked, ERR_GENERAL)),
        (Pin::Set(expected), Some(given)) if expected.as_bytes() == given => Ok(()),
        (Pin::Set(_), Some(_)) => Err(refusal(Failure::PinWrong, ERR_PIN_REQUIRED)),
    }
}

/// The wait for the user: removal and the answer to a touch request.
fn user_action(scenario: &Scenario, touch_needed: bool) -> Result<(), Refusal> {
    if scenario.device == Device::RemovedDuringOperation {
        return Err(refusal(Failure::Removed, ERR_GENERAL));
    }
    if !touch_needed {
        return Ok(());
    }
    match scenario.touch {
        Touch::Granted => Ok(()),
        // libfido2's "operation denied" reaches OpenSSH as "PIN required".
        Touch::Declined => Err(refusal(Failure::TouchDeclined, ERR_PIN_REQUIRED)),
        Touch::TimedOut => Err(refusal(Failure::TouchTimedOut, ERR_GENERAL)),
    }
}

/// Create a credential. A FIDO2 authenticator with a PIN asks for it; one
/// without creates even a verification-required key. Creation always needs a
/// touch, whatever the key's own options are. A U2F-only authenticator makes
/// ECDSA keys without verification, and takes no PIN.
#[implements("NFR-002-AC-7")]
pub fn enroll(
    scenario: &Scenario,
    algorithm: u32,
    challenge: &[u8],
    flags: u8,
    pin: Option<&[u8]>,
) -> Result<Enrolled, Refusal> {
    reachable(scenario)?;
    if scenario.protocol == Protocol::U2fOnly {
        // OpenSSH refuses an unprotected verification-required key, and
        // libfido2 a PIN or, as an invalid argument, another algorithm.
        if flags & USER_VERIFICATION != 0 || pin.is_some() {
            return Err(refusal(Failure::Unsupported, ERR_UNSUPPORTED));
        }
        if algorithm != ALG_ECDSA {
            return Err(refusal(Failure::Unsupported, ERR_GENERAL));
        }
    } else if scenario.pin != Pin::NotSet || pin.is_some() {
        check_pin(scenario, pin)?;
    }
    user_action(scenario, true)?;
    let tag = hash(&[scenario.authenticator.as_bytes()]);
    let nonce = hash(&[challenge]);
    let secret = seed(&tag, &nonce);
    let public_key = match algorithm {
        ALG_ED25519 => ed25519_dalek::SigningKey::from_bytes(&secret)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        ALG_ECDSA => p256::ecdsa::SigningKey::from_slice(&secret)
            .map_err(|_| refusal(Failure::Unsupported, ERR_GENERAL))?
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        _ => return Err(refusal(Failure::Unsupported, ERR_GENERAL)),
    };
    let key_handle = [HANDLE_MAGIC.as_slice(), &tag, &nonce].concat();
    Ok(Enrolled {
        public_key,
        key_handle,
    })
}

/// What OpenSSH asks to have signed.
#[derive(Clone, Copy, Debug)]
pub struct Assertion<'a> {
    /// Provider algorithm number.
    pub algorithm: u32,
    /// Message; the signature covers its digest.
    pub data: &'a [u8],
    /// Application string of the key.
    pub application: &'a [u8],
    /// Handle returned at creation.
    pub key_handle: &'a [u8],
    /// The key's options.
    pub flags: u8,
    /// PIN OpenSSH collected, if any.
    pub pin: Option<&'a [u8]>,
}

/// Sign once, or refuse as the scripted authenticator would.
#[implements("NFR-002-AC-7")]
pub fn sign(scenario: &Scenario, assertion: Assertion<'_>) -> Result<Signed, Refusal> {
    reachable(scenario)?;
    let verify = assertion.flags & USER_VERIFICATION != 0;
    // OpenSSH asks for the PIN before it asks the authenticator for anything.
    if verify && assertion.pin.is_none() {
        return Err(refusal(Failure::PinMissing, ERR_PIN_REQUIRED));
    }
    let u2f = scenario.protocol == Protocol::U2fOnly;
    // libfido2 refuses to give a U2F-only authenticator a PIN, whatever
    // credential is asked for.
    if u2f && assertion.pin.is_some() {
        return Err(refusal(Failure::Unsupported, ERR_UNSUPPORTED));
    }
    let handle = assertion.key_handle;
    let tag = hash(&[scenario.authenticator.as_bytes()]);
    if handle.len() != HANDLE_LENGTH
        || !handle.starts_with(HANDLE_MAGIC)
        || handle[4..36] != tag
        // A U2F-only authenticator holds no Ed25519 credential.
        || (u2f && assertion.algorithm != ALG_ECDSA)
    {
        // Without a PIN, OpenSSH looks for the device holding the credential
        // and finds none. With one, it uses the only device, which then fails.
        let code = if verify || assertion.pin.is_some() {
            ERR_GENERAL
        } else {
            ERR_DEVICE_NOT_FOUND
        };
        return Err(refusal(Failure::ForeignCredential, code));
    }
    if verify || assertion.pin.is_some() {
        check_pin(scenario, assertion.pin)?;
    }
    let presence = assertion.flags & USER_PRESENCE != 0;
    // U2F cannot sign without a touch; libfido2's answer has no provider code.
    if u2f && !presence {
        return Err(refusal(Failure::Unsupported, ERR_GENERAL));
    }
    user_action(scenario, presence)?;
    let mut honest = 0;
    if presence {
        honest |= USER_PRESENCE;
    }
    if assertion.pin.is_some() {
        honest |= USER_VERIFICATION;
    }
    let flags = scenario.reported_flags.unwrap_or(honest);
    let corruption: &[u8] = if scenario.corrupt_signature {
        b"corrupted"
    } else {
        b""
    };
    let signed_data = [
        hash(&[assertion.application]).as_slice(),
        &[flags],
        &COUNTER.to_be_bytes(),
        &hash(&[assertion.data, corruption]),
    ]
    .concat();
    let secret = seed(&tag, &handle[36..]);
    let (sig_r, sig_s) = match assertion.algorithm {
        ALG_ED25519 => (
            ed25519_dalek::SigningKey::from_bytes(&secret)
                .sign(&signed_data)
                .to_bytes()
                .to_vec(),
            Vec::new(),
        ),
        ALG_ECDSA => {
            let key = p256::ecdsa::SigningKey::from_slice(&secret)
                .map_err(|_| refusal(Failure::Unsupported, ERR_GENERAL))?;
            let signature: p256::ecdsa::Signature = key.sign(&signed_data);
            let (r, s) = signature.split_bytes();
            (r.to_vec(), s.to_vec())
        }
        _ => return Err(refusal(Failure::Unsupported, ERR_GENERAL)),
    };
    Ok(Signed {
        flags,
        counter: COUNTER,
        sig_r,
        sig_s,
    })
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    const BOTH: u8 = USER_PRESENCE | USER_VERIFICATION;

    fn assertion<'a>(
        key: &'a Enrolled,
        algorithm: u32,
        flags: u8,
        pin: Option<&'a [u8]>,
    ) -> Assertion<'a> {
        Assertion {
            algorithm,
            data: b"message",
            application: b"ssh:",
            key_handle: &key.key_handle,
            flags,
            pin,
        }
    }

    fn key(algorithm: u32) -> Enrolled {
        enroll(
            &Scenario::default(),
            algorithm,
            b"challenge",
            USER_PRESENCE,
            Some(b"123456"),
        )
        .unwrap()
    }

    #[test]
    #[trace("NFR-002-AC-7")]
    fn honest_flags_follow_the_key_options() {
        let key = key(ALG_ED25519);
        for (flags, pin, expected) in [
            (0, None, 0x00),
            (USER_PRESENCE, None, 0x01),
            (USER_VERIFICATION, Some(b"123456".as_slice()), 0x04),
            (BOTH, Some(b"123456".as_slice()), 0x05),
        ] {
            let signed = sign(
                &Scenario::default(),
                assertion(&key, ALG_ED25519, flags, pin),
            )
            .unwrap();
            assert_eq!(signed.flags, expected);
        }
    }

    #[test]
    #[trace("NFR-002-AC-7")]
    fn the_provider_signs_every_reported_byte_under_each_option_and_algorithm() {
        use ed25519_dalek::Verifier;

        for algorithm in [ALG_ED25519, ALG_ECDSA] {
            for options in [0, USER_PRESENCE, USER_VERIFICATION, BOTH] {
                let pin = b"123456".as_slice();
                let key = enroll(
                    &Scenario::default(),
                    algorithm,
                    b"challenge",
                    options,
                    Some(pin),
                )
                .unwrap();
                let request = assertion(
                    &key,
                    algorithm,
                    options,
                    (options & USER_VERIFICATION != 0).then_some(pin),
                );
                for byte in 0..=u8::MAX {
                    let scenario = Scenario {
                        reported_flags: Some(byte),
                        ..Scenario::default()
                    };
                    let signed = sign(&scenario, request).unwrap();
                    assert_eq!(signed.flags, byte);
                    // Reconstruct the bytes OpenSSH verifies using the requested
                    // application, the scripted byte and the original message.
                    let mut data = Sha256::digest(request.application).to_vec();
                    data.push(byte);
                    data.extend(signed.counter.to_be_bytes());
                    data.extend(Sha256::digest(request.data));
                    match algorithm {
                        ALG_ED25519 => {
                            let public = ed25519_dalek::VerifyingKey::from_bytes(
                                key.public_key.as_slice().try_into().unwrap(),
                            )
                            .unwrap();
                            assert!(signed.sig_s.is_empty());
                            let signature =
                                ed25519_dalek::Signature::from_slice(&signed.sig_r).unwrap();
                            public.verify_strict(&data, &signature).unwrap();
                        }
                        ALG_ECDSA => {
                            let public =
                                p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key)
                                    .unwrap();
                            let signature = p256::ecdsa::Signature::from_slice(
                                &[signed.sig_r, signed.sig_s].concat(),
                            )
                            .unwrap();
                            public.verify(&data, &signature).unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    }

    #[test]
    #[trace("NFR-002-AC-7")]
    fn each_scripted_condition_refuses_signing_with_its_provider_code() {
        let key = key(ALG_ED25519);
        let base = Scenario::default;
        let pin = Some(b"123456".as_slice());
        let wrong = Some(b"000000".as_slice());
        let cases = [
            (
                Scenario {
                    device: Device::Absent,
                    ..base()
                },
                USER_PRESENCE,
                None,
                Failure::NoDevice,
                ERR_DEVICE_NOT_FOUND,
            ),
            (
                Scenario {
                    authenticator: "other".into(),
                    ..base()
                },
                USER_PRESENCE,
                None,
                Failure::ForeignCredential,
                ERR_DEVICE_NOT_FOUND,
            ),
            (
                Scenario {
                    authenticator: "other".into(),
                    ..base()
                },
                BOTH,
                pin,
                Failure::ForeignCredential,
                ERR_GENERAL,
            ),
            (base(), BOTH, None, Failure::PinMissing, ERR_PIN_REQUIRED),
            (base(), BOTH, wrong, Failure::PinWrong, ERR_PIN_REQUIRED),
            (
                Scenario {
                    pin: Pin::Blocked,
                    ..base()
                },
                BOTH,
                pin,
                Failure::PinBlocked,
                ERR_GENERAL,
            ),
            (
                Scenario {
                    pin: Pin::NotSet,
                    ..base()
                },
                BOTH,
                pin,
                Failure::PinNotSet,
                ERR_GENERAL,
            ),
            // Without a PIN, none of the authenticator's state is reached.
            (
                Scenario {
                    pin: Pin::NotSet,
                    ..base()
                },
                BOTH,
                None,
                Failure::PinMissing,
                ERR_PIN_REQUIRED,
            ),
            (
                Scenario {
                    authenticator: "other".into(),
                    ..base()
                },
                BOTH,
                None,
                Failure::PinMissing,
                ERR_PIN_REQUIRED,
            ),
            (
                Scenario {
                    touch: Touch::Declined,
                    ..base()
                },
                USER_PRESENCE,
                None,
                Failure::TouchDeclined,
                ERR_PIN_REQUIRED,
            ),
            (
                Scenario {
                    touch: Touch::TimedOut,
                    ..base()
                },
                USER_PRESENCE,
                None,
                Failure::TouchTimedOut,
                ERR_GENERAL,
            ),
            (
                Scenario {
                    device: Device::RemovedDuringOperation,
                    ..base()
                },
                USER_PRESENCE,
                None,
                Failure::Removed,
                ERR_GENERAL,
            ),
            (
                Scenario {
                    device: Device::Unresponsive,
                    ..base()
                },
                0,
                None,
                Failure::Unresponsive,
                ERR_GENERAL,
            ),
        ];
        for (scenario, flags, pin, failure, code) in cases {
            assert_eq!(
                sign(&scenario, assertion(&key, ALG_ED25519, flags, pin)),
                Err(Refusal { failure, code }),
                "{scenario:?} flags {flags:#04x}"
            );
        }
        // A touch the key does not ask for cannot be declined.
        let declined = Scenario {
            touch: Touch::Declined,
            ..base()
        };
        assert!(sign(&declined, assertion(&key, ALG_ED25519, 0, None)).is_ok());
    }

    #[test]
    #[trace("NFR-002-AC-7")]
    fn a_u2f_only_authenticator_serves_only_touched_ecdsa_keys_without_a_pin() {
        let u2f = Scenario {
            protocol: Protocol::U2fOnly,
            ..Scenario::default()
        };
        let pin = Some(b"123456".as_slice());
        let create = |algorithm, flags, pin| enroll(&u2f, algorithm, b"challenge", flags, pin);
        let refused = |code| Refusal {
            failure: Failure::Unsupported,
            code,
        };
        let key = create(ALG_ECDSA, USER_PRESENCE, None).unwrap();
        assert_eq!(create(ALG_ECDSA, BOTH, None), Err(refused(ERR_UNSUPPORTED)));
        assert_eq!(
            create(ALG_ECDSA, USER_PRESENCE, pin),
            Err(refused(ERR_UNSUPPORTED))
        );
        assert_eq!(
            create(ALG_ED25519, USER_PRESENCE, None),
            Err(refused(ERR_GENERAL))
        );
        let attempt = |key: &Enrolled, algorithm, flags, pin| {
            sign(&u2f, assertion(key, algorithm, flags, pin)).map(|signed| signed.flags)
        };
        assert_eq!(attempt(&key, ALG_ECDSA, USER_PRESENCE, None), Ok(0x01));
        assert_eq!(
            attempt(&key, ALG_ECDSA, BOTH, pin),
            Err(refused(ERR_UNSUPPORTED))
        );
        assert_eq!(attempt(&key, ALG_ECDSA, 0, None), Err(refused(ERR_GENERAL)));
        // Another authenticator's key: the PIN is refused first.
        let other = self::key(ALG_ED25519);
        assert_eq!(
            attempt(&other, ALG_ED25519, BOTH, pin),
            Err(refused(ERR_UNSUPPORTED))
        );
        assert_eq!(
            attempt(&other, ALG_ED25519, USER_PRESENCE, None),
            Err(Refusal {
                failure: Failure::ForeignCredential,
                code: ERR_DEVICE_NOT_FOUND
            })
        );
        assert_eq!(
            attempt(&key, ALG_ECDSA, BOTH, None),
            Err(Refusal {
                failure: Failure::PinMissing,
                code: ERR_PIN_REQUIRED
            })
        );
    }

    #[test]
    #[trace("NFR-002-AC-7")]
    fn creation_needs_the_pin_of_a_protected_authenticator_and_a_touch() {
        let create =
            |scenario: &Scenario, pin| enroll(scenario, ALG_ED25519, b"c", BOTH, pin).map(|_| ());
        let failure = |scenario: &Scenario, pin| create(scenario, pin).unwrap_err().failure;
        let base = Scenario::default();
        assert_eq!(failure(&base, None), Failure::PinMissing);
        assert_eq!(failure(&base, Some(b"1".as_slice())), Failure::PinWrong);
        let declined = Scenario {
            touch: Touch::Declined,
            ..base.clone()
        };
        assert_eq!(
            failure(&declined, Some(b"123456".as_slice())),
            Failure::TouchDeclined
        );
        let unprotected = Scenario {
            pin: Pin::NotSet,
            ..base
        };
        // Whatever the key's options, no PIN is needed to create it.
        assert_eq!(create(&unprotected, None), Ok(()));
        assert_eq!(
            create(&unprotected, Some(b"123456".as_slice())),
            Err(Refusal {
                failure: Failure::PinNotSet,
                code: ERR_GENERAL
            })
        );
        assert_eq!(
            enroll(&unprotected, 7, b"c", USER_PRESENCE, None),
            Err(Refusal {
                failure: Failure::Unsupported,
                code: ERR_GENERAL
            })
        );
    }
}
