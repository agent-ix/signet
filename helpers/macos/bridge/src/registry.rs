// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use ix_signet::statement::{self, Request, MAX_INPUT};
use ix_signet::{Error, ErrorCode, ErrorLayer, Result};
use ix_trace_rs::implements;

enum State {
    Prepared([Vec<u8>; 5]),
    Cancelled,
}

struct Operation {
    generation: u64,
    state: State,
}

pub(crate) struct Registry {
    next_generation: u64,
    active: Option<Operation>,
}

impl Registry {
    pub(crate) const fn new() -> Self {
        Self {
            next_generation: 1,
            active: None,
        }
    }

    #[implements("FR-009-AC-1", "FR-009-AC-2", "FR-009-AC-4")]
    pub(crate) fn prepare(&mut self, input: &[u8], expected: &[u8]) -> Result<u64> {
        if self.active.is_some() {
            return Err(Error::new(
                ErrorCode::Locked,
                ErrorLayer::Request,
                "another helper operation is admitted",
            ));
        }
        if input.len() > MAX_INPUT {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Request,
                "request exceeds common input bound",
            ));
        }
        let expected = std::str::from_utf8(expected).map_err(|_| {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "fingerprint is not UTF-8",
            )
        })?;
        if !statement::is_fingerprint(expected) {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "invalid expected fingerprint",
            ));
        }
        let request = Request::decode(input)?;
        let fields = request.statement().fields();
        // The helper signs the primary step only, and the primary is listed last.
        if fields
            .signers
            .last()
            .is_none_or(|primary| primary.fingerprint != expected)
        {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "request signer differs from expected identity",
            ));
        }
        let rendered = statement::render(request.statement(), request.binding().profile)?;
        let canonical_request = request.signing_bytes()?;
        let views = [
            rendered.into_bytes(),
            canonical_request,
            statement::canonical(request.statement())?,
            request.binding().text_digest.as_bytes().to_vec(),
            fields.purpose.namespace().as_bytes().to_vec(),
        ];
        if views.iter().any(|bytes| bytes.len() > MAX_INPUT) {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Request,
                "prepared output exceeds common bound",
            ));
        }
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or_else(|| {
            Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Request,
                "operation generations exhausted",
            )
        })?;
        self.active = Some(Operation {
            generation,
            state: State::Prepared(views),
        });
        Ok(generation)
    }

    #[implements("FR-009-AC-3", "FR-009-AC-4")]
    pub(crate) fn view(&self, generation: u64, selector: u32) -> Result<&[u8]> {
        let operation = self.operation(generation)?;
        match &operation.state {
            State::Cancelled => Err(Error::new(
                ErrorCode::Cancelled,
                ErrorLayer::Request,
                "operation was cancelled",
            )),
            State::Prepared(views) => usize::try_from(selector)
                .ok()
                .and_then(|index| views.get(index))
                .map(Vec::as_slice)
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::Invalid,
                        ErrorLayer::Request,
                        "unknown helper view",
                    )
                }),
        }
    }

    #[implements("FR-009-AC-4")]
    pub(crate) fn cancel(&mut self, generation: u64) -> Result<()> {
        let operation = self.operation_mut(generation)?;
        operation.state = State::Cancelled;
        Ok(())
    }

    #[implements("FR-009-AC-4")]
    pub(crate) fn release(&mut self, generation: u64) -> Result<()> {
        self.operation(generation)?;
        self.active = None;
        Ok(())
    }

    #[implements("FR-009-AC-5")]
    pub(crate) fn sign(&self, generation: u64) -> Result<()> {
        match self.operation(generation)?.state {
            State::Cancelled => Err(Error::new(
                ErrorCode::Cancelled,
                ErrorLayer::Request,
                "operation was cancelled",
            )),
            State::Prepared(_) => Err(Error::new(
                ErrorCode::Unqualified,
                ErrorLayer::Provider,
                "native signer is not qualified",
            )),
        }
    }

    fn operation(&self, generation: u64) -> Result<&Operation> {
        self.active
            .as_ref()
            .filter(|value| value.generation == generation)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "stale or unknown operation",
                )
            })
    }

    fn operation_mut(&mut self, generation: u64) -> Result<&mut Operation> {
        self.active
            .as_mut()
            .filter(|value| value.generation == generation)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "stale or unknown operation",
                )
            })
    }
}

#[implements("FR-009-AC-6")]
pub(crate) fn native_error(domain: &[u8], code: i64) -> ErrorCode {
    match (domain, code) {
        (b"com.apple.LocalAuthentication", -8) => ErrorCode::BiometricLockout,
        (b"com.apple.LocalAuthentication", -2 | -3) | (b"NSOSStatusErrorDomain", -128) => {
            ErrorCode::Cancelled
        }
        (b"com.apple.LocalAuthentication", -4 | -9 | -10) => ErrorCode::Interrupted,
        _ => ErrorCode::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_signet::statement::{Profile, Statement};
    use ix_trace_rs::trace;

    fn request() -> Request {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../spec/assurance/golden-vectors-v2.json"
        ))
        .unwrap();
        let statement: Statement =
            serde_json::from_value(vectors["statements"][0]["statement"].clone()).unwrap();
        Request::new(statement, Profile::FullV2).unwrap()
    }
    fn primary(request: &Request) -> &[u8] {
        let signers = &request.statement().fields().signers;
        signers.last().unwrap().fingerprint.as_bytes()
    }

    #[test]
    #[trace("FR-009-AC-4", "FR-009-AC-5")]
    fn one_generation_survives_refused_sign_then_cancel_is_terminal() {
        let mut registry = Registry::new();
        let request = request();
        let bytes = request.signing_bytes().unwrap();
        let expected = primary(&request);
        let first = registry.prepare(&bytes, expected).unwrap();
        assert_eq!(
            registry.prepare(&bytes, expected).unwrap_err().code,
            ErrorCode::Locked
        );
        assert_eq!(
            registry.sign(first).unwrap_err().code,
            ErrorCode::Unqualified
        );
        assert_eq!(registry.view(first, 1).unwrap(), bytes);
        registry.cancel(first).unwrap();
        registry.cancel(first).unwrap();
        assert_eq!(
            registry.view(first, 0).unwrap_err().code,
            ErrorCode::Cancelled
        );
        assert_eq!(registry.sign(first).unwrap_err().code, ErrorCode::Cancelled);
        registry.release(first).unwrap();
        assert_eq!(
            registry.release(first).unwrap_err().code,
            ErrorCode::Invalid
        );
        let second = registry.prepare(&bytes, expected).unwrap();
        assert_ne!(first, second);
        assert_eq!(registry.cancel(first).unwrap_err().code, ErrorCode::Invalid);
        assert_eq!(
            registry.view(second, u32::MAX).unwrap_err().code,
            ErrorCode::Invalid
        );
    }

    #[test]
    #[trace("FR-009-AC-4")]
    fn generation_exhaustion_refuses_without_admitting_a_reused_identity() {
        let mut registry = Registry {
            next_generation: u64::MAX,
            active: None,
        };
        let request = request();
        assert_eq!(
            registry
                .prepare(&request.signing_bytes().unwrap(), primary(&request))
                .unwrap_err()
                .code,
            ErrorCode::Unavailable
        );
        assert!(registry.active.is_none());
    }

    #[test]
    #[trace("FR-009-AC-6")]
    fn platform_domains_and_codes_select_only_shared_refusals() {
        for (domain, code, expected) in [
            (
                "com.apple.LocalAuthentication",
                -8,
                ErrorCode::BiometricLockout,
            ),
            ("com.apple.LocalAuthentication", -2, ErrorCode::Cancelled),
            ("com.apple.LocalAuthentication", -3, ErrorCode::Cancelled),
            ("com.apple.LocalAuthentication", -4, ErrorCode::Interrupted),
            ("com.apple.LocalAuthentication", -9, ErrorCode::Interrupted),
            ("com.apple.LocalAuthentication", -10, ErrorCode::Interrupted),
            ("com.apple.LocalAuthentication", -6, ErrorCode::Unavailable),
            ("com.apple.LocalAuthentication", -7, ErrorCode::Unavailable),
            (
                "com.apple.LocalAuthentication",
                -1004,
                ErrorCode::Unavailable,
            ),
            ("com.apple.LocalAuthentication", -1, ErrorCode::Unavailable),
            (
                "com.apple.LocalAuthentication",
                -9999,
                ErrorCode::Unavailable,
            ),
            ("NSOSStatusErrorDomain", -128, ErrorCode::Cancelled),
            ("NSOSStatusErrorDomain", -34018, ErrorCode::Unavailable),
            ("NSOSStatusErrorDomain", -25300, ErrorCode::Unavailable),
            ("NSOSStatusErrorDomain", -25293, ErrorCode::Unavailable),
            ("NSOSStatusErrorDomain", -25291, ErrorCode::Unavailable),
            ("NSOSStatusErrorDomain", -25308, ErrorCode::Unavailable),
            ("NSOSStatusErrorDomain", -8, ErrorCode::Unavailable),
            ("untrusted.domain", -8, ErrorCode::Unavailable),
        ] {
            assert_eq!(
                native_error(domain.as_bytes(), code),
                expected,
                "{domain} {code}"
            );
        }
    }
}
