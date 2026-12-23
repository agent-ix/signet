// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Stable failures; explanations never contain secret-bearing process output.
use std::collections::BTreeMap;

use ix_trace_rs::implements;

/// Recoverable conditions callers may distinguish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Input or record fails its strict form.
    Invalid,
    /// An unqualified route or profile was selected.
    Unqualified,
    /// A signature does not verify, or a set lacks an enrolled role.
    Signature,
    /// A signature set does not meet the receiver's algorithm policy.
    Algorithm,
    /// Key, principal, fingerprint or policy does not match.
    Identity,
    /// A receiver's expectation refuses.
    Policy,
    /// A nonce was already consumed or the clock moved back.
    Replay,
    /// Another process holds the operation lock.
    Locked,
    /// A durable file conflicts with the record.
    Artifact,
    /// The operation or its reservation was interrupted.
    Interrupted,
    /// A needed tool, capability or operation is not available.
    Unavailable,
    /// A bounded wait expired.
    Timeout,
    /// A size bound was exceeded.
    Oversized,
    /// Durable storage failed.
    Storage,
    /// A local terminal is required or could not be restored.
    Terminal,
    /// The person cancelled.
    Cancelled,
    /// Native biometric authentication is locked out; no implicit retry.
    BiometricLockout,
    /// A required user presence or verification flag was not observed.
    Presence,
    /// A started child ended without producing an accepted result.
    AttemptFailed,
}
impl ErrorCode {
    /// Every code, in catalog order.
    pub const ALL: &'static [Self] = &[
        Self::Invalid,
        Self::Unqualified,
        Self::Signature,
        Self::Algorithm,
        Self::Identity,
        Self::Policy,
        Self::Replay,
        Self::Locked,
        Self::Artifact,
        Self::Interrupted,
        Self::Unavailable,
        Self::Timeout,
        Self::Oversized,
        Self::Storage,
        Self::Terminal,
        Self::Cancelled,
        Self::BiometricLockout,
        Self::Presence,
        Self::AttemptFailed,
    ];
    /// Stable machine name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unqualified => "unqualified",
            Self::Signature => "signature",
            Self::Algorithm => "algorithm",
            Self::Identity => "identity",
            Self::Policy => "policy",
            Self::Replay => "replay",
            Self::Locked => "locked",
            Self::Artifact => "artifact",
            Self::Interrupted => "interrupted",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Oversized => "oversized",
            Self::Storage => "storage",
            Self::Terminal => "terminal",
            Self::Cancelled => "cancelled",
            Self::BiometricLockout => "biometric_lockout",
            Self::Presence => "presence",
            Self::AttemptFailed => "attempt_failed",
        }
    }
    /// Resolve a stable name.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|value| value.as_str() == code)
    }
    /// Shared CLI exit classification.
    #[cfg(feature = "cli")]
    #[implements("FR-006-AC-2", "FR-010-AC-3")]
    pub const fn outcome(self) -> ix_cli_kit::exit::Outcome {
        use ix_cli_kit::exit::Outcome;
        match self {
            Self::Invalid | Self::Oversized => Outcome::Invalid,
            Self::Storage | Self::Terminal => Outcome::Internal,
            Self::Unqualified
            | Self::Signature
            | Self::Algorithm
            | Self::Identity
            | Self::Policy
            | Self::Replay
            | Self::Locked
            | Self::Artifact
            | Self::Interrupted
            | Self::Unavailable
            | Self::Timeout
            | Self::Cancelled
            | Self::BiometricLockout
            | Self::Presence
            | Self::AttemptFailed => Outcome::Refused,
        }
    }
}
impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
/// Which part failed; every refusal names exactly one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorLayer {
    /// The statement, request or response given.
    Request,
    /// The local trust policy or a receiver expectation.
    Policy,
    /// The key, principal or fingerprint.
    Identity,
    /// A saved session or its lock.
    Session,
    /// The nonce store or receiver clock.
    Replay,
    /// The selected OpenSSH programs.
    Tool,
    /// The FIDO provider or its helper.
    Provider,
    /// The authenticator.
    Device,
    /// A destination the caller selected.
    Output,
    /// The local terminal.
    Terminal,
}
impl ErrorLayer {
    /// Every layer, in catalog order.
    pub const ALL: &'static [Self] = &[
        Self::Request,
        Self::Policy,
        Self::Identity,
        Self::Session,
        Self::Replay,
        Self::Tool,
        Self::Provider,
        Self::Device,
        Self::Output,
        Self::Terminal,
    ];
    /// Stable machine name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Policy => "policy",
            Self::Identity => "identity",
            Self::Session => "session",
            Self::Replay => "replay",
            Self::Tool => "tool",
            Self::Provider => "provider",
            Self::Device => "device",
            Self::Output => "output",
            Self::Terminal => "terminal",
        }
    }
}
impl std::fmt::Display for ErrorLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
/// A state machine of this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Machine {
    /// The signing lifecycle.
    Signing,
    /// The enrollment lifecycle.
    Enrollment,
    /// The key capability machine.
    KeyCapability,
    /// The acceptance machine.
    Acceptance,
    /// The nonce machine.
    Nonce,
}
/// A (state, event) pair a machine declares no transition for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UndeclaredTransition {
    /// Which machine.
    pub machine: Machine,
    /// Name of the state.
    pub state: &'static str,
    /// Name of the event.
    pub event: &'static str,
}
impl From<UndeclaredTransition> for Error {
    #[implements("FR-013-AC-5")]
    fn from(undeclared: UndeclaredTransition) -> Self {
        let layer = match undeclared.machine {
            Machine::KeyCapability => ErrorLayer::Tool,
            Machine::Acceptance => ErrorLayer::Request,
            Machine::Nonce => ErrorLayer::Replay,
            Machine::Signing | Machine::Enrollment => ErrorLayer::Session,
        };
        Self::new(
            ErrorCode::Interrupted,
            layer,
            format!(
                "no transition from {} on {}",
                undeclared.state, undeclared.event
            ),
        )
    }
}
/// A stable condition with safe explanation and deterministic context.
///
/// No foreign error converts into this type: the site that sees an input,
/// output or encoding failure chooses its layer.
#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub struct Error {
    /// Stable discriminant.
    pub code: ErrorCode,
    /// The part that failed.
    pub layer: ErrorLayer,
    /// Explanation excluding raw caller/signing output.
    pub message: Box<str>,
    /// Optional safe machine context.
    pub context: BTreeMap<String, String>,
}
#[cfg(feature = "timestamp")]
impl From<crate::timestamp::InvalidTimestampTrust> for Error {
    /// The receiver's own trust file is at fault, not the evidence.
    #[implements("FR-017-AC-12")]
    fn from(defect: crate::timestamp::InvalidTimestampTrust) -> Self {
        Self::new(ErrorCode::Invalid, ErrorLayer::Policy, defect.to_string())
    }
}
impl Error {
    /// Construct a recoverable failure.
    #[implements("FR-013-AC-5")]
    pub fn new(code: ErrorCode, layer: ErrorLayer, message: impl Into<Box<str>>) -> Self {
        Self {
            code,
            layer,
            message: message.into(),
            context: BTreeMap::new(),
        }
    }
    /// Map a failed input or output operation to a storage failure of `layer`.
    #[implements("FR-013-AC-5")]
    pub fn io_at(layer: ErrorLayer) -> impl Fn(std::io::Error) -> Self {
        move |_| Self::new(ErrorCode::Storage, layer, "private file operation failed")
    }
    /// Map a failed strict JSON read or write to an invalid value of `layer`.
    #[implements("FR-013-AC-5")]
    pub fn json_at(layer: ErrorLayer) -> impl Fn(serde_json::Error) -> Self {
        move |_| {
            Self::new(
                ErrorCode::Invalid,
                layer,
                "JSON does not match the strict protocol",
            )
        }
    }
    /// Name the layer of a data check made on behalf of another part, such as a
    /// request validator run over a saved record.
    pub(crate) fn at(mut self, layer: ErrorLayer) -> Self {
        self.layer = layer;
        self
    }
}
/// Shared recoverable result.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ix_trace_rs::trace;

    use super::{Error, ErrorCode, ErrorLayer};

    /// Fails to compile if `T` converts from the named foreign error: the call
    /// below then matches both implementations.
    trait NotFrom<Source, Marker> {
        fn check() {}
    }
    impl<T, Source> NotFrom<Source, ()> for T {}
    struct Converts;
    impl<T: From<Source>, Source> NotFrom<Source, Converts> for T {}

    /// First column of a spec enumeration's `## Values` table.
    fn spec_values(document: &str) -> Vec<&str> {
        document
            .lines()
            .skip_while(|line| *line != "## Values")
            .filter_map(|line| line.strip_prefix("| "))
            .filter_map(|line| line.split(' ').next())
            .filter(|value| *value != "Value")
            .collect()
    }

    #[test]
    #[trace("FR-013-AC-5")]
    fn the_catalogs_are_the_ones_the_spec_types_list() {
        let codes: Vec<_> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        assert_eq!(
            codes,
            spec_values(include_str!("../spec/objects/type-errorcode.md"))
        );
        let layers: Vec<_> = ErrorLayer::ALL.iter().map(|layer| layer.as_str()).collect();
        assert_eq!(
            layers,
            spec_values(include_str!("../spec/objects/type-errorlayer.md"))
        );
        for &code in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_code(code.as_str()), Some(code));
        }
    }

    #[test]
    #[trace("FR-013-AC-5")]
    fn no_foreign_error_converts_into_a_signet_error() {
        <Error as NotFrom<std::io::Error, _>>::check();
        <Error as NotFrom<serde_json::Error, _>>::check();
    }

    #[test]
    #[trace("FR-013-AC-5")]
    fn one_failing_operation_reports_the_layer_its_caller_names() {
        let absent = Path::new("/nonexistent/signet-layer-probe");
        for &layer in ErrorLayer::ALL {
            let error = crate::session::read_bounded(absent, layer).unwrap_err();
            assert_eq!((error.code, error.layer), (ErrorCode::Storage, layer));
        }
        let oversized = vec![b' '; crate::statement::MAX_INPUT + 1];
        let error = crate::statement::decode::<u8>(&oversized, ErrorLayer::Replay).unwrap_err();
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::Oversized, ErrorLayer::Replay)
        );
        let error = crate::statement::decode::<u8>(b"{", ErrorLayer::Policy).unwrap_err();
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::Invalid, ErrorLayer::Policy)
        );
        let error = crate::openssh::OpenSsh::new(absent).unwrap_err();
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::Unavailable, ErrorLayer::Tool)
        );
    }
}
