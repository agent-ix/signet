// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Stable failures; explanations never contain secret-bearing process output.
#[cfg(feature = "cli")]
use ix_trace_rs::implements;
use std::collections::BTreeMap;

/// Recoverable conditions callers may distinguish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Malformed caller data.
    Invalid,
    /// An unqualified capability was selected.
    Unqualified,
    /// The signature is invalid.
    Signature,
    /// Local identity policy did not authorize the signer.
    Identity,
    /// Audience or validity window did not match.
    Policy,
    /// A nonce was already accepted.
    Replay,
    /// Another process holds the operation lock.
    Locked,
    /// An artifact differs or could escape the session.
    Artifact,
    /// An interrupted operation requires inspection.
    Interrupted,
    /// The required external tool is unavailable.
    Unavailable,
    /// A noninteractive child exceeded its deadline.
    Timeout,
    /// Input or output exceeded its bound.
    Oversized,
    /// A private storage operation failed.
    Storage,
    /// Terminal control failed.
    Terminal,
    /// An operator cancelled the operation.
    Cancelled,
    /// Native biometric authentication is locked out; no implicit retry.
    BiometricLockout,
}
impl ErrorCode {
    /// Every code, in catalog order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Invalid,
            Self::Unqualified,
            Self::Signature,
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
        ]
    }
    /// Stable machine name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unqualified => "unqualified",
            Self::Signature => "signature",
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
        }
    }
    /// Resolve a stable name.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::all()
            .iter()
            .copied()
            .find(|value| value.as_str() == code)
    }
    /// Shared CLI exit classification.
    #[cfg(feature = "cli")]
    #[implements("FR-006-AC-2", "FR-009-AC-3")]
    pub const fn outcome(self) -> ix_cli_kit::exit::Outcome {
        use ix_cli_kit::exit::Outcome;
        match self {
            Self::Invalid | Self::Oversized => Outcome::Invalid,
            Self::Storage | Self::Terminal => Outcome::Internal,
            Self::Unqualified
            | Self::Signature
            | Self::Identity
            | Self::Policy
            | Self::Replay
            | Self::Locked
            | Self::Artifact
            | Self::Interrupted
            | Self::Unavailable
            | Self::Timeout
            | Self::Cancelled
            | Self::BiometricLockout => Outcome::Refused,
        }
    }
}
impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
/// A stable condition with safe explanation and deterministic context.
#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub struct Error {
    /// Stable discriminant.
    pub code: ErrorCode,
    /// Explanation excluding raw caller/signing output.
    pub message: Box<str>,
    /// Optional safe machine context.
    pub context: BTreeMap<String, String>,
}
impl Error {
    /// Construct a recoverable failure.
    pub fn new(code: ErrorCode, message: impl Into<Box<str>>) -> Self {
        Self {
            code,
            message: message.into(),
            context: BTreeMap::new(),
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::new(ErrorCode::Storage, "private file operation failed")
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::new(
            ErrorCode::Invalid,
            "JSON does not match the strict protocol",
        )
    }
}
/// Shared recoverable result.
pub type Result<T> = std::result::Result<T, Error>;
