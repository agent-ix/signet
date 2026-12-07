// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What the selected OpenSSH build can do with a key type.
use ix_trace_rs::implements;
use serde::Serialize;

use crate::keys::KeyType;

/// What the selected `ssh-keygen` was observed to do with a key type.
/// Recognition does not mean that a FIDO provider or device works.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeRecognition {
    /// The tool accepted the type by name.
    Recognized,
    /// The tool refused the type by name.
    Refused,
    /// The tool answered with neither.
    Unanswered,
}
/// An option no FIDO enrollment accepts, so a probe stops before any provider loads.
pub(crate) const PROBE_OPTION: &str = "signet-probe";

/// Read the tool's answer to one probe of `key_type`.
#[implements("FR-005-AC-6")]
pub(crate) fn classify_type(
    key_type: KeyType,
    exit: Option<i32>,
    stderr: &[u8],
) -> TypeRecognition {
    if matches!(exit, None | Some(0)) {
        return TypeRecognition::Unanswered;
    }
    let text = String::from_utf8_lossy(stderr);
    let unknown = format!("unknown key type {}", key_type.keygen_name());
    if text.lines().any(|line| line == unknown) {
        return TypeRecognition::Refused;
    }
    let refused_option =
        format!("Option \"{PROBE_OPTION}\" is unsupported for FIDO authenticator enrollment");
    let recognized = text.lines().any(|line| {
        if key_type.is_security_key() {
            line == refused_option
        } else {
            line.starts_with("Saving key \"") && line.contains("\" failed: ")
        }
    });
    if recognized {
        TypeRecognition::Recognized
    } else {
        TypeRecognition::Unanswered
    }
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::{classify_type, TypeRecognition};
    use crate::keys::KeyType;

    #[test]
    #[trace("FR-005-AC-6")]
    fn recognition_needs_positive_evidence_from_the_tool() {
        let option =
            b"Option \"signet-probe\" is unsupported for FIDO authenticator enrollment\r\n";
        let saving = b"Saving key \"/x/absent/key\" failed: No such file or directory\n";
        for (key_type, exit, stderr, expected) in [
            (
                KeyType::Ed25519Sk,
                Some(255),
                option.as_slice(),
                TypeRecognition::Recognized,
            ),
            (
                KeyType::Mldsa44Ed25519,
                Some(1),
                saving.as_slice(),
                TypeRecognition::Recognized,
            ),
            (
                KeyType::Ecdsa384Sk,
                Some(255),
                b"unknown key type ecdsa384-sk\n".as_slice(),
                TypeRecognition::Refused,
            ),
            // Evidence for the other family of types does not count.
            (
                KeyType::Ed25519Sk,
                Some(1),
                saving.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                Some(255),
                option.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                Some(0),
                saving.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                None,
                saving.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                Some(1),
                b"".as_slice(),
                TypeRecognition::Unanswered,
            ),
        ] {
            assert_eq!(
                classify_type(key_type, exit, stderr),
                expected,
                "{key_type:?} {exit:?} {}",
                String::from_utf8_lossy(stderr)
            );
        }
    }
}
