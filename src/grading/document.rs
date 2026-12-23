// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The `policy` feature: a policy document's bytes and the digest of its
//! decoded meaning.
use std::fmt::Write;

use ix_trace_rs::implements;
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{AppliedRule, PolicyDefect, PolicyWire, RuleName, VerifierPolicy};

/// `sha256:` and the lowercase hex SHA-256 of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut text = String::with_capacity(71);
    text.push_str("sha256:");
    for byte in hash {
        // Writing into a String cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

impl VerifierPolicy {
    /// Decode a policy document: the length bound first, then strict JSON, then
    /// every rule.
    #[implements("FR-016-AC-2", "FR-010-AC-6")]
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyDefect> {
        Self::check_len(bytes.len())?;
        let wire: PolicyWire = serde_json::from_slice(bytes).map_err(|_| PolicyDefect::Document)?;
        Self::try_from(wire)
    }
    /// Digest of the RFC8785 bytes of the decoded policy with every field
    /// written, so it does not depend on how a file spelled absence.
    #[implements("FR-016-AC-10", "FR-010-AC-6")]
    pub fn digest(&self) -> Result<String, PolicyDefect> {
        serde_json_canonicalizer::to_vec(self)
            .map(|bytes| sha256_digest(&bytes))
            .map_err(|_| PolicyDefect::Document)
    }
}

/// Where the policy that graded a set came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// Passed by a library caller.
    Library,
    /// The file named by `--verifier-policy`.
    Flag,
    /// The file `SIGNET_VERIFIER_POLICY` names.
    Environment,
    /// The file the named JSON config names.
    ConfigFile,
    /// None selected.
    BuiltIn,
}

/// Which policy and rule graded a set, and at what instant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AppliedPolicy {
    /// Where the policy came from.
    pub source: PolicySource,
    /// Digest of the decoded policy.
    pub policy_digest: String,
    /// The rule that applied.
    pub rule: RuleName,
    /// The instant grading was given, in Unix seconds.
    pub evaluated_at: u64,
    /// The rule's post-quantum requirement was not applied yet.
    pub post_quantum_deferred: bool,
}
impl AppliedPolicy {
    /// Record the rule a policy applied.
    #[implements("FR-016-AC-10")]
    pub fn new(source: PolicySource, policy_digest: String, rule: &AppliedRule) -> Self {
        Self {
            source,
            policy_digest,
            rule: rule.name,
            evaluated_at: rule.evaluated_at,
            post_quantum_deferred: rule.in_force.post_quantum_deferred(),
        }
    }
}
