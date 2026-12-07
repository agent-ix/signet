// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Which verifier policy the receiver selected.
use std::io::Read;
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;

use crate::grading::{PolicyDefect, PolicySource, VerifierPolicy};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// A verifier policy the receiver chose, with where it came from and the digest
/// of its decoded meaning.
#[derive(Clone, Debug)]
pub struct SelectedPolicy {
    policy: VerifierPolicy,
    source: PolicySource,
    digest: String,
}
fn invalid(defect: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Policy, defect.to_string())
}
impl SelectedPolicy {
    fn new(policy: VerifierPolicy, source: PolicySource) -> Result<Self> {
        let digest = policy.digest().map_err(invalid)?;
        Ok(Self {
            policy,
            source,
            digest,
        })
    }
    /// The policy a library caller passes.
    pub fn library(policy: VerifierPolicy) -> Result<Self> {
        Self::new(policy, PolicySource::Library)
    }
    /// The default when the receiver selected none.
    pub fn built_in() -> Result<Self> {
        Self::new(VerifierPolicy::built_in(), PolicySource::BuiltIn)
    }
    /// A policy file; missing, oversized or invalid content refuses.
    #[implements("FR-016-AC-2", "FR-016-AC-3")]
    fn file(path: &Path, source: PolicySource) -> Result<Self> {
        let mut bytes = Vec::new();
        let limit = u64::try_from(VerifierPolicy::MAX_BYTES).unwrap_or(u64::MAX);
        let metadata =
            std::fs::metadata(path).map_err(|_| invalid("selected verifier policy is missing"))?;
        if !metadata.is_file() {
            return Err(invalid("selected verifier policy is not a file"));
        }
        std::fs::File::open(path)
            .and_then(|file| file.take(limit.saturating_add(1)).read_to_end(&mut bytes))
            .map_err(|_| invalid("selected verifier policy cannot be read"))?;
        let policy =
            VerifierPolicy::decode(&bytes).map_err(|defect: PolicyDefect| invalid(defect))?;
        Self::new(policy, source)
    }
    /// The decoded policy.
    pub const fn policy(&self) -> &VerifierPolicy {
        &self.policy
    }
    /// Where it came from.
    pub const fn source(&self) -> PolicySource {
        self.source
    }
    /// Digest of its decoded meaning.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// The receiver's own places a command-line policy can be named, in order of
/// precedence.
#[derive(Clone, Debug, Default)]
pub struct PolicySources {
    /// `--verifier-policy`.
    pub flag: Option<PathBuf>,
    /// `SIGNET_VERIFIER_POLICY`.
    pub environment: Option<PathBuf>,
    /// The file the named config names.
    pub config: Option<PathBuf>,
}
impl PolicySources {
    /// The first named file, or the built-in default. A named file that refuses
    /// never falls back to a later source.
    #[implements("FR-016-AC-3", "FR-016-AC-4")]
    pub fn select(&self) -> Result<SelectedPolicy> {
        for (path, source) in [
            (&self.flag, PolicySource::Flag),
            (&self.environment, PolicySource::Environment),
            (&self.config, PolicySource::ConfigFile),
        ] {
            if let Some(path) = path {
                return SelectedPolicy::file(path, source);
            }
        }
        SelectedPolicy::built_in()
    }
}
