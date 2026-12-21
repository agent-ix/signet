// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::path::{Path, PathBuf};

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{artifact, invalid};
use crate::{
    enrollment::{EnrolledKey, EnrollmentPlan, KeyRequest, PublicKey},
    identity::{canonical_line, matches_signer_line},
    keys::{KeyChoice, KeyRole, SignerMode},
    registration::{ScopeBinding, WorkerPhase},
    session::{integrated::FileIdentity, NativeReference, Provenance, PublicationIntent, StepKey},
    statement::{digest, is_digest, is_fingerprint},
    ErrorCode, Result,
};

pub(super) const VERSION: u32 = 3;
pub(super) const RECORD: &str = "registration.json";
pub(super) const SEAL: &str = "seal.json";
pub(super) const KEY: &str = "key";
pub(super) const PUBLIC: &str = "key.pub";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Profile {
    IntegratedRegistration,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) version: u32,
    pub(super) profile: Profile,
    pub(super) id: Uuid,
    pub(super) principal: String,
    pub(super) destination: PathBuf,
    pub(super) tool: Provenance,
    pub(super) worker: String,
    pub(super) native: Option<NativeReference>,
    pub(super) steps: Vec<Step>,
    pub(super) publication: Option<Publication>,
    pub(super) archived: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Step {
    pub(super) choice: KeyRequest,
    pub(super) attempt: Option<Attempt>,
    pub(super) observed: Option<Observed>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub(super) id: Uuid,
    pub(super) scope: Uuid,
    pub(super) lease: FileIdentity,
    pub(super) bindings: Vec<ScopeBinding>,
    pub(super) stopped: bool,
    pub(super) failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) allowed_namespaces_digest: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Observed {
    Generated { seal_digest: String },
    Native(Box<StepKey>),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication {
    pub(super) intent: PublicationIntent,
    pub(super) destination: FileIdentity,
    pub(super) enrollment_digest: String,
    pub(super) complete: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seal {
    pub(super) session: Uuid,
    pub(super) operation: Uuid,
    pub(super) scope: Uuid,
    pub(super) worker: String,
    pub(super) private_digest: String,
    pub(super) public_digest: String,
    pub(super) public: PublicKey,
}

impl Record {
    pub(super) fn plan(&self) -> Result<EnrollmentPlan> {
        EnrollmentPlan::admit(&self.principal, self.steps.iter().map(|step| step.choice))
    }

    pub(super) fn current(&self) -> Option<usize> {
        self.steps.iter().position(|step| step.observed.is_none())
    }

    #[implements("FR-004-AC-27", "FR-004-AC-28")]
    pub(super) fn validate(&self, id: Uuid) -> Result<()> {
        if self.id != id
            || id.is_nil()
            || self.version != VERSION
            || !self.destination.is_absolute()
            || self.worker.is_empty()
            || self.worker.len() > 4096
        {
            return Err(invalid());
        }
        let plan = self.plan().map_err(|_| invalid())?;
        let mut waiting = false;
        let mut identities = std::collections::HashSet::from([id]);
        for (choice, step) in plan.keys().iter().zip(&self.steps) {
            if step.choice.key_type != Some(choice.key_type())
                || (waiting && (step.attempt.is_some() || step.observed.is_some()))
            {
                return Err(invalid());
            }
            if let Some(attempt) = &step.attempt {
                if !identities.insert(attempt.id) || !identities.insert(attempt.scope) {
                    return Err(invalid());
                }
            }
            step.validate(*choice)?;
            waiting |= step.observed.is_none();
        }
        let is_native = plan.keys().primary().mode() == SignerMode::MacosNative;
        if is_native != self.native.is_some() {
            return Err(invalid());
        }
        if let Some(native) = &self.native {
            if !native.handle.is_absolute()
                || !native.public_key.is_absolute()
                || !is_fingerprint(&native.fingerprint)
                || crate::statement::validate_atom(&native.identity_reference).is_err()
            {
                return Err(invalid());
            }
        }
        if let Some(publish) = &self.publication {
            if waiting
                || publish.intent.directory != self.destination
                || !is_digest(&publish.intent.allowed_signers_digest)
                || !is_digest(&publish.enrollment_digest)
            {
                return Err(invalid());
            }
        }
        if self.archived
            && self
                .steps
                .iter()
                .any(|s| s.attempt.as_ref().is_some_and(|a| !a.stopped))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Step {
    #[implements("FR-004-AC-29")]
    fn validate(&self, choice: KeyChoice) -> Result<()> {
        let is_native = choice.mode() == SignerMode::MacosNative;
        if let Some(attempt) = &self.attempt {
            if is_native
                || attempt.id.is_nil()
                || attempt.scope.is_nil()
                || attempt.id == attempt.scope
                || attempt
                    .failure
                    .as_deref()
                    .is_some_and(|code| ErrorCode::from_code(code).is_none())
                || attempt
                    .allowed_namespaces_digest
                    .as_deref()
                    .is_some_and(|value| !is_digest(value))
            {
                return Err(invalid());
            }
            for (index, binding) in attempt.bindings.iter().enumerate() {
                attempt.validate_binding(index, binding)?;
            }
        }
        match &self.observed {
            Some(Observed::Native(found)) if is_native && is_digest(&found.public_key_digest) => {}
            Some(Observed::Generated { seal_digest })
                if is_digest(seal_digest)
                    && self
                        .attempt
                        .as_ref()
                        .is_some_and(|a| a.stopped && a.bindings.len() == 2) => {}
            None => {}
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

impl Attempt {
    pub(super) fn lease_name(&self) -> String {
        format!("scope-{}", self.scope)
    }

    pub(super) fn validate_binding(&self, index: usize, binding: &ScopeBinding) -> Result<()> {
        let phase = match index {
            0 => WorkerPhase::Generation,
            1 => WorkerPhase::Verification,
            _ => return Err(invalid()),
        };
        if binding.phase != phase || binding.scope != self.scope || binding.process_group <= 1 {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Seal {
    #[implements("FR-004-AC-29", "FR-015-AC-6")]
    pub(super) fn read_key(
        &self,
        record: &Record,
        choice: KeyChoice,
        attempt: &Attempt,
        directory: &Path,
        private: &[u8],
        public: &[u8],
        recorded: bool,
    ) -> Result<EnrolledKey> {
        if self.session != record.id
            || self.operation != attempt.id
            || self.scope != attempt.scope
            || self.worker != record.worker
            || self.private_digest != digest(private)
            || self.public_digest != digest(public)
        {
            return Err(artifact(
                "sealed registration key differs from its operation",
            ));
        }
        let mut observed = public_facts(&record.principal, choice, public)?;
        let line_matches = if recorded {
            matches_signer_line(
                &observed.allowed_signers_line,
                &self.public.allowed_signers_line,
            )
        } else {
            observed.allowed_signers_line == self.public.allowed_signers_line
        };
        if !line_matches {
            return Err(artifact("sealed registration signer line changed"));
        }
        observed
            .allowed_signers_line
            .clone_from(&self.public.allowed_signers_line);
        if self.public != observed {
            return Err(artifact("sealed registration public key changed"));
        }
        Ok(EnrolledKey {
            public: self.public.clone(),
            handle: directory.join(KEY),
            public_key: directory.join(PUBLIC),
            native_identity: None,
            passphrase_protected: true,
        })
    }
}

// The verifier derives these public bytes from the decrypted candidate. Rebuild
// the public identity from the same bytes every time a stored seal is read.
#[implements("FR-015-AC-4", "FR-015-AC-6")]
pub(super) fn public_facts(principal: &str, choice: KeyChoice, public: &[u8]) -> Result<PublicKey> {
    let bad = || artifact("public key differs from its planned OpenSSH type");
    let text = std::str::from_utf8(public).map_err(|_| bad())?;
    let line = text.strip_suffix('\n').ok_or_else(bad)?;
    let (name, encoded) = line.split_once(' ').ok_or_else(bad)?;
    if !choice.key_type().public_names().contains(&name)
        || encoded.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(bad());
    }
    let blob = STANDARD.decode(encoded).map_err(|_| bad())?;
    let size = u32::try_from(name.len()).map_err(|_| bad())?.to_be_bytes();
    let Some(wire_type) = blob.strip_prefix(size.as_slice()) else {
        return Err(bad());
    };
    if wire_type
        .strip_prefix(name.as_bytes())
        .is_none_or(|body| body.is_empty())
    {
        return Err(bad());
    }
    Ok(PublicKey {
        role: choice.role(),
        mode: choice.mode(),
        key_type: choice.key_type(),
        declared_class: choice.declared_class(),
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob))),
        allowed_signers_line: canonical_line(principal, name, encoded),
    })
}

pub(super) const fn role_name(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Primary => "primary",
        KeyRole::Companion => "companion",
    }
}
