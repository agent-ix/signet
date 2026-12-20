// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One foreground EA approval. No writable registry, output file or standalone request.
use super::key_sets::KeySet;
use crate::attempt::{self, ChildOutcome};
use crate::enrollment::{Enrollment, PublicEnrollment, PublicKey};
use crate::identity::{check_identity, LocalPolicy, PolicyState};
use crate::keys::{KeyRole, SignerMode};
use crate::openssh::{signature_path, EvidencedGesture, KeyUse, OpenSsh};
use crate::session::write_new;
use crate::{Error, ErrorCode, ErrorLayer, Result};
use ix_trace_rs::implements;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// A complete annotated tag and the public receiver policy used for preflight.
/// EA must check the expected payload and independently apply its approval rules.
pub struct SignedGitApproval {
    /// Exact signed Git tag object contents without Git's object header.
    pub tag: Vec<u8>,
    /// Pinned verifier enrollment. Use its allowed_signers() and keys() for verification.
    pub receiver: PublicEnrollment,
}

#[implements("FR-007-AC-20")]
fn valid_payload(text: &str) -> bool {
    if text.len() > 8192
        || !text
            .bytes()
            .all(|b| b == b'\n' || b == b' ' || b.is_ascii_graphic())
    {
        return false;
    }
    let lines: Vec<_> = text.split('\n').collect();
    let [object, "type commit", tag, tagger, "", subject, "", id, digest, meaning, "Signing-Gesture: device_touch", ""] =
        lines.as_slice()
    else {
        return false;
    };
    let hex = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    let value = |s: &str| !s.is_empty() && s.trim() == s;
    object
        .strip_prefix("object ")
        .is_some_and(|s| matches!(s.len(), 40 | 64) && hex(s))
        && tag
            .strip_prefix("tag ")
            .is_some_and(|s| value(s) && !s.contains(' '))
        && tagger.strip_prefix("tagger ").is_some_and(value)
        && id.strip_prefix("Approved-Record-Id: ").is_some_and(|s| {
            value(s)
                && s.len() <= 256
                && !s.starts_with('-')
                && *subject == format!("Approve change-assurance record {s}")
        })
        && digest
            .strip_prefix("Approved-Record-Digest: sha256:")
            .is_some_and(|s| s.len() == 64 && hex(s))
        && meaning
            .strip_prefix("Signed-off-meaning: ")
            .is_some_and(|s| value(s) && s.len() <= 256)
        && !text.contains("-----BEGIN SSH SIGNATURE-----")
        && !text.contains("-----BEGIN PGP SIGNATURE-----")
}

#[implements("FR-007-AC-19")]
fn refusal(message: &str) -> Error {
    Error::new(ErrorCode::Policy, ErrorLayer::Policy, message)
}

#[derive(PartialEq, Eq)]
struct Binding {
    set: KeySet,
    enrollment: Enrollment,
    receiver: PublicEnrollment,
}

#[implements("FR-007-AC-19")]
fn binding(home: &Path, verifier: &LocalPolicy) -> Result<Binding> {
    let PolicyState::Verifier(trust) = verifier.observe() else {
        return Err(refusal(
            "Select a separately provisioned Signet verifier policy for this signer.",
        ));
    };
    let receiver = trust.enrollment;
    if receiver.keys().primary().mode != SignerMode::YubikeyTouch {
        return Err(refusal(
            "Select a verifier policy for a registered YubiKey touch signer.",
        ));
    }
    let mut found = None;
    for set in KeySet::list(home)? {
        let policy = set.policy(home, &home.join("policy"));
        let PolicyState::Configured(snapshot) = policy.observe() else {
            continue;
        };
        let signer = snapshot.enrollment;
        if signer.principal() == receiver.principal()
            && signer
                .keys()
                .iter()
                .map(|k| &k.public)
                .eq(receiver.keys().iter())
        {
            if found.is_some() {
                return Err(refusal(
                    "Multiple registered sets match. Select a home with one matching signer.",
                ));
            }
            found = Some((set, signer));
        }
    }
    let (set, enrollment) = found
        .ok_or_else(|| refusal("No matching signer. Check the Signet home and verifier policy."))?;
    Ok(Binding {
        set,
        enrollment,
        receiver,
    })
}

// Only verified output crosses the terminal handoff boundary.
pub(crate) struct Verified(Vec<u8>);

#[implements("FR-007-AC-20")]
fn assemble<E: From<Error>>(
    payload: &str,
    receiver: &PublicEnrollment,
    mut next: impl FnMut(&PublicKey, &str, &str) -> std::result::Result<Verified, E>,
) -> std::result::Result<Vec<u8>, E> {
    let mut bytes = payload.to_owned();
    if let Some(companion) = receiver.keys().companion() {
        let signature = next(companion, &bytes, "engineering-assurance-second-signature")?;
        append_carrier(&mut bytes, &signature.0)?;
    }
    let signature = next(receiver.keys().primary(), &bytes, "git")?;
    let mut tag = bytes.into_bytes();
    tag.extend(signature.0);
    Ok(tag)
}

pub(crate) struct Approval {
    home: PathBuf,
    verifier: LocalPolicy,
    pinned: Binding,
    tool: OpenSsh,
    payload: String,
}

impl Approval {
    #[implements("FR-007-AC-19", "FR-007-AC-20")]
    pub(crate) fn prepare(home: &Path, verifier: &Path, keygen: &Path, text: &str) -> Result<Self> {
        if !valid_payload(text) {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "Expected a carrier-free ASCII EA device_touch approval tag.",
            ));
        }
        let verifier = LocalPolicy::new(verifier);
        let pinned = binding(home, &verifier)?;
        let tool = OpenSsh::new(keygen)?;
        let plan = Self {
            home: home.into(),
            verifier,
            pinned,
            tool,
            payload: text.into(),
        };
        plan.recheck()?;
        for key in plan.pinned.receiver.keys().iter() {
            plan.tool.signer_capability(key.key_type, key.mode)?;
            plan.tool.recognize(key.key_type)?;
        }
        Ok(plan)
    }

    #[implements("FR-007-AC-19")]
    fn recheck(&self) -> Result<()> {
        if binding(&self.home, &self.verifier)? != self.pinned {
            return Err(refusal(
                "The registered signer or verifier changed. Restart the approval.",
            ));
        }
        check_identity(&self.pinned.enrollment, &self.tool)
    }

    #[implements("FR-007-AC-19")]
    pub(crate) fn label(&self) -> String {
        format!(
            "{} · {}",
            self.pinned.set.label(),
            self.pinned.receiver.principal()
        )
    }

    #[implements("FR-007-AC-19")]
    pub(crate) fn keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.pinned.receiver.keys().iter()
    }

    #[implements("FR-007-AC-19", "FR-007-AC-20")]
    pub(crate) fn run<E: From<Error>>(
        self,
        mut prompt: impl FnMut(
            &PublicKey,
            &str,
            &dyn Fn() -> Result<Verified>,
        ) -> std::result::Result<Verified, E>,
    ) -> std::result::Result<SignedGitApproval, E> {
        let tag = assemble(
            &self.payload,
            &self.pinned.receiver,
            |public, payload, namespace| -> std::result::Result<Verified, E> {
                self.recheck()?;
                let key = self
                    .pinned
                    .enrollment
                    .keys()
                    .iter()
                    .find(|entry| &entry.public == public)
                    .ok_or_else(|| refusal("Registered key changed."))?;
                let signature = prompt(public, payload, &|| self.sign(key, payload, namespace))?;
                self.recheck()?;
                Ok(signature)
            },
        )?;
        Ok(SignedGitApproval {
            tag,
            receiver: self.pinned.receiver,
        })
    }

    #[implements("FR-007-AC-19", "FR-007-AC-20")]
    fn sign(
        &self,
        key: &crate::enrollment::EnrolledKey,
        payload: &str,
        namespace: &str,
    ) -> Result<Verified> {
        let public = &key.public;
        let cap = self.tool.signer_capability(public.key_type, public.mode)?;
        let recognized = self.tool.recognize(public.key_type)?;
        let temp = tempfile::tempdir().map_err(Error::io_at(ErrorLayer::Output))?;
        let dir = temp.path().join("private");
        crate::session::private_dir(&dir, ErrorLayer::Output)?;
        let file = dir.join("approval");
        write_new(&file, payload.as_bytes(), ErrorLayer::Output)?;
        let command = self.tool.signing_command(
            &cap,
            KeyUse {
                mode: public.mode,
                key_type: public.key_type,
                handle: &key.handle,
            },
            &file,
            namespace,
        )?;
        self.recheck()?;
        let outcome = attempt::run(
            command,
            self.tool.attempt_deadline(None)?,
            std::io::stderr(),
        );
        if !matches!(outcome, ChildOutcome::Exited { code: 0, .. }) {
            return Err(outcome.refusal());
        }
        let signature = crate::session::read_bounded(&signature_path(&file), ErrorLayer::Output)?;
        let trust = &self.pinned.receiver;
        let observed = self.tool.verify_raw(
            payload.as_bytes(),
            &signature,
            namespace,
            trust.principal(),
            &public.fingerprint,
            &recognized,
            &trust.allowed_signers(),
        )?;
        if !observed.signature_valid
            || !observed.principal_trusted
            || (public.role == KeyRole::Primary
                && observed.trust_flags.evidenced_gesture() != EvidencedGesture::DeviceTouch)
        {
            return Err(Error::new(
                ErrorCode::Signature,
                ErrorLayer::Policy,
                "Signature or device touch did not match the verifier policy.",
            ));
        }
        Ok(Verified(signature))
    }
}

#[implements("FR-007-AC-20")]
fn append_carrier(payload: &mut String, signature: &[u8]) -> Result<()> {
    let invalid = || {
        Error::new(
            ErrorCode::Signature,
            ErrorLayer::Output,
            "Invalid EA companion signature carrier.",
        )
    };
    let armor = std::str::from_utf8(signature).map_err(|_| invalid())?;
    let body = armor
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")
        .and_then(|s| s.strip_suffix("\n-----END SSH SIGNATURE-----\n"))
        .ok_or_else(invalid)?;
    let value = body.replace('\n', "");
    let data = value.trim_end_matches('=');
    if !(4..=16384).contains(&value.len())
        || !value.len().is_multiple_of(4)
        || value.len() - data.len() > 2
        || !data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(invalid());
    }
    payload.push_str("Second-Signature: ");
    payload.push_str(&value);
    payload.push('\n');
    Ok(())
}
