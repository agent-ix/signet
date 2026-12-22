// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Foreground Git tag signing with pinned local keys.
use super::key_sets::KeySet;
use crate::acceptance::{ReceiverClock, SystemClock};
use crate::attempt::{self, ChildOutcome};
use crate::enrollment::{Enrollment, PublicEnrollment, PublicKey};
use crate::git_tag;
use crate::identity::{check_identity, LocalPolicy, PolicyState};
use crate::keys::{required_flags, KeyRole, SignerMode};
use crate::openssh::{signature_path, EvidencedGesture, KeyUse, OpenSsh};
use crate::session::write_new;
use crate::statement::{Request, Response, SignatureEntry};
use crate::{Error, ErrorCode, ErrorLayer, Result};
use ix_trace_rs::implements;
use std::path::{Path, PathBuf};

#[cfg(test)]
pub(crate) mod tests;

/// A complete annotated tag and the public receiver enrollment used for preflight.
/// The caller independently applies its repository verification and publication rules.
pub struct SignedGitTag {
    /// Exact signed Git tag object contents without Git's object header.
    pub tag: Vec<u8>,
    /// Pinned verifier enrollment. Use its allowed_signers() and keys() for verification.
    pub receiver: PublicEnrollment,
}

pub use SignedGitTag as SignedGitApproval;

#[implements("FR-007-AC-20")]
fn valid_payload(text: &str) -> bool {
    // EA validates the record, tagger, reference and meaning. This boundary
    // admits only its unsigned annotated commit-tag envelope for device touch.
    if text.len() > 8192 || text.chars().any(|c| c != '\n' && c.is_control()) {
        return false;
    }
    let lines: Vec<_> = text.split('\n').collect();
    let [object, "type commit", tag, tagger, "", subject, "", id, digest, meaning, "Signing-Gesture: device_touch", ""] =
        lines.as_slice()
    else {
        return false;
    };
    object
        .strip_prefix("object ")
        .is_some_and(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
        && tag.starts_with("tag ")
        && tagger.starts_with("tagger ")
        && subject.starts_with("Approve change-assurance record ")
        && id.starts_with("Approved-Record-Id: ")
        && digest.starts_with("Approved-Record-Digest: ")
        && meaning.starts_with("Signed-off-meaning: ")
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
    registered_binding(home, receiver)
}

#[implements("FR-007-AC-19", "FR-021-AC-3")]
fn registered_binding(home: &Path, receiver: PublicEnrollment) -> Result<Binding> {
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

#[cfg(all(test, unix))]
impl Verified {
    pub(crate) fn fixture(armor: &[u8]) -> Self {
        Self(armor.to_vec())
    }
}

#[implements("FR-007-AC-19")]
pub(crate) fn child_failure(error: Error) -> Result<Option<SignedGitApproval>> {
    if error.code == ErrorCode::Cancelled {
        Ok(None)
    } else {
        Err(error)
    }
}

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
    verifier: Option<LocalPolicy>,
    pinned: Binding,
    tool: OpenSsh,
    payload: String,
    require_user_verification: bool,
}

impl Approval {
    #[implements("FR-007-AC-19", "FR-007-AC-20")]
    pub(crate) fn prepare(home: &Path, verifier: &Path, keygen: &Path, text: &str) -> Result<Self> {
        if !valid_payload(text) {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "Expected a carrier-free EA device_touch approval tag.",
            ));
        }
        let verifier = LocalPolicy::new(verifier);
        let pinned = binding(home, &verifier)?;
        let tool = OpenSsh::new(keygen)?;
        let plan = Self {
            home: home.into(),
            verifier: Some(verifier),
            pinned,
            tool,
            payload: text.into(),
            require_user_verification: false,
        };
        plan.preflight()?;
        Ok(plan)
    }

    #[implements("FR-021-AC-3")]
    pub(crate) fn prepare_purpose(
        home: &Path,
        keygen: &Path,
        text: &str,
        receiver: &PublicEnrollment,
        request: &Request,
        require_user_verification: bool,
    ) -> Result<Self> {
        git_tag::check_request(text, request)?;
        git_tag::check_enrollment(receiver)?;
        let plan = Self {
            home: home.into(),
            verifier: None,
            pinned: registered_binding(home, receiver.clone())?,
            tool: OpenSsh::new(keygen)?,
            payload: text.into(),
            require_user_verification,
        };
        plan.preflight()?;
        Ok(plan)
    }

    #[implements("FR-007-AC-19")]
    fn preflight(&self) -> Result<()> {
        self.recheck()?;
        for key in self.keys() {
            self.tool.signer_capability(key.key_type, key.mode)?;
            self.tool.recognize(key.key_type)?;
        }
        Ok(())
    }

    #[implements("FR-007-AC-19", "FR-021-AC-3")]
    fn recheck(&self) -> Result<()> {
        let current = match &self.verifier {
            Some(verifier) => binding(&self.home, verifier)?,
            None => registered_binding(&self.home, self.pinned.receiver.clone())?,
        };
        if current != self.pinned {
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

    pub(crate) fn payload(&self) -> &str {
        &self.payload
    }

    pub(crate) fn receiver(&self) -> &PublicEnrollment {
        &self.pinned.receiver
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
                self.run_step(public, payload, namespace, &|| Ok(()), |sign| {
                    prompt(public, payload, sign)
                })
            },
        )?;
        Ok(SignedGitApproval {
            tag,
            receiver: self.pinned.receiver,
        })
    }

    #[implements("FR-021-AC-3")]
    pub(crate) fn run_purpose<E: From<Error>>(
        &self,
        request: &Request,
        mut prompt: impl FnMut(
            &PublicKey,
            Option<&str>,
            &dyn Fn() -> Result<Verified>,
        ) -> std::result::Result<Verified, E>,
    ) -> std::result::Result<SignedGitApproval, E> {
        let open = || {
            request
                .statement()
                .check_policy(&request.statement().fields().audience, SystemClock.now()?)
        };
        let tag = assemble_purpose(
            &self.payload,
            &self.pinned.receiver,
            request,
            |public, payload, namespace, proof_digest| {
                self.run_step(public, payload, namespace, &open, |sign| {
                    prompt(public, proof_digest, sign)
                })
            },
        )?;
        open()?;
        Ok(SignedGitApproval {
            tag,
            receiver: self.pinned.receiver.clone(),
        })
    }

    #[implements("FR-007-AC-19", "FR-021-AC-3")]
    fn run_step<E: From<Error>>(
        &self,
        public: &PublicKey,
        payload: &str,
        namespace: &str,
        guard: &dyn Fn() -> Result<()>,
        prompt: impl FnOnce(&dyn Fn() -> Result<Verified>) -> std::result::Result<Verified, E>,
    ) -> std::result::Result<Verified, E> {
        self.recheck()?;
        guard()?;
        let key = self
            .pinned
            .enrollment
            .keys()
            .iter()
            .find(|entry| &entry.public == public)
            .ok_or_else(|| refusal("Registered key changed."))?;
        let signature = prompt(&|| self.sign(key, payload, namespace, guard))?;
        self.recheck()?;
        guard()?;
        Ok(signature)
    }

    #[implements("FR-007-AC-19", "FR-007-AC-20", "FR-021-AC-3")]
    fn sign(
        &self,
        key: &crate::enrollment::EnrolledKey,
        payload: &str,
        namespace: &str,
        guard: &dyn Fn() -> Result<()>,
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
        guard()?;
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
            || !self.flags_match(public, observed.trust_flags)
        {
            return Err(Error::new(
                ErrorCode::Signature,
                ErrorLayer::Policy,
                "Signature or device touch did not match the verifier policy.",
            ));
        }
        Ok(Verified(signature))
    }

    #[implements("FR-021-AC-3")]
    fn flags_match(&self, key: &PublicKey, flags: crate::openssh::Flags) -> bool {
        if self.verifier.is_some() {
            return key.role != KeyRole::Primary
                || flags.evidenced_gesture() == EvidencedGesture::DeviceTouch;
        }
        required_flags(key.role, key.mode).satisfied_by(flags)
            && (key.role != KeyRole::Primary
                || !self.require_user_verification
                || flags.user_verified() == Some(true))
    }
}

#[implements("FR-021-AC-3")]
pub(crate) fn assemble_purpose<E: From<Error>>(
    payload: &str,
    receiver: &PublicEnrollment,
    request: &Request,
    mut next: impl FnMut(&PublicKey, &str, &str, Option<&str>) -> std::result::Result<Verified, E>,
) -> std::result::Result<Vec<u8>, E> {
    git_tag::check_request(payload, request)?;
    let bytes = request.signing_bytes()?;
    let signable = std::str::from_utf8(&bytes)
        .map_err(|_| refusal("Invalid canonical Signet Request bytes."))?;
    let namespace = request.statement().fields().purpose.namespace();
    let mut signatures = Vec::new();
    for key in receiver.keys().iter() {
        let signature = next(key, signable, namespace, None)?;
        signatures.push(SignatureEntry {
            role: key.role,
            signature: String::from_utf8(signature.0)
                .map_err(|_| refusal("Invalid Signet purpose signature bytes."))?,
        });
    }
    let (with_proof, proof_digest) =
        git_tag::append_proof(payload, Response::new(request.clone(), signatures)?)?;
    let tag = assemble(&with_proof, receiver, |key, data, namespace| {
        next(key, data, namespace, Some(&proof_digest))
    })?;
    if tag.len() > git_tag::MAX_TAG_OBJECT {
        return Err(refusal("Signed Git tag exceeds the purpose tag size limit.").into());
    }
    Ok(tag)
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
