// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Import of certified keys. The receiver's organisation policy names the
//! authority, so no fingerprint is typed; the import stores a pointer to that
//! policy and every use resolves the certificates again.
use std::path::Path;

use ix_trace_rs::implements;
use serde::Serialize;

use super::require_home;
use super::trust::{mismatch, TrustedKey};
use crate::grading::PurposeKind;
use crate::identity::certificate::{Certificates, CertifiedKeys, CertifiedRecord, Inspected};
use crate::identity::evidence::Binding;
use crate::identity::{LocalPolicy, PolicyState};
use crate::openssh::OpenSsh;
use crate::session::{private_dir, read_bounded, HomeOperation};
use crate::statement::digest;
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// What an import of certified keys trusts, until when, and whether it was
/// written.
#[derive(Clone, Debug, Serialize)]
pub struct CertificatePreview {
    /// Name of the certificate authority in the receiver's policy.
    pub authority: String,
    /// Issuer of the login the authority relied on.
    pub issuer: String,
    /// Stable subject at that issuer.
    pub subject: String,
    /// Device name. It decides nothing.
    pub device: String,
    /// The principal the keys sign for.
    pub principal: String,
    /// What the policy lets this person approve with these keys.
    pub purposes: Vec<PurposeKind>,
    /// First instant after the certificates or the revocation list ended.
    pub valid_until: u64,
    /// The keys in signing order.
    pub keys: Vec<TrustedKey>,
    /// SHA-256 of the file's bytes. Confirming an import names it.
    pub digest: String,
    /// Whether the policy directory now holds them.
    pub imported: bool,
}

/// A file that passed every check, and whether anything is left to write.
struct Checked {
    record: CertifiedRecord,
    preview: CertificatePreview,
    installed: bool,
}

fn inspect_all(authorities: &Certificates<'_>, keys: &CertifiedKeys) -> Result<Vec<Inspected>> {
    keys.credentials()
        .iter()
        .map(|credential| authorities.inspect(credential).map_err(Error::from))
        .collect()
}
/// Whether the directory already holds exactly this record. Another record is
/// replaced only by a later certificate for each of the same keys.
#[implements("FR-014-AC-7")]
fn installed(
    policy: &LocalPolicy,
    record: &CertifiedRecord,
    authorities: &Certificates<'_>,
    renewed: &[Inspected],
) -> Result<bool> {
    policy.admit_certified()?;
    let present = match policy.observe() {
        PolicyState::Certified(present) => present,
        PolicyState::Damaged(error) => return Err(error),
        _ => return Ok(false),
    };
    if present == *record {
        return Ok(true);
    }
    let differs = || {
        Error::new(
            ErrorCode::Artifact,
            ErrorLayer::Policy,
            "the installed certificates are of another identity or not older; use a fresh directory",
        )
    };
    if present.authority() != record.authority() {
        return Err(differs());
    }
    let present = inspect_all(authorities, present.keys()).map_err(|error| match error.layer {
        ErrorLayer::Tool => error,
        _ => differs(),
    })?;
    let renews = present.len() == renewed.len()
        && present.iter().zip(renewed).all(|(present, renewed)| {
            present.same_identity(renewed) && present.valid_until() < renewed.valid_until()
        });
    if renews {
        Ok(false)
    } else {
        Err(differs())
    }
}

#[implements("FR-014-AC-5", "FR-014-AC-6")]
fn check(
    policy: &LocalPolicy,
    tool: &OpenSsh,
    file: &Path,
    authority: &Path,
    now: u64,
    previewed: Option<&str>,
) -> Result<Checked> {
    require_home(policy, HomeOperation::TrustImport)?;
    let bytes = read_bounded(file, ErrorLayer::Request)?;
    let digest = digest(&bytes);
    if previewed.is_some_and(|previewed| previewed != digest) {
        return Err(mismatch(
            "the file is not the one previewed; preview it again",
        ));
    }
    let keys = CertifiedKeys::decode(&bytes).map_err(|error| error.at(ErrorLayer::Request))?;
    let directory = std::fs::canonicalize(authority).map_err(Error::io_at(ErrorLayer::Policy))?;
    let authorities = Certificates::open(&directory, tool)?;
    let bindings = authorities.resolve_set(&keys, now)?;
    let principal = keys.enrollment().principal();
    let purposes = purposes(&authorities, &bindings, principal)?;
    let inspected = inspect_all(&authorities, &keys)?;
    let first = &bindings[0];
    let name = authorities.authority_name(&inspected[0]).to_owned();
    if inspected
        .iter()
        .any(|entry| authorities.authority_name(entry) != name)
    {
        return Err(mismatch("the certificates come from two authorities"));
    }
    let preview = CertificatePreview {
        authority: name,
        issuer: first.provider().issuer.clone(),
        subject: first.subject().to_owned(),
        device: first.device().to_owned(),
        principal: principal.to_owned(),
        purposes,
        valid_until: bindings
            .iter()
            .map(Binding::valid_until)
            .min()
            .unwrap_or(now),
        keys: keys
            .enrollment()
            .keys()
            .iter()
            .map(TrustedKey::of)
            .collect(),
        digest,
        imported: false,
    };
    let record = CertifiedRecord::new(directory, keys);
    let installed = installed(policy, &record, &authorities, &inspected)?;
    Ok(Checked {
        record,
        preview,
        installed,
    })
}
/// Every purpose of the person that these keys serve now. None at all is the
/// refusal of the last purpose tried.
#[implements("FR-014-AC-6")]
fn purposes(
    authorities: &Certificates<'_>,
    bindings: &[Binding],
    principal: &str,
) -> Result<Vec<PurposeKind>> {
    let first = &bindings[0];
    let person = authorities
        .policy()
        .subject(&first.provider().issuer, first.subject())?;
    let mut serves = Vec::new();
    let mut refusal = None;
    for &purpose in &person.purposes {
        match Binding::enrollment(bindings, authorities.policy(), principal, purpose) {
            Ok(_) => serves.push(purpose),
            Err(refused) => refusal = Some(refused),
        }
    }
    match refusal {
        Some(refused) if serves.is_empty() => Err(refused.into()),
        _ => Ok(serves),
    }
}

/// What an import of `file` would trust under the policy in `authority`, after
/// every check; writes nothing.
#[implements("FR-014-AC-5", "FR-014-AC-6")]
pub fn preview_certificates(
    policy: &LocalPolicy,
    tool: &OpenSsh,
    file: &Path,
    authority: &Path,
    now: u64,
) -> Result<CertificatePreview> {
    Ok(check(policy, tool, file, authority, now, None)?.preview)
}

/// Store the previewed certificates in a fresh policy directory, or in place of
/// earlier ones for the same keys. `previewed` is
/// [`CertificatePreview::digest`] of what the receiver confirmed.
#[implements("FR-014-AC-6", "FR-014-AC-7")]
pub fn import_certificates(
    policy: &LocalPolicy,
    tool: &OpenSsh,
    file: &Path,
    authority: &Path,
    now: u64,
    previewed: &str,
) -> Result<CertificatePreview> {
    check(policy, tool, file, authority, now, Some(previewed))?;
    private_dir(policy.directory(), ErrorLayer::Policy)?;
    let _lock = policy.exclusive()?;
    // Compared again under the lock that the write happens under.
    let Checked {
        record,
        mut preview,
        installed,
    } = check(policy, tool, file, authority, now, Some(previewed))?;
    if !installed {
        policy.write_certified(&record)?;
    }
    preview.imported = true;
    Ok(preview)
}
