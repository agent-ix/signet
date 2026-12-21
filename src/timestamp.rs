// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Offline verification of detached RFC 3161 evidence under a receiver's TSA trust.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::Path,
};

use ix_trace_rs::implements;
use serde::Serialize;
use sigstore_trust_root::TrustedRoot;
use sigstore_tsa::{verify_timestamp_for_authority, TsaAuthority};
use sigstore_types::{SignatureBytes, TimestampToken};
use thiserror::Error;
use x509_cert::{
    der::{asn1::AnyRef, Decode, Reader, Tag, Tagged},
    Certificate,
};

use crate::grading::sha256_digest;

const ROOT_LIMIT: u64 = 1024 * 1024;
const PROOF_LIMIT: u64 = 64 * 1024;
const AUTHORITY_LIMIT: usize = 32;
const ROOT_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.trustedroot+json;version=0.1";

/// A receiver's trust root could not be captured or had no usable TSA configuration.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error(
    "timestamp trust root must be bounded Sigstore trusted-root JSON with valid TSA certificates"
)]
pub struct InvalidTimestampTrust;

/// One receiver-selected trust snapshot and its exact input digest.
pub struct TimestampTrust {
    authorities: Vec<TsaAuthority>,
    sha256: String,
}

impl TimestampTrust {
    /// Capture a local trust file independently of the received proof.
    #[implements("FR-017-AC-11", "FR-017-AC-12")]
    pub fn read(path: &Path) -> Result<Self, InvalidTimestampTrust> {
        let bytes = read_file(path, ROOT_LIMIT).map_err(|_| InvalidTimestampTrust)?;
        let json = std::str::from_utf8(&bytes).map_err(|_| InvalidTimestampTrust)?;
        let root = TrustedRoot::from_json(json).map_err(|_| InvalidTimestampTrust)?;
        if root.media_type != ROOT_MEDIA_TYPE
            || !(1..=AUTHORITY_LIMIT).contains(&root.timestamp_authorities.len())
        {
            return Err(InvalidTimestampTrust);
        }
        // Archive replay uses the signed instant for validity. Build each authority
        // from its captured chain and window without current-time prefiltering.
        let authorities = root
            .timestamp_authorities
            .into_iter()
            .map(|authority| {
                let certificates = &authority.cert_chain.certificates;
                let leaf = certificates.first().ok_or(InvalidTimestampTrust)?;
                let root = certificates.last().ok_or(InvalidTimestampTrust)?;
                if authority
                    .valid_for
                    .is_some_and(|window| window.end.is_some_and(|end| end < window.start))
                    || certificates
                        .iter()
                        .any(|cert| Certificate::from_der(cert.raw_bytes.as_bytes()).is_err())
                {
                    return Err(InvalidTimestampTrust);
                }
                let intermediates = certificates
                    .get(1..certificates.len().saturating_sub(1))
                    .unwrap_or_default()
                    .iter()
                    .map(|cert| cert.raw_bytes.clone())
                    .collect();
                Ok(TsaAuthority::new(
                    leaf.raw_bytes.clone(),
                    intermediates,
                    root.raw_bytes.clone(),
                    authority.valid_for,
                ))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            authorities,
            sha256: sha256_digest(&bytes),
        })
    }

    /// SHA-256 of the exact captured root bytes.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Verify the response against the exact artifact bytes supplied by the caller.
    #[implements("FR-017-AC-10", "FR-017-AC-12")]
    pub fn verify(&self, path: &Path, artifact: &[u8]) -> TimestampEvidence {
        let bytes = match read_file(path, PROOF_LIMIT) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return EvidenceMissing::Missing.into()
            }
            Err(_) => return EvidenceMissing::Unverified.into(),
        };
        if !response_envelope(&bytes) {
            return EvidenceMissing::Unverified.into();
        }
        let token = TimestampToken::from_bytes(&bytes);
        let artifact = SignatureBytes::from_bytes(artifact);
        self.authorities
            .iter()
            .find_map(|authority| verify_timestamp_for_authority(&token, &artifact, authority).ok())
            .map_or_else(
                || EvidenceMissing::Unverified.into(),
                |time| {
                    TimestampEvidence::Verified(VerifiedTimestamp {
                        trusted_at: time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        trusted_at_source: TimestampSource::Rfc3161,
                        timestamp_response_sha256: sha256_digest(&bytes),
                    })
                },
            )
    }
}

/// A trusted observation or its absence, separate from the signature verdict.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum TimestampEvidence {
    /// The full artifact existed by the time the authority signed.
    Verified(VerifiedTimestamp),
    /// No trusted time could be established.
    Missing {
        /// Why the evidence did not produce a verified time.
        trusted_at_missing: EvidenceMissing,
    },
}

/// Authenticated time and the identity of the exact response that supplied it.
#[derive(Debug, Serialize)]
pub struct VerifiedTimestamp {
    /// Signed TSA instant in UTC, at whole-second precision.
    pub trusted_at: String,
    /// The attestation protocol the verifier used.
    pub trusted_at_source: TimestampSource,
    /// SHA-256 of the verified response, including its envelope.
    pub timestamp_response_sha256: String,
}

/// Independent trusted-time source.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum TimestampSource {
    /// An RFC 3161 timestamp authority.
    #[serde(rename = "rfc3161")]
    Rfc3161,
}

/// The reason timestamp evidence is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum EvidenceMissing {
    /// No response file exists.
    #[serde(rename = "rfc3161_missing")]
    Missing,
    /// The response file was unsuitable, unreadable or failed verification.
    #[serde(rename = "rfc3161_unverified")]
    Unverified,
}

impl From<EvidenceMissing> for TimestampEvidence {
    fn from(trusted_at_missing: EvidenceMissing) -> Self {
        Self::Missing { trusted_at_missing }
    }
}

/// The delegate also admits bare CMS tokens. This path requires the response's
/// two outer sequences, and delegates their meaning and verification entirely.
fn response_envelope(bytes: &[u8]) -> bool {
    AnyRef::from_der(bytes)
        .and_then(|response| {
            response.sequence(|reader| {
                let status: AnyRef<'_> = reader.decode()?;
                let token: AnyRef<'_> = reader.decode()?;
                Ok(status.tag() == Tag::Sequence && token.tag() == Tag::Sequence)
            })
        })
        .unwrap_or(false)
}

fn read_file(path: &Path, maximum: u64) -> io::Result<Vec<u8>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "timestamp input is not a bounded regular file",
        )
    };
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(invalid());
    }
    let file = open_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |size| size > maximum) {
        return Err(invalid());
    }
    Ok(bytes)
}

fn open_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt as _;

        let flags = i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
            .map_err(io::Error::other)?;
        options.custom_flags(flags);
    }
    options.open(path)
}
