// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Carrier for a Signet purpose proof inside an independently verified Git tag.
use base64::{engine::general_purpose::STANDARD, Engine};
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::acceptance::{
    self, AcceptanceVerdict, ExpectedContext, ReceiverClock, SelectedPolicy, SignatureProvider,
};
use crate::enrollment::PublicEnrollment;
use crate::identity::ReceiverEnrollment;
use crate::keys::{KeyRole, KeyType, SignerMode};
use crate::openssh::OpenSsh;
use crate::statement::{self, Profile, Purpose, Request, Response};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Final line of the carrier-free annotated tag payload, including LF.
pub const MODE_LINE: &str = "Signet-Tag-Mode: purpose-v1\n";
/// Maximum size of the complete marked annotated tag object in bytes.
pub const MAX_TAG_OBJECT: usize = 2 * 1024 * 1024;
const MODE: &str = "Signet-Tag-Mode";
const PROOF: &str = "Signet-Purpose-Proof";
const SECOND: &str = "Second-Signature";
const PROTOCOL: &str = "signet.git-tag-purpose-proof/v1";
const MAX_PAYLOAD: usize = 8_192;
const MAX_PROOF_BASE64: usize = 1_398_104;
const MAX_SECOND_BASE64: usize = 16_384;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GitTagPurposeProof {
    protocol: String,
    response: Response,
}
statement::canonical_records!(GitTagPurposeProof);

fn invalid(message: &str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)
}

fn carrier(line: &[u8], name: &str) -> bool {
    line.split(|byte| *byte == b':')
        .next()
        .is_some_and(|key| key.trim_ascii().eq_ignore_ascii_case(name.as_bytes()))
}

/// Identify purpose-marked candidates, including malformed reserved trailers.
/// An error decoding a marked candidate is a refusal on the purpose route.
#[implements("FR-021-AC-1")]
pub fn has_purpose_marker(payload: &[u8]) -> bool {
    payload
        .split(|byte| *byte == b'\n')
        .any(|line| carrier(line, MODE) || carrier(line, PROOF))
}

#[implements("FR-021-AC-1")]
fn decode_base64(value: &str, bound: usize) -> Result<Vec<u8>> {
    let refused = || invalid("invalid Git tag carrier base64");
    if !(4..=bound).contains(&value.len()) || !value.len().is_multiple_of(4) {
        return Err(refused());
    }
    let decoded = STANDARD.decode(value).map_err(|_| refused())?;
    if STANDARD.encode(&decoded) != value {
        return Err(refused());
    }
    Ok(decoded)
}

#[implements("FR-021-AC-1")]
fn parse_base(payload: &str) -> Result<&str> {
    let refused = || invalid("invalid carrier-free purpose tag payload");
    let body = payload.strip_suffix(MODE_LINE).ok_or_else(refused)?;
    if payload.len() > MAX_PAYLOAD
        || payload
            .chars()
            .any(|char| char != '\n' && char.is_control())
        || body.lines().any(|line| {
            carrier(line.as_bytes(), MODE)
                || carrier(line.as_bytes(), PROOF)
                || carrier(line.as_bytes(), SECOND)
                || line.starts_with("-----BEGIN SSH SIGNATURE-----")
                || line.starts_with("-----END SSH SIGNATURE-----")
        })
    {
        return Err(refused());
    }
    let mut lines = body.lines();
    let [Some(object), Some("type commit"), Some(tag), Some(tagger), Some("")] =
        std::array::from_fn(|_| lines.next())
    else {
        return Err(refused());
    };
    let oid = object.strip_prefix("object ").ok_or_else(refused)?;
    let name = tag.strip_prefix("tag ").ok_or_else(refused)?;
    let identity = tagger.strip_prefix("tagger ").ok_or_else(refused)?;
    if !matches!(oid.len(), 40 | 64)
        || !oid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !valid_ref(name)
        || identity.is_empty()
        || !lines.any(|line| !line.is_empty())
    {
        return Err(refused());
    }
    Ok(name)
}

fn valid_ref(name: &str) -> bool {
    const PREFIX: &str = "refs/tags/";
    PREFIX.len() + name.len() <= 256
        && name.bytes().all(|byte| matches!(byte, b'!'..=b'~'))
        && statement::is_full_tag_ref(&format!("{PREFIX}{name}"))
}

#[implements("FR-021-AC-2")]
pub(crate) fn check_purpose(payload: &str, purpose: &Purpose, audience: &str) -> Result<()> {
    let name = parse_base(payload)?;
    statement::validate_atom(audience)?;
    let compatible = match purpose {
        Purpose::EaApproval { repository, .. } => repository == audience,
        Purpose::Release { tag, subjects, .. } => {
            tag.strip_prefix("refs/tags/") == Some(name) && (2..=4).contains(&subjects.len())
        }
        Purpose::ManualAttestation { .. }
        | Purpose::RelayInstruction { .. }
        | Purpose::CliApproval { .. }
        | Purpose::CliDenial { .. }
        | Purpose::Package { .. } => false,
    };
    if !compatible {
        return Err(invalid(
            "purpose or audience does not match the Git tag proposal",
        ));
    }
    Ok(())
}

#[implements("FR-021-AC-1", "FR-021-AC-2")]
pub(crate) fn check_request(payload: &str, request: &Request) -> Result<()> {
    let fields = request.statement().fields();
    check_purpose(payload, &fields.purpose, &fields.audience)?;
    let [companion, primary] = fields.signers.as_slice() else {
        return Err(invalid("Git tag purpose requires an ordered dual key set"));
    };
    if companion.role != KeyRole::Companion
        || companion.key_type != KeyType::COMPANION
        || primary.role != KeyRole::Primary
        || !matches!(
            primary.key_type,
            KeyType::Ed25519Sk | KeyType::EcdsaSk | KeyType::Ecdsa384Sk
        )
        || request.binding().profile != Profile::FullV2
        || fields.subject_digest != statement::digest(payload.as_bytes())
        || fields.nonce.is_none()
        || fields
            .expires_at
            .and_then(|expiry| expiry.checked_sub(fields.issued_at))
            != Some(crate::workflow::DEFAULT_LIFETIME_SECONDS)
    {
        return Err(invalid(
            "Signet Request does not bind the exact Git tag proposal",
        ));
    }
    Ok(())
}

#[implements("FR-021-AC-1")]
fn check_response(payload: &str, response: &Response) -> Result<()> {
    check_request(payload, response.request())?;
    if !matches!(
        response.signatures(),
        [companion, primary] if companion.role == KeyRole::Companion && primary.role == KeyRole::Primary
    ) {
        return Err(invalid("invalid Git tag purpose signature order"));
    }
    Ok(())
}

#[implements("FR-021-AC-1", "FR-021-AC-3")]
#[cfg(any(feature = "cli", test))]
pub(crate) fn append_proof(payload: &str, response: Response) -> Result<(String, String)> {
    check_response(payload, &response)?;
    let proof = GitTagPurposeProof {
        protocol: PROTOCOL.to_owned(),
        response,
    };
    let canonical = statement::canonical(&proof)?;
    if canonical.len() > statement::MAX_INPUT {
        return Err(invalid("Git tag purpose proof exceeds 1 MiB"));
    }
    let digest = statement::digest(&canonical);
    let value = STANDARD.encode(canonical);
    Ok((format!("{payload}{PROOF}: {value}\n"), digest))
}

/// Check the complete object's bound and remove the two final carrier lines
/// from its native signed payload. Supply the exact payload length located
/// by the caller's Git signature parser. The returned slice is the exact
/// subject of the purpose Response. Native signature verification is separate.
#[implements("FR-021-AC-1", "FR-021-AC-2")]
pub fn decode_payload(tag_object: &[u8], native_payload_len: usize) -> Result<(&str, Response)> {
    let refused = || invalid("invalid or missing Git tag purpose carrier");
    if tag_object.len() > MAX_TAG_OBJECT {
        return Err(refused());
    }
    let (payload, armor) = tag_object
        .split_at_checked(native_payload_len)
        .ok_or_else(refused)?;
    if !armor.starts_with(b"-----BEGIN SSH SIGNATURE-----\n")
        || !armor.ends_with(b"\n-----END SSH SIGNATURE-----\n")
    {
        return Err(refused());
    }
    let payload = std::str::from_utf8(payload).map_err(|_| refused())?;
    let (purpose_payload, second) = payload
        .strip_suffix('\n')
        .and_then(|text| text.rsplit_once('\n'))
        .ok_or_else(refused)?;
    decode_base64(
        second
            .strip_prefix("Second-Signature: ")
            .ok_or_else(refused)?,
        MAX_SECOND_BASE64,
    )?;
    let (base, proof) = purpose_payload.rsplit_once('\n').ok_or_else(refused)?;
    // The split points at a newline already in the input. Preserve it in B.
    let base = &purpose_payload[..base.len() + 1];
    let proof = decode_base64(
        proof
            .strip_prefix("Signet-Purpose-Proof: ")
            .ok_or_else(refused)?,
        MAX_PROOF_BASE64,
    )?;
    let decoded: GitTagPurposeProof = statement::decode(&proof, ErrorLayer::Request)?;
    if decoded.protocol != PROTOCOL || statement::canonical(&decoded)? != proof {
        return Err(refused());
    }
    check_response(base, &decoded.response)?;
    Ok((base, decoded.response))
}

/// Check the independent receiver enrollment is eligible for both tag layers.
#[implements("FR-021-AC-3")]
pub fn check_enrollment(receiver: &PublicEnrollment) -> Result<()> {
    let primary = receiver.keys().primary();
    let primary_mode = matches!(
        primary.mode,
        SignerMode::YubikeyUv | SignerMode::YubikeyTouch
    );
    if !primary_mode
        || !receiver.keys().companion().is_some_and(|key| {
            key.mode == SignerMode::Software && key.key_type == KeyType::COMPANION
        })
    {
        return Err(Error::new(
            ErrorCode::Policy,
            ErrorLayer::Policy,
            "Git tag purpose requires an enrolled YubiKey primary and ML-DSA-44 companion",
        ));
    }
    Ok(())
}

/// Check exact independent caller context before signature observation, then
/// re-evaluate the proof with the receiver's policy, clock, and OpenSSH.
///
/// The caller combines this purpose verdict and its observed flags with the
/// independently verified native transport and its own publication policy.
#[implements("FR-021-AC-2", "FR-021-AC-4")]
pub fn reevaluate(
    base: &str,
    response: &Response,
    expected: &Purpose,
    audience: &str,
    enrollment: &PublicEnrollment,
    policy: &SelectedPolicy,
    clock: &dyn ReceiverClock,
    tool: &OpenSsh,
) -> Result<AcceptanceVerdict> {
    let receiver = receiver_for(base, response, expected, audience, enrollment)?;
    acceptance::reevaluate(response, &receiver, policy, audience, clock, tool)
}

/// Re-evaluate the exact purpose and tag payload through the receiver's
/// signature provider, without consuming the Request nonce or window.
#[implements("FR-021-AC-2", "FR-021-AC-4")]
pub fn reevaluate_with(
    base: &str,
    response: &Response,
    expected: &Purpose,
    audience: &str,
    enrollment: &PublicEnrollment,
    policy: &SelectedPolicy,
    clock: &dyn ReceiverClock,
    provider: &dyn SignatureProvider,
) -> Result<AcceptanceVerdict> {
    let receiver = receiver_for(base, response, expected, audience, enrollment)?;
    acceptance::reevaluate_with(
        response,
        &receiver,
        policy,
        ExpectedContext {
            purpose: expected.kind(),
            audience,
            subject_digest: &response.request().statement().fields().subject_digest,
        },
        clock,
        provider,
    )
}

#[implements("FR-021-AC-2", "FR-021-AC-4")]
fn receiver_for(
    base: &str,
    response: &Response,
    expected: &Purpose,
    audience: &str,
    enrollment: &PublicEnrollment,
) -> Result<ReceiverEnrollment> {
    check_response(base, response)?;
    let fields = response.request().statement().fields();
    if &fields.purpose != expected || fields.audience != audience {
        return Err(Error::new(
            ErrorCode::Policy,
            ErrorLayer::Request,
            "Git tag purpose differs from the receiver expectation",
        ));
    }
    check_enrollment(enrollment)?;
    if fields.principal != enrollment.principal() || fields.signers != enrollment.signers() {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "Git tag purpose key set differs from the receiver enrollment",
        ));
    }
    ReceiverEnrollment::from_public(enrollment, enrollment.allowed_signers())
}

#[cfg(test)]
mod tests;
