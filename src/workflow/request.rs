// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Creating a request file, and importing one into a signing session.
use std::path::Path;

use ix_trace_rs::implements;
use uuid::Uuid;

use super::{guards::require_open, provenance};
use crate::acceptance::{ReceiverClock, SystemClock};
use crate::identity::{check_identity, IdentityPolicy};
use crate::keys::SignerMode;
use crate::openssh::OpenSsh;
use crate::session::{
    claim_request, write_new, OperatorAction, Session, SessionRecord, SignStage, SignStep,
    SignWork, Work, SESSION_VERSION,
};
use crate::statement::{digest, Profile, Request, Statement};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Write a strict statement as a Request to a fresh file. It needs no signer,
/// identity, policy or session and binds nothing locally.
#[implements("FR-001-AC-5", "FR-004-AC-17", "FR-004-AC-23", "FR-006-AC-9")]
pub fn create_request(statement: Statement, profile: Profile, output: &Path) -> Result<Request> {
    create_request_at(statement, profile, output, &SystemClock)
}
pub(super) fn create_request_at(
    statement: Statement,
    profile: Profile,
    output: &Path,
    clock: &dyn ReceiverClock,
) -> Result<Request> {
    let request = Request::new(statement, profile)?;
    require_open(request.statement(), clock)?;
    let refused = || {
        Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Output,
            "the output path cannot be created fresh",
        )
    };
    if std::fs::symlink_metadata(output).is_ok() {
        return Err(refused());
    }
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    drop(tempfile::NamedTempFile::new_in(parent).map_err(|_| refused())?);
    let bytes = serde_json::to_vec_pretty(&request).map_err(Error::json_at(ErrorLayer::Output))?;
    write_new(output, &bytes, ErrorLayer::Output)?;
    Ok(request)
}

/// Claim one exact request and create its signing session for the enrolled
/// signer. Every refusal leaves no claim and no session.
#[implements(
    "FR-004-AC-1",
    "FR-004-AC-12",
    "FR-004-AC-13",
    "FR-004-AC-15",
    "FR-004-AC-17",
    "FR-013-AC-2",
    "FR-015-AC-7"
)]
pub fn import_request(
    root: &Path,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    request: Request,
) -> Result<Session> {
    import_request_at(root, tool, policy, request, &SystemClock)
}
pub(super) fn import_request_at(
    root: &Path,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    request: Request,
    clock: &dyn ReceiverClock,
) -> Result<Session> {
    let enrollment = policy.snapshot()?.enrollment;
    let statement = request.statement().fields();
    if statement.signers != enrollment.signers() || statement.principal != enrollment.principal() {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "request does not select the enrolled principal and signers",
        ));
    }
    for key in enrollment.keys().iter() {
        tool.signer_capability(key.public.key_type, key.public.mode)?;
    }
    check_identity(&enrollment, tool)?;
    require_open(request.statement(), clock)?;
    let native = enrollment
        .keys()
        .iter()
        .any(|key| key.public.mode == SignerMode::MacosNative);
    let steps = enrollment
        .signers()
        .into_iter()
        .map(|signer| SignStep {
            role: signer.role,
            key_type: signer.key_type,
            fingerprint: signer.fingerprint,
            operator_action: OperatorAction::Unknown,
            verified: None,
        })
        .collect();
    let request_digest = digest(&request.signing_bytes()?);
    let record = SessionRecord {
        version: SESSION_VERSION,
        session_id: Uuid::new_v4(),
        operation_id: Uuid::new_v4(),
        provenance: provenance(tool, native),
        artifacts: Vec::new(),
        work: Work::Sign(Box::new(SignWork {
            stage: SignStage::NotStarted,
            request: request.clone(),
            request_digest: request_digest.clone(),
            enrollment,
            steps,
            attempt: None,
        })),
    };
    let _claim = claim_request(root, &request_digest, record.session_id, || {
        require_open(request.statement(), clock)
    })?;
    Session::create(root, record)
}
