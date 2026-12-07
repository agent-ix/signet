// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Core-owned preparation, durable admission and consuming completion.
use super::*;

/// Validated immutable selection; preparation alone never permits key use.
#[derive(Debug, Eq, PartialEq)]
pub struct SignSelection {
    session_id: Uuid,
    operation_id: Uuid,
    request_digest: String,
    bytes: Vec<u8>,
    public_key: Vec<u8>,
    namespace: String,
    pub(super) enrollment: Enrollment,
    provenance: Provenance,
}
impl SignSelection {
    /// Exact common canonical Request bytes.
    #[implements("FR-011-AC-1", "FR-011-AC-3")]
    pub fn signing_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Selected public OpenSSH record; this is not a private key handle.
    #[implements("FR-011-AC-3")]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    /// Exact independently enrolled fingerprint.
    #[implements("FR-011-AC-3")]
    pub fn fingerprint(&self) -> &str {
        &self.enrollment.primary().public.fingerprint
    }
    /// Common namespace selected by the request purpose.
    #[implements("FR-011-AC-3")]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
    /// Enrolled key type of the signing key.
    pub fn key_type(&self) -> KeyType {
        self.enrollment.primary().public.key_type
    }
    /// Declared route, independent of native trust or key possession.
    #[implements("FR-011-AC-6")]
    pub fn mode(&self) -> SignerMode {
        self.enrollment.primary().public.mode
    }
}

/// Run the shared preflight without beginning an attempted operation.
#[implements(
    "FR-011-AC-1",
    "FR-011-AC-2",
    "FR-004-AC-3",
    "FR-004-AC-8",
    "FR-004-AC-12",
    "FR-004-AC-13"
)]
pub fn prepare_sign(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<SignSelection> {
    Ok(preflight(session, tool, policy)?.0)
}

/// Every check before the begin transition, ending with the signer capability
/// begin and signing require.
#[implements("FR-004-AC-13", "FR-005-AC-12", "FR-015-AC-7")]
fn preflight(
    session: &Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
) -> Result<(SignSelection, SignerCapability)> {
    let record = session.record();
    if record.kind != OperationKind::Sign || record.stage != Stage::NotStarted {
        return Err(Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "sign was already attempted; explicitly reconcile without replay",
        ));
    }
    session.check_request_claim()?;
    ensure_tool(session, tool)?;
    session.check_artifacts()?;
    match std::fs::symlink_metadata(session.signature_path()) {
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "existing signature requires explicit reconciliation before any signing work",
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::io_at(ErrorLayer::Session)(error)),
    }
    let enrollment = record.enrollment.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::Identity,
            ErrorLayer::Session,
            "signing enrollment missing",
        )
    })?;
    let request = record
        .request
        .as_ref()
        .ok_or_else(|| Error::new(ErrorCode::Invalid, ErrorLayer::Session, "request missing"))?;
    let statement = request.statement().fields();
    if statement.signers != enrollment.signers() || statement.principal != enrollment.principal() {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Identity,
            "request does not select the enrolled principal and signers",
        ));
    }
    let primary = &enrollment.primary().public;
    let capability = tool.signer_capability(primary.key_type, primary.mode)?;
    check_identity(enrollment, tool)?;
    if policy.snapshot()?.enrollment != *enrollment {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Policy,
            "current policy differs from the selected signing identity",
        ));
    }
    let bytes = request.signing_bytes()?;
    let selection = SignSelection {
        session_id: record.session_id,
        operation_id: record.operation_id,
        request_digest: digest(&bytes),
        bytes,
        public_key: session::read_bounded(&enrollment.primary().public_key, ErrorLayer::Identity)?,
        namespace: request.statement().fields().purpose.namespace().to_owned(),
        enrollment: enrollment.clone(),
        provenance: record.provenance.clone(),
    };
    Ok((selection, capability))
}

/// Exclusive, nonserializable authority for one already checkpointed attempt.
///
/// Dropping this value does not perform I/O or undo the durable Begin. Resume
/// may inspect an artifact, but cannot issue another ticket for that session.
#[must_use]
pub struct WorkTicket<'s> {
    session: &'s mut Session,
    selection: SignSelection,
    capability: SignerCapability,
}

/// Repeat preflight and durably record Begin before returning any work authority.
#[implements("FR-011-AC-1", "FR-011-AC-2", "FR-004-AC-1", "FR-004-AC-7")]
pub fn begin_sign_work<'s>(
    session: &'s mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
) -> Result<WorkTicket<'s>> {
    begin_sign_work_guarded(session, tool, policy, selection, action, &|| Ok(()))
}

/// Admit work with an embedding consumer's nonblocking cancellation/deadline check.
/// The final check after preflight is the admission linearization point. A
/// caller must recheck before using authority and complete unknown on refusal,
/// retaining any independently observed child exit during cleanup.
#[implements(
    "FR-011-AC-1",
    "FR-011-AC-2",
    "FR-011-AC-5",
    "FR-004-AC-1",
    "FR-004-AC-7"
)]
pub fn begin_sign_work_guarded<'s>(
    session: &'s mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    selection: &SignSelection,
    action: OperatorAction,
    check: &dyn Fn() -> Result<()>,
) -> Result<WorkTicket<'s>> {
    let (actual, capability) = preflight(session, tool, policy)?;
    if actual != *selection {
        return Err(Error::new(
            ErrorCode::Identity,
            ErrorLayer::Session,
            "prepared selection differs from this operation",
        ));
    }
    check()?;
    session.begin(tool, &capability)?;
    session.record_mut().operator_action = action;
    session.record_mut().pending_action =
        "One signing attempt admitted; uncertainty requires explicit reconciliation, never replay."
            .into();
    session.save()?;
    Ok(WorkTicket {
        session,
        selection: actual,
        capability,
    })
}

#[implements("FR-011-AC-2", "FR-011-AC-5", "FR-004-AC-5")]
fn guarded_failure(mut evidence: CompletionEvidence, error: Error) -> CompletionEvidence {
    let cancelled = error.code == ErrorCode::Cancelled;
    evidence.failure = Some(error);
    if cancelled {
        evidence.with_operator_action(OperatorAction::CancelAttempted)
    } else {
        evidence
    }
}

/// Child observation and attempt certainty, with one independently stored exit.
pub struct CompletionEvidence {
    command_exit: Option<i32>,
    failure: Option<Error>,
    operator_action: Option<OperatorAction>,
}
impl CompletionEvidence {
    /// Observe a completed child; verification remains a separate decision.
    #[implements("FR-011-AC-2")]
    pub fn observed(command_exit: Option<i32>) -> Self {
        Self {
            command_exit,
            failure: None,
            operator_action: None,
        }
    }
    /// Preserve an uncertain attempt and its original safe failure.
    #[implements("FR-011-AC-2", "FR-011-AC-5")]
    pub fn unknown(command_exit: Option<i32>, failure: Error) -> Self {
        Self {
            command_exit,
            failure: Some(failure),
            operator_action: None,
        }
    }
    /// Record an actual operator report independently of native/child outcomes.
    #[implements("FR-011-AC-2", "FR-004-AC-5")]
    pub fn with_operator_action(mut self, action: OperatorAction) -> Self {
        self.operator_action = Some(action);
        self
    }
}
impl WorkTicket<'_> {
    /// The signer capability this attempt was admitted with.
    pub fn capability(&self) -> &SignerCapability {
        &self.capability
    }

    /// Reconcile an observed completion only if cancellation/deadline still allows
    /// commit after all blocking inspection. Unknown completion never reconciles.
    /// The post-inspection check linearizes success; persistence is nonpreemptible.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-5",
        "FR-004-AC-9"
    )]
    pub fn complete_guarded(
        mut self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        if evidence.failure.is_some() {
            return self.complete(tool, policy, evidence);
        }
        if let Err(error) = check() {
            return self.complete(tool, policy, guarded_failure(evidence, error));
        }
        let observed = inspect_sign_session(self.session, tool, policy);
        if let Err(error) = check() {
            return self.complete(tool, policy, guarded_failure(evidence, error));
        }
        let observed = match observed {
            Ok(observed) => observed,
            Err(error) => return self.complete(tool, policy, guarded_failure(evidence, error)),
        };
        self.persist_completion(evidence)?;
        apply_sign_observation(self.session, observed)?.map_or(Ok(()), Err)
    }

    /// Consume one completion. Unknown outcomes never automatically reconcile.
    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-2",
        "FR-004-AC-5",
        "FR-004-AC-9"
    )]
    pub fn complete(
        mut self,
        tool: &OpenSsh,
        policy: &dyn IdentityPolicy,
        evidence: CompletionEvidence,
    ) -> Result<()> {
        self.persist_completion(evidence)?;
        seal_owned(self.session)?;
        finish_sign(self.session, tool, policy)
    }

    #[implements(
        "FR-011-AC-2",
        "FR-011-AC-5",
        "FR-004-AC-1",
        "FR-004-AC-5",
        "FR-004-AC-9"
    )]
    fn persist_completion(&mut self, evidence: CompletionEvidence) -> Result<()> {
        let session = &mut *self.session;
        let record = session.record();
        if record.stage != Stage::AwaitingHuman
            || record.session_id != self.selection.session_id
            || record.operation_id != self.selection.operation_id
            || record.request_digest.as_deref() != Some(self.selection.request_digest.as_str())
        {
            return Err(Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "work ticket is no longer current",
            ));
        }
        session.record_mut().command_exit = evidence.command_exit;
        if let Some(action) = evidence.operator_action {
            session.record_mut().operator_action = action;
        }
        let outcome = if evidence.failure.is_some() {
            AttemptOutcome::OutcomeUnknown
        } else {
            AttemptOutcome::Completed(evidence.command_exit)
        };
        observe_attempt(session, outcome)?;
        let saved = session.save();
        if let Some(original) = evidence.failure {
            if let Err(mut storage) = saved {
                storage
                    .context
                    .insert("operation_failure".into(), original.code.as_str().into());
                return Err(storage);
            }
            return Err(original);
        }
        saved
    }
}
