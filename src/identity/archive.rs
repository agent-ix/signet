// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Records of accepted decisions, judged again later from the record alone. A
//! record states a receiver's recorded time, which is no trusted signing time,
//! and it authorizes nothing.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use super::certificate::{Certificates, CertifiedKeys, RevocationList};
use super::evidence::Binding;
#[cfg(feature = "identity")]
use super::evidence::{NonApproval, Outcome};
#[cfg(feature = "identity")]
use super::key_enrollment::{EnrollmentEvidence, IntakeRecord};
use super::policy::OrganisationPolicy;
#[cfg(feature = "identity")]
use super::push::{self, AcceptedPush, Proof, PushProfile, PushReceiver, PushRequest};
#[cfg(feature = "identity")]
use super::token::{KeySet, Secret};
use crate::acceptance::{self, AcceptanceVerdict, ReceiverClock, SelectedPolicy};
use crate::grading::{Grade, VerifierPolicy};
use crate::openssh::OpenSsh;
use crate::replay::ReplayStore;
use crate::session::{private_dir, read_private, write_new};
#[cfg(feature = "identity")]
use crate::statement::Request;
use crate::statement::{canonical, decode, digest, is_digest, Response};
use crate::{Error, ErrorCode, ErrorLayer, Result};

const VERSION: u32 = 1;
/// The renderer that made the text every recorded request binds.
const RENDERER: &str = "signet/2";

fn refused(message: &'static str) -> Error {
    Error::new(ErrorCode::Policy, ErrorLayer::Policy, message)
}

fn damaged(message: &'static str) -> Error {
    Error::new(ErrorCode::Artifact, ErrorLayer::Policy, message)
}

/// The recorded evidence of one decision.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum DecisionEvidence {
    /// Signatures by certified keys.
    Certificates {
        response: Response,
        keys: CertifiedKeys,
        revocations: RevocationList,
        verifier_policy: VerifierPolicy,
        audience: String,
    },
    /// Signatures by keys this receiver enrolled itself.
    #[cfg(feature = "identity")]
    Enrollment {
        response: Response,
        intake: Box<IntakeRecord>,
        verifier_policy: VerifierPolicy,
        audience: String,
    },
    /// A provider's signed answer to a push.
    #[cfg(feature = "identity")]
    Push {
        request: Request,
        issuer: String,
        subject: String,
        token: Secret,
        provider_keys: KeySet,
        keys_source: String,
        audience: String,
    },
}
/// One accepted decision with everything it rested on.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DecisionRecord {
    version: u32,
    decided_at: u64,
    organisation: OrganisationPolicy,
    renderer: String,
    evidence: DecisionEvidence,
}

/// The receiver's own side of a decision on signatures.
#[derive(Clone, Copy)]
pub struct Verifier<'a> {
    /// The algorithm policy in force.
    pub policy: &'a SelectedPolicy,
    /// The receiver's audience.
    pub audience: &'a str,
    /// The receiver's clock.
    pub clock: &'a dyn ReceiverClock,
    /// The selected OpenSSH.
    pub tool: &'a OpenSsh,
    /// The store of consumed nonces.
    pub replay: &'a ReplayStore,
}
impl std::fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

/// A recorded decision that still holds at its recorded instant. It converts to
/// nothing that can approve.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayedDecision {
    recorded_at: u64,
    subject: String,
    principal: String,
    request_digest: String,
    policy_revision: u64,
}
impl ReplayedDecision {
    /// The receiver's clock at the decision: recorded time, not trusted time.
    pub const fn recorded_at(&self) -> u64 {
        self.recorded_at
    }
    /// The person's stable subject identifier.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// The local principal.
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// Digest of the exact request.
    pub fn request_digest(&self) -> &str {
        &self.request_digest
    }
    /// Revision of the organisation policy that was in force.
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }
}

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> Result<u64> {
        Ok(self.0)
    }
}
/// Judge a recorded response at the recorded instant by its recorded Bindings.
#[implements("FR-019-AC-6", "FR-025-AC-7")]
fn judge_response(
    response: &Response,
    bindings: &[Binding],
    record: &DecisionRecord,
    verifier_policy: &VerifierPolicy,
    audience: &str,
    tool: &OpenSsh,
) -> Result<ReplayedDecision> {
    let fields = response.request().statement().fields();
    let purpose = fields.purpose.kind();
    let enrollment =
        Binding::enrollment(bindings, &record.organisation, &fields.principal, purpose)?
            .recorded(purpose, record.decided_at)?;
    let verdict = acceptance::reevaluate(
        response,
        &enrollment,
        &SelectedPolicy::library(verifier_policy.clone())?,
        audience,
        &At(record.decided_at),
        tool,
    )?;
    if verdict.grade() != Grade::Approved || !verdict.window_open() {
        return Err(refused("the recorded response was not an approval then"));
    }
    let subject = bindings
        .first()
        .map(|binding| binding.subject.clone())
        .unwrap_or_default();
    Ok(ReplayedDecision {
        recorded_at: record.decided_at,
        subject,
        principal: fields.principal.clone(),
        request_digest: digest(&response.request().signing_bytes()?),
        policy_revision: record.organisation.revision(),
    })
}

/// Where decisions are kept: the records in one private directory, and the
/// digest of each accepted record in another that the caller protects apart.
#[derive(Debug)]
pub struct Archive {
    records: PathBuf,
    anchors: PathBuf,
    #[cfg(feature = "identity")]
    profile: PushProfile,
}
impl Archive {
    /// Select two private directories, neither inside the other.
    #[implements("FR-019-AC-6")]
    pub fn new(records: &Path, anchors: &Path) -> Result<Self> {
        let place = |directory: &Path| {
            private_dir(directory, ErrorLayer::Policy)?;
            std::fs::canonicalize(directory).map_err(Error::io_at(ErrorLayer::Policy))
        };
        let (records, anchors) = (place(records)?, place(anchors)?);
        if records.starts_with(&anchors) || anchors.starts_with(&records) {
            return Err(refused("records and anchors need separate directories"));
        }
        Ok(Self {
            records,
            anchors,
            #[cfg(feature = "identity")]
            profile: PushProfile::KEYCLOAK,
        })
    }
    /// Judge recorded pushes by this profile.
    #[cfg(feature = "identity")]
    #[must_use]
    pub const fn with_profile(mut self, profile: PushProfile) -> Self {
        self.profile = profile;
        self
    }
    fn paths(&self, record: &str) -> Result<(PathBuf, PathBuf)> {
        let name = is_digest(record)
            .then(|| record.strip_prefix("sha256:"))
            .flatten()
            .ok_or_else(|| refused("a decision is named by the digest of its record"))?;
        Ok((
            self.records.join(format!("{name}.json")),
            self.anchors.join(name),
        ))
    }

    /// Accept a response by certified keys and keep the evidence. Returns the
    /// verdict and, when it was accepted, the digest that names the decision.
    /// `authority` is the receiver's authority directory.
    #[implements("FR-019-AC-6", "FR-025-AC-7")]
    pub fn accept_certified(
        &self,
        response: &Response,
        keys: &CertifiedKeys,
        authority: &Path,
        verifier: &Verifier<'_>,
    ) -> Result<(AcceptanceVerdict, Option<String>)> {
        let now = verifier.clock.now()?;
        let certificates = Certificates::open(authority, verifier.tool)?;
        let bindings = certificates.resolve_set(keys, now)?;
        let revocations = certificates.current_list(keys, now)?;
        self.accept_response(
            response,
            &bindings,
            certificates.policy(),
            now,
            verifier,
            DecisionEvidence::Certificates {
                response: response.clone(),
                keys: keys.clone(),
                revocations,
                verifier_policy: verifier.policy.policy().clone(),
                audience: verifier.audience.to_owned(),
            },
        )
    }
    /// Accept a response by the keys of this receiver's enrollment `number` and
    /// keep the evidence.
    #[cfg(feature = "identity")]
    #[implements("FR-019-AC-6", "FR-024-AC-4")]
    pub fn accept_enrolled(
        &self,
        response: &Response,
        enrollments: &EnrollmentEvidence,
        number: u64,
        verifier: &Verifier<'_>,
    ) -> Result<(AcceptanceVerdict, Option<String>)> {
        let now = verifier.clock.now()?;
        let (intake, bindings) = enrollments.resolve_set(number, now)?;
        self.accept_response(
            response,
            &bindings,
            enrollments.policy(),
            now,
            verifier,
            DecisionEvidence::Enrollment {
                response: response.clone(),
                intake: Box::new(intake),
                verifier_policy: verifier.policy.policy().clone(),
                audience: verifier.audience.to_owned(),
            },
        )
    }
    fn accept_response(
        &self,
        response: &Response,
        bindings: &[Binding],
        policy: &OrganisationPolicy,
        now: u64,
        verifier: &Verifier<'_>,
        evidence: DecisionEvidence,
    ) -> Result<(AcceptanceVerdict, Option<String>)> {
        let fields = response.request().statement().fields();
        let enrollment =
            Binding::enrollment(bindings, policy, &fields.principal, fields.purpose.kind())?;
        // The grade first, so that a refusal keeps its own verdict.
        let verdict = acceptance::reevaluate(
            response,
            &enrollment,
            verifier.policy,
            verifier.audience,
            verifier.clock,
            verifier.tool,
        )?;
        if verdict.grade() != Grade::Approved {
            return Ok((verdict, None));
        }
        let (verdict, name) = self.decide(policy, now, evidence, verifier.tool, || {
            let verdict = acceptance::accept(
                response,
                &enrollment,
                verifier.policy,
                verifier.audience,
                verifier.clock,
                verifier.tool,
                verifier.replay,
            )?;
            if verdict.accepted() {
                Ok(verdict)
            } else {
                Err(refused("the response stopped being an approval"))
            }
        })?;
        Ok((verdict, Some(name)))
    }
    /// Accept a push and keep the evidence. Returns the digest that names the
    /// decision with it.
    #[cfg(feature = "identity")]
    #[implements("FR-019-AC-6")]
    pub fn accept_push(
        &self,
        request: &PushRequest,
        proof: &Proof,
        policy: &OrganisationPolicy,
        verifier: &Verifier<'_>,
    ) -> Result<(AcceptedPush, String)> {
        let (token, keys, keys_source) = proof.evidence();
        let evidence = DecisionEvidence::Push {
            request: request.request().clone(),
            issuer: request.provider().issuer.clone(),
            subject: request.subject().to_owned(),
            token: token.clone(),
            provider_keys: keys.clone(),
            keys_source: keys_source.clone(),
            audience: verifier.audience.to_owned(),
        };
        let now = verifier.clock.now()?;
        self.decide(policy, now, evidence, verifier.tool, || {
            let receiver = PushReceiver {
                policy,
                audience: verifier.audience,
                profile: &self.profile,
            };
            push::accept(request, proof, receiver, verifier.clock, verifier.replay)
        })
    }
    /// Write the record, judge it as a later reader will, commit, then anchor
    /// it. A record without an anchor is no decision.
    #[implements("FR-019-AC-6")]
    fn decide<T>(
        &self,
        organisation: &OrganisationPolicy,
        decided_at: u64,
        evidence: DecisionEvidence,
        tool: &OpenSsh,
        commit: impl FnOnce() -> Result<T>,
    ) -> Result<(T, String)> {
        let bytes = canonical(&DecisionRecord {
            version: VERSION,
            decided_at,
            organisation: organisation.clone(),
            renderer: RENDERER.into(),
            evidence,
        })
        .map_err(|error| error.at(ErrorLayer::Policy))?;
        self.judge(&bytes, tool)?;
        let name = digest(&bytes);
        let (record, anchor) = self.paths(&name)?;
        write_new(&record, &bytes, ErrorLayer::Policy)?;
        let committed = match commit() {
            Ok(committed) => committed,
            Err(error) => {
                // It proves nothing without an anchor; a leftover is harmless.
                let _ = std::fs::remove_file(&record);
                return Err(error);
            }
        };
        write_new(&anchor, name.as_bytes(), ErrorLayer::Policy)?;
        Ok((committed, name))
    }

    /// Judge a recorded decision again, from its record and its anchor alone.
    #[implements("FR-019-AC-6")]
    pub fn replay(&self, record: &str, tool: &OpenSsh) -> Result<ReplayedDecision> {
        let (path, anchor) = self.paths(record)?;
        let anchored = read_private(&anchor, ErrorLayer::Policy)
            .map_err(|_| damaged("the decision has no anchor"))?;
        let bytes = read_private(&path, ErrorLayer::Policy)
            .map_err(|_| damaged("the decision's record cannot be read"))?;
        if anchored != record.as_bytes() || digest(&bytes) != record {
            return Err(damaged("the decision's record is not the anchored one"));
        }
        self.judge(&bytes, tool)
    }
    #[implements("FR-019-AC-6")]
    fn judge(&self, bytes: &[u8], tool: &OpenSsh) -> Result<ReplayedDecision> {
        let record: DecisionRecord = decode(bytes, ErrorLayer::Policy)?;
        if record.version != VERSION || record.renderer != RENDERER {
            return Err(refused("unsupported decision record or renderer version"));
        }
        match &record.evidence {
            DecisionEvidence::Certificates {
                response,
                keys,
                revocations,
                verifier_policy,
                audience,
            } => {
                let certificates =
                    Certificates::captured(record.organisation.clone(), revocations.clone(), tool)?;
                let bindings = certificates.resolve_set(keys, record.decided_at)?;
                judge_response(
                    response,
                    &bindings,
                    &record,
                    verifier_policy,
                    audience,
                    tool,
                )
            }
            #[cfg(feature = "identity")]
            DecisionEvidence::Enrollment {
                response,
                intake,
                verifier_policy,
                audience,
            } => {
                let bindings = intake.verify_again(&record.organisation, tool)?;
                judge_response(
                    response,
                    &bindings,
                    &record,
                    verifier_policy,
                    audience,
                    tool,
                )
            }
            #[cfg(feature = "identity")]
            DecisionEvidence::Push {
                request,
                issuer,
                subject,
                token,
                provider_keys,
                keys_source,
                audience,
            } => {
                let policy = &record.organisation;
                let pushed = PushRequest::new(
                    request.statement().clone(),
                    policy.provider_of(issuer),
                    subject,
                )?;
                if pushed.request() != request {
                    return Err(NonApproval::new(Outcome::Invalid, "another_profile").into());
                }
                let proof = Proof::read(
                    token.clone(),
                    provider_keys.clone(),
                    keys_source,
                    &self.profile,
                    policy,
                    issuer,
                    record.decided_at,
                )?;
                let receiver = PushReceiver {
                    policy,
                    audience,
                    profile: &self.profile,
                };
                push::evaluate(&pushed, &proof, receiver, record.decided_at)?;
                Ok(ReplayedDecision {
                    recorded_at: record.decided_at,
                    subject: subject.clone(),
                    principal: request.statement().fields().principal.clone(),
                    request_digest: pushed.digest().to_owned(),
                    policy_revision: policy.revision(),
                })
            }
        }
    }
}
