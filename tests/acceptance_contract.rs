// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Graded acceptance, re-evaluation, policy selection and the replay store,
//! with real software signatures. Dual and security-key signature sets are
//! verified in the harness.
mod common;

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::Fixture;
use ix_signet::acceptance::{
    self, accept, accept_expected, reevaluate, reevaluate_with, AcceptanceState, AcceptanceStep,
    AcceptanceVerdict, ExpectedContext, PolicySources, ReceiverClock, SelectedPolicy,
    SignatureInput, SignatureProvider,
};
use ix_signet::enrollment::{PublicEnrollment, PublicKey};
use ix_signet::grading::{
    Grade, PolicySource, ProviderObservation, PurposeKind, RuleName, VerifierPolicy,
};
use ix_signet::identity::{LocalPolicy, ReceiverEnrollment};
use ix_signet::keys::{KeyRole, KeyType, SignerMode, Tier};
use ix_signet::openssh::Flags;
use ix_signet::openssh::OpenSsh;
use ix_signet::replay::{self, NonceState, NonceStep, ReplayStore};
use ix_signet::statement::{
    Profile, Request, Response, SignatureEntry, Statement, StatementFields,
};
use ix_signet::{session, workflow, Error, ErrorCode, ErrorLayer, Machine};
use ix_trace_rs::trace;

/// The verdict file of the golden vectors: built-in policy digest and PD-01.
const VECTORS: &str = include_str!("../spec/assurance/golden-vectors-v2.json");
/// Inside the fixture statement's window of 100 to 200.
const NOW: u64 = 150;

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> ix_signet::Result<u64> {
        Ok(self.0)
    }
}
/// A clock that moves between the two reads of one acceptance.
struct Stepping(Cell<u64>);
impl ReceiverClock for Stepping {
    fn now(&self) -> ix_signet::Result<u64> {
        let now = self.0.get();
        self.0.set(now + 50);
        Ok(now)
    }
}

fn kind(error: &Error) -> (ErrorCode, ErrorLayer) {
    (error.code, error.layer)
}
fn refusal(verdict: &AcceptanceVerdict) -> (ErrorCode, ErrorLayer) {
    kind(&verdict.refusal().expect("the grade is not approved"))
}

struct Receiving {
    fixture: Fixture,
    response: Response,
    receiver: ReceiverEnrollment,
    policy: SelectedPolicy,
    replay: ReplayStore,
}
impl Receiving {
    fn new() -> Self {
        let fixture = Fixture::new();
        let request = Request::new(fixture.statement(), Profile::FullV2).unwrap();
        let signature = sign(
            &fixture,
            &fixture.enrollment.primary().handle,
            &request,
            request.statement().fields().purpose.namespace(),
        );
        let response = Response::new(request, vec![primary_entry(signature)]).unwrap();
        let receiver = fixture.policy.receiver().unwrap();
        let replay = ReplayStore::new(&fixture.directory.path().join("replay")).unwrap();
        Self {
            fixture,
            response,
            receiver,
            policy: SelectedPolicy::built_in().unwrap(),
            replay,
        }
    }
    fn store(&self) -> PathBuf {
        self.fixture.directory.path().join("replay/nonces.json")
    }
    fn accept(&self, response: &Response, now: u64) -> ix_signet::Result<AcceptanceVerdict> {
        accept(
            response,
            &self.receiver,
            &self.policy,
            "local",
            &At(now),
            &self.fixture.tool,
            &self.replay,
        )
    }
    fn again(
        &self,
        receiver: &ReceiverEnrollment,
        policy: &SelectedPolicy,
        now: u64,
    ) -> AcceptanceVerdict {
        reevaluate(
            &self.response,
            receiver,
            policy,
            "local",
            &At(now),
            &self.fixture.tool,
        )
        .unwrap()
    }
    /// A response over `fields`, signed with the fixture's key in `namespace`
    /// or the purpose's own.
    fn signed(&self, fields: StatementFields, namespace: Option<&str>) -> Response {
        let statement = Statement::try_from(fields).unwrap();
        let request = Request::new(statement, Profile::FullV2).unwrap();
        let signature = sign(
            &self.fixture,
            &self.fixture.enrollment.primary().handle,
            &request,
            namespace.unwrap_or(request.statement().fields().purpose.namespace()),
        );
        Response::new(request, vec![primary_entry(signature)]).unwrap()
    }
}
fn primary_entry(signature: String) -> SignatureEntry {
    SignatureEntry {
        role: KeyRole::Primary,
        signature,
    }
}
fn sign(fixture: &Fixture, handle: &Path, request: &Request, namespace: &str) -> String {
    let payload = fixture
        .directory
        .path()
        .join(uuid::Uuid::new_v4().to_string());
    session::write_new(
        &payload,
        &request.signing_bytes().unwrap(),
        ErrorLayer::Session,
    )
    .unwrap();
    common::sign(&fixture.tool, handle, &payload, namespace).unwrap();
    std::fs::read_to_string(ix_signet::openssh::signature_path(&payload)).unwrap()
}
fn public_key(fixture: &Fixture) -> PublicKey {
    fixture.enrollment.primary().public.clone()
}
/// A receiver's imported public enrollment, written as its verifier policy.
fn receiver_of(directory: &Path, keys: Vec<PublicKey>) -> ReceiverEnrollment {
    let directory = directory.join(uuid::Uuid::new_v4().to_string());
    let public = PublicEnrollment::new("operator", keys).unwrap();
    session::private_dir(&directory, ErrorLayer::Policy).unwrap();
    for (name, bytes) in [
        ("allowed-signers", public.allowed_signers()),
        ("trusted-signer.json", serde_json::to_vec(&public).unwrap()),
    ] {
        session::write_new(&directory.join(name), &bytes, ErrorLayer::Policy).unwrap();
    }
    LocalPolicy::new(&directory).receiver().unwrap()
}
fn hardware_primary(fixture: &Fixture, key_type: KeyType) -> PublicKey {
    let software = public_key(fixture);
    // The same key bytes, under the name the declared type's records begin with.
    let blob = software.allowed_signers_line.rsplit(' ').next().unwrap();
    let record = format!("{} {blob}", key_type.public_names()[0]);
    PublicKey {
        mode: SignerMode::YubikeyTouch,
        key_type,
        declared_class: ix_signet::keys::default_class(SignerMode::YubikeyTouch),
        allowed_signers_line: common::signer_line("operator", &record),
        ..software
    }
}
fn companion() -> PublicKey {
    PublicKey {
        role: KeyRole::Companion,
        mode: SignerMode::Software,
        key_type: KeyType::Mldsa44Ed25519,
        declared_class: ix_signet::keys::default_class(SignerMode::Software),
        fingerprint: format!("SHA256:{}A", "C".repeat(42)),
        allowed_signers_line: common::signer_line("operator", "ssh-mldsa44-ed25519 CCCC"),
    }
}
fn rule_policy(rule: &str, extra: &str) -> SelectedPolicy {
    let text = format!("{{\"version\":1,\"default_rule\":{rule}{extra}}}");
    SelectedPolicy::library(VerifierPolicy::decode(text.as_bytes()).unwrap()).unwrap()
}

struct DeterministicProvider {
    calls: Cell<usize>,
    support_calls: Cell<usize>,
    payload: Vec<u8>,
    signature: Vec<u8>,
    allowed_signers: Vec<u8>,
    fingerprint: String,
}
impl SignatureProvider for DeterministicProvider {
    fn supports(&self, key_type: KeyType) -> ix_signet::Result<()> {
        self.support_calls.set(self.support_calls.get() + 1);
        assert_eq!(key_type, KeyType::Ed25519);
        Ok(())
    }

    fn observe(&self, input: SignatureInput<'_>) -> ix_signet::Result<ProviderObservation> {
        assert_eq!(input.payload, self.payload);
        assert_eq!(input.signature, self.signature);
        assert_eq!(input.namespace, "signet.cli-approval.v2");
        assert_eq!(input.principal, "operator");
        assert_eq!(input.role, KeyRole::Primary);
        assert_eq!(input.key_type, KeyType::Ed25519);
        assert_eq!(input.fingerprint, self.fingerprint);
        assert_eq!(input.allowed_signers, self.allowed_signers);
        self.calls.set(self.calls.get() + 1);
        Ok(ProviderObservation {
            signature_valid: true,
            principal_trusted: true,
            observed_key_type: Some(KeyType::Ed25519),
            fingerprint: Some(self.fingerprint.clone()),
            flags: Flags::default(),
        })
    }
}

#[derive(Default)]
struct AcceptingProvider {
    supported: RefCell<Vec<KeyType>>,
    observed: RefCell<Vec<KeyRole>>,
}
impl SignatureProvider for AcceptingProvider {
    fn supports(&self, key_type: KeyType) -> ix_signet::Result<()> {
        self.supported.borrow_mut().push(key_type);
        Ok(())
    }

    fn observe(&self, input: SignatureInput<'_>) -> ix_signet::Result<ProviderObservation> {
        self.observed.borrow_mut().push(input.role);
        Ok(ProviderObservation {
            signature_valid: true,
            principal_trusted: true,
            observed_key_type: Some(input.key_type),
            fingerprint: Some(input.fingerprint.to_owned()),
            flags: Flags { raw: Some(1) },
        })
    }
}

struct ScriptedProvider {
    supported: RefCell<Vec<KeyType>>,
    observed: Cell<usize>,
    unsupported: Option<KeyType>,
    observation: ProviderObservation,
}
impl SignatureProvider for ScriptedProvider {
    fn supports(&self, key_type: KeyType) -> ix_signet::Result<()> {
        self.supported.borrow_mut().push(key_type);
        if self.unsupported == Some(key_type) {
            return Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "scripted provider refuses this enrolled type",
            ));
        }
        Ok(())
    }

    fn observe(&self, _input: SignatureInput<'_>) -> ix_signet::Result<ProviderObservation> {
        self.observed.set(self.observed.get() + 1);
        Ok(self.observation.clone())
    }
}

struct UnsupportedProvider(Cell<usize>);
impl SignatureProvider for UnsupportedProvider {
    fn supports(&self, _key_type: KeyType) -> ix_signet::Result<()> {
        Err(Error::new(
            ErrorCode::Unavailable,
            ErrorLayer::Tool,
            "fixture provider does not support this key type",
        ))
    }

    fn observe(&self, _input: SignatureInput<'_>) -> ix_signet::Result<ProviderObservation> {
        self.0.set(self.0.get() + 1);
        unreachable!("unsupported provider must be refused before observation")
    }
}

#[test]
#[trace(
    "FR-020-AC-1",
    "FR-020-AC-4",
    "FR-020-AC-5",
    "FR-020-AC-6",
    "FR-020-AC-7"
)]
fn in_process_provider_reuses_signet_grading_without_accepting_or_launching_a_tool() {
    let fixture = Fixture::new();
    let public = PublicEnrollment::new("operator", vec![public_key(&fixture)]).unwrap();
    let allowed_signers = public.allowed_signers();
    let receiver = ReceiverEnrollment::from_public(&public, allowed_signers.clone()).unwrap();
    assert!(ReceiverEnrollment::from_public(&public, b"different trust".to_vec()).is_err());

    let request = Request::new(fixture.statement(), Profile::FullV2).unwrap();
    let signature = sign(
        &fixture,
        &fixture.enrollment.primary().handle,
        &request,
        request.statement().fields().purpose.namespace(),
    );
    let response = Response::new(request, vec![primary_entry(signature.clone())]).unwrap();
    let payload = response.request().signing_bytes().unwrap();
    let provider = DeterministicProvider {
        calls: Cell::new(0),
        support_calls: Cell::new(0),
        payload,
        signature: signature.into_bytes(),
        allowed_signers,
        fingerprint: fixture.fingerprint().to_owned(),
    };
    let policy = SelectedPolicy::built_in().unwrap();
    let native = reevaluate(
        &response,
        &receiver,
        &policy,
        "local",
        &At(NOW),
        &fixture.tool,
    )
    .unwrap();
    let fields = response.request().statement().fields();
    let expected = ExpectedContext {
        purpose: fields.purpose.kind(),
        audience: "local",
        subject_digest: &fields.subject_digest,
    };
    for wrong in [
        ExpectedContext {
            purpose: ix_signet::grading::PurposeKind::Release,
            ..expected
        },
        ExpectedContext {
            audience: "other-audience",
            ..expected
        },
        ExpectedContext {
            subject_digest: "sha256:different",
            ..expected
        },
    ] {
        assert!(
            reevaluate_with(&response, &receiver, &policy, wrong, &At(NOW), &provider).is_err()
        );
    }
    assert_eq!(
        provider.calls.get(),
        0,
        "context refusal precedes provider use"
    );
    assert_eq!(
        provider.support_calls.get(),
        0,
        "context refusal precedes support preflight"
    );
    let first =
        reevaluate_with(&response, &receiver, &policy, expected, &At(NOW), &provider).unwrap();
    let second =
        reevaluate_with(&response, &receiver, &policy, expected, &At(NOW), &provider).unwrap();
    assert_eq!(first, native);
    assert_eq!(second, first);
    assert!(!first.accepted());
    assert_eq!(provider.calls.get(), 2);

    let closed =
        reevaluate_with(&response, &receiver, &policy, expected, &At(201), &provider).unwrap();
    let closed_again =
        reevaluate_with(&response, &receiver, &policy, expected, &At(201), &provider).unwrap();
    assert!(!closed.window_open());
    assert!(!closed.accepted());
    assert_eq!(
        closed_again, closed,
        "closed-window re-evaluation is deterministic"
    );

    let mut claimed_fields = fields.clone();
    claimed_fields.principal = "response-claim".to_owned();
    let claimed_request = Request::new(
        Statement::try_from(claimed_fields).unwrap(),
        Profile::FullV2,
    )
    .unwrap();
    let claimed_response =
        Response::new(claimed_request, vec![primary_entry("opaque".into())]).unwrap();
    let claimed_fields = claimed_response.request().statement().fields();
    let claimed_context = ExpectedContext {
        purpose: claimed_fields.purpose.kind(),
        audience: "local",
        subject_digest: &claimed_fields.subject_digest,
    };
    let before_support = provider.support_calls.get();
    let before_observe = provider.calls.get();
    let error = reevaluate_with(
        &claimed_response,
        &receiver,
        &policy,
        claimed_context,
        &At(NOW),
        &provider,
    )
    .unwrap_err();
    assert_eq!(kind(&error), (ErrorCode::Identity, ErrorLayer::Identity));
    assert_eq!(provider.support_calls.get(), before_support);
    assert_eq!(provider.calls.get(), before_observe);
}

#[test]
#[trace("FR-020-AC-5")]
fn in_process_provider_re_evaluation_leaves_existing_replay_bytes_unchanged() {
    let receiving = Receiving::new();
    assert!(receiving
        .accept(&receiving.response, NOW)
        .unwrap()
        .accepted());
    let store_bytes = std::fs::read(receiving.store()).unwrap();
    let fields = receiving.response.request().statement().fields();
    let context = ExpectedContext {
        purpose: fields.purpose.kind(),
        audience: "local",
        subject_digest: &fields.subject_digest,
    };
    let verdict = reevaluate_with(
        &receiving.response,
        &receiving.receiver,
        &receiving.policy,
        context,
        &At(201),
        &AcceptingProvider::default(),
    )
    .unwrap();
    assert!(!verdict.window_open());
    assert!(!verdict.accepted());
    assert_eq!(std::fs::read(receiving.store()).unwrap(), store_bytes);
}

#[test]
#[trace("FR-020-AC-2", "FR-020-AC-3")]
fn in_process_provider_preserves_dual_role_order_and_missing_companion_grade() {
    let fixture = Fixture::new();
    let public = PublicEnrollment::new(
        "operator",
        vec![companion(), hardware_primary(&fixture, KeyType::Ed25519Sk)],
    )
    .unwrap();
    let receiver = ReceiverEnrollment::from_public(&public, public.allowed_signers()).unwrap();
    let mut fields = fixture.fields();
    fields.signers = public.signers();
    let request = Request::new(Statement::try_from(fields).unwrap(), Profile::FullV2).unwrap();
    let signature = sign(
        &fixture,
        &fixture.enrollment.primary().handle,
        &request,
        request.statement().fields().purpose.namespace(),
    );
    let complete = Response::new(
        request.clone(),
        vec![
            SignatureEntry {
                role: KeyRole::Companion,
                signature: "fixture companion signature".into(),
            },
            primary_entry(signature.clone()),
        ],
    )
    .unwrap();
    let incomplete = Response::new(request, vec![primary_entry(signature)]).unwrap();
    let policy = SelectedPolicy::built_in().unwrap();
    let fields = complete.request().statement().fields();
    let context = ExpectedContext {
        purpose: fields.purpose.kind(),
        audience: "local",
        subject_digest: &fields.subject_digest,
    };
    let unsupported = UnsupportedProvider(Cell::new(0));
    assert!(reevaluate_with(
        &complete,
        &receiver,
        &policy,
        context,
        &At(NOW),
        &unsupported,
    )
    .is_err());
    assert_eq!(unsupported.0.get(), 0);
    let provider = AcceptingProvider::default();
    let complete_verdict =
        reevaluate_with(&complete, &receiver, &policy, context, &At(NOW), &provider).unwrap();
    assert_eq!(complete_verdict.grade(), Grade::Approved);
    assert_eq!(
        *provider.observed.borrow(),
        vec![KeyRole::Companion, KeyRole::Primary]
    );

    provider.observed.borrow_mut().clear();
    let incomplete_verdict = reevaluate_with(
        &incomplete,
        &receiver,
        &policy,
        context,
        &At(NOW),
        &provider,
    )
    .unwrap();
    assert_eq!(incomplete_verdict.grade(), Grade::Incomplete);
    assert_eq!(*provider.observed.borrow(), vec![KeyRole::Primary]);
    assert_eq!(
        incomplete_verdict
            .signatures()
            .iter()
            .map(|signature| signature.role)
            .collect::<Vec<_>>(),
        vec![KeyRole::Companion, KeyRole::Primary]
    );
    assert!(!incomplete_verdict.signatures()[0].present);
    assert!(incomplete_verdict.signatures()[1].present);
    assert!(provider
        .supported
        .borrow()
        .contains(&KeyType::Mldsa44Ed25519));
}

#[test]
#[trace("FR-020-AC-2", "FR-020-AC-3", "FR-020-AC-4")]
fn in_process_provider_refuses_bad_observations_roles_and_late_unsupported_type() {
    let fixture = Fixture::new();
    let public = PublicEnrollment::new("operator", vec![public_key(&fixture)]).unwrap();
    let receiver = ReceiverEnrollment::from_public(&public, public.allowed_signers()).unwrap();
    let request = Request::new(fixture.statement(), Profile::FullV2).unwrap();
    let response = Response::new(request, vec![primary_entry("opaque signature".into())]).unwrap();
    let policy = SelectedPolicy::built_in().unwrap();
    let fields = response.request().statement().fields();
    let context = ExpectedContext {
        purpose: fields.purpose.kind(),
        audience: "local",
        subject_digest: &fields.subject_digest,
    };
    let fingerprint = fixture.fingerprint().to_owned();
    let observations = [
        (
            ProviderObservation {
                signature_valid: false,
                principal_trusted: false,
                observed_key_type: None,
                fingerprint: None,
                flags: Flags::default(),
            },
            Grade::InvalidSignature,
        ),
        (
            ProviderObservation {
                signature_valid: true,
                principal_trusted: true,
                observed_key_type: Some(KeyType::Mldsa44Ed25519),
                fingerprint: Some(fingerprint.clone()),
                flags: Flags::default(),
            },
            Grade::KeyTypeMismatch,
        ),
        (
            ProviderObservation {
                signature_valid: true,
                principal_trusted: true,
                observed_key_type: Some(KeyType::Ed25519),
                fingerprint: Some("SHA256:different".into()),
                flags: Flags { raw: Some(5) },
            },
            Grade::Untrusted,
        ),
    ];
    for (observation, expected_grade) in observations {
        let provider = ScriptedProvider {
            supported: RefCell::new(Vec::new()),
            observed: Cell::new(0),
            unsupported: None,
            observation,
        };
        let verdict =
            reevaluate_with(&response, &receiver, &policy, context, &At(NOW), &provider).unwrap();
        assert_eq!(verdict.grade(), expected_grade);
        assert_eq!(provider.observed.get(), 1);
        if expected_grade == Grade::Untrusted {
            assert_eq!(verdict.signatures()[0].flags.raw, Some(5));
        }
    }

    let hardware = PublicEnrollment::new(
        "operator",
        vec![hardware_primary(&fixture, KeyType::Ed25519Sk)],
    )
    .unwrap();
    let hardware_receiver =
        ReceiverEnrollment::from_public(&hardware, hardware.allowed_signers()).unwrap();
    let mut hardware_fields = fixture.fields();
    hardware_fields.signers = hardware.signers();
    let hardware_request = Request::new(
        Statement::try_from(hardware_fields).unwrap(),
        Profile::FullV2,
    )
    .unwrap();
    let hardware_response = Response::new(
        hardware_request.clone(),
        vec![primary_entry("opaque".into())],
    )
    .unwrap();
    let hardware_fields = hardware_request.statement().fields();
    let hardware_context = ExpectedContext {
        purpose: hardware_fields.purpose.kind(),
        audience: "local",
        subject_digest: &hardware_fields.subject_digest,
    };
    let missing_flag = ScriptedProvider {
        supported: RefCell::new(Vec::new()),
        observed: Cell::new(0),
        unsupported: None,
        observation: ProviderObservation {
            signature_valid: true,
            principal_trusted: true,
            observed_key_type: Some(KeyType::Ed25519Sk),
            fingerprint: Some(fixture.fingerprint().to_owned()),
            flags: Flags::default(),
        },
    };
    let missing_flag_verdict = reevaluate_with(
        &hardware_response,
        &hardware_receiver,
        &policy,
        hardware_context,
        &At(NOW),
        &missing_flag,
    )
    .unwrap();
    assert_eq!(missing_flag_verdict.grade(), Grade::PresenceMissing);

    let dual_public = PublicEnrollment::new(
        "operator",
        vec![companion(), hardware_primary(&fixture, KeyType::Ed25519Sk)],
    )
    .unwrap();
    let dual_receiver =
        ReceiverEnrollment::from_public(&dual_public, dual_public.allowed_signers()).unwrap();
    let mut dual_fields = fixture.fields();
    dual_fields.signers = dual_public.signers();
    let dual_request =
        Request::new(Statement::try_from(dual_fields).unwrap(), Profile::FullV2).unwrap();
    let dual_response = Response::new(
        dual_request.clone(),
        vec![
            SignatureEntry {
                role: KeyRole::Companion,
                signature: "companion".into(),
            },
            primary_entry("primary".into()),
        ],
    )
    .unwrap();
    let dual_fields = dual_request.statement().fields();
    let dual_context = ExpectedContext {
        purpose: dual_fields.purpose.kind(),
        audience: "local",
        subject_digest: &dual_fields.subject_digest,
    };
    let later_unsupported = ScriptedProvider {
        supported: RefCell::new(Vec::new()),
        observed: Cell::new(0),
        unsupported: Some(KeyType::Ed25519Sk),
        observation: ProviderObservation {
            signature_valid: true,
            principal_trusted: true,
            observed_key_type: Some(KeyType::Ed25519Sk),
            fingerprint: Some(fingerprint),
            flags: Flags { raw: Some(1) },
        },
    };
    assert!(reevaluate_with(
        &dual_response,
        &dual_receiver,
        &policy,
        dual_context,
        &At(NOW),
        &later_unsupported,
    )
    .is_err());
    assert_eq!(
        *later_unsupported.supported.borrow(),
        vec![KeyType::Mldsa44Ed25519, KeyType::Ed25519Sk]
    );
    assert_eq!(later_unsupported.observed.get(), 0);

    let reordered = Response::new(
        dual_request.clone(),
        vec![
            primary_entry("primary".into()),
            SignatureEntry {
                role: KeyRole::Companion,
                signature: "companion".into(),
            },
        ],
    )
    .unwrap();
    let repeated = Response::new(
        dual_request.clone(),
        vec![
            primary_entry("primary".into()),
            primary_entry("duplicate".into()),
        ],
    )
    .unwrap();
    let single_public = PublicEnrollment::new("operator", vec![public_key(&fixture)]).unwrap();
    let single_receiver =
        ReceiverEnrollment::from_public(&single_public, single_public.allowed_signers()).unwrap();
    let unenrolled = Response::new(
        dual_request.clone(),
        vec![
            primary_entry("primary".into()),
            SignatureEntry {
                role: KeyRole::Companion,
                signature: "not enrolled".into(),
            },
        ],
    )
    .unwrap();
    for (malformed, malformed_receiver) in [
        (&reordered, &dual_receiver),
        (&repeated, &dual_receiver),
        (&unenrolled, &single_receiver),
    ] {
        let provider = ScriptedProvider {
            supported: RefCell::new(Vec::new()),
            observed: Cell::new(0),
            unsupported: None,
            observation: ProviderObservation {
                signature_valid: true,
                principal_trusted: true,
                observed_key_type: Some(KeyType::Ed25519),
                fingerprint: Some(fixture.fingerprint().to_owned()),
                flags: Flags::default(),
            },
        };
        assert!(reevaluate_with(
            malformed,
            malformed_receiver,
            &policy,
            dual_context,
            &At(NOW),
            &provider,
        )
        .is_err());
        assert!(provider.supported.borrow().is_empty());
        assert_eq!(provider.observed.get(), 0);
    }
}

#[test]
#[trace("FR-003-AC-2", "FR-003-AC-4", "FR-003-AC-14", "FR-020-AC-6")]
fn openssh_re_evaluation_keeps_successful_trust_flags_when_enrolled_identity_differs() {
    let fixture = Fixture::new();
    let mut key = public_key(&fixture);
    key.fingerprint = format!("SHA256:{}A", "Z".repeat(42));
    let public = PublicEnrollment::new("operator", vec![key]).unwrap();
    let receiver = ReceiverEnrollment::from_public(&public, public.allowed_signers()).unwrap();
    let request = Request::new(fixture.statement(), Profile::FullV2).unwrap();
    let signature = sign(
        &fixture,
        &fixture.enrollment.primary().handle,
        &request,
        request.statement().fields().purpose.namespace(),
    );
    let response = Response::new(request, vec![primary_entry(signature.clone())]).unwrap();
    let payload = response.request().signing_bytes().unwrap();
    let namespace = response.request().statement().fields().purpose.namespace();
    let recognized = fixture.tool.recognize(KeyType::Ed25519).unwrap();
    let raw = fixture
        .tool
        .verify_raw(
            &payload,
            signature.as_bytes(),
            namespace,
            "operator",
            &receiver.roles().iter().next().unwrap().fingerprint,
            &recognized,
            receiver.allowed_signers(),
        )
        .unwrap();
    assert_eq!(raw.verify_exit, Some(0));
    assert!(!raw.principal_trusted);
    let verdict = reevaluate(
        &response,
        &receiver,
        &SelectedPolicy::built_in().unwrap(),
        "local",
        &At(NOW),
        &fixture.tool,
    )
    .unwrap();
    assert_eq!(verdict.grade(), Grade::Untrusted);
    assert_eq!(verdict.signatures()[0].flags, raw.trust_flags);
}

const CLASSICAL_384: &str = r#"{"accepted_key_types":["ed25519","ecdsa384_sk","mldsa44_ed25519"],"minimum_tier":"classical_384","require_post_quantum":false}"#;
const POST_QUANTUM: &str = r#"{"accepted_key_types":["ed25519","mldsa44_ed25519"],"minimum_tier":"classical_256","require_post_quantum":true}"#;

#[test]
#[trace("FR-017-AC-5", "FR-017-AC-6", "FR-013-AC-5")]
fn every_acceptance_state_and_step_follows_the_machine_table() {
    use AcceptanceState::{Accepted, Admitted, Graded, Observing, Received, Refused};
    use AcceptanceStep::{Accept, Admit, Grade, Observe, OpenSet, Refuse};
    let declared = [
        (Received, Admit, Admitted),
        (Admitted, OpenSet, Observing),
        (Observing, Observe, Observing),
        (Observing, Grade, Graded),
        (Graded, Accept, Accepted),
        (Received, Refuse, Refused),
        (Admitted, Refuse, Refused),
        (Observing, Refuse, Refused),
        (Graded, Refuse, Refused),
    ];
    for &state in AcceptanceState::ALL {
        for &step in AcceptanceStep::ALL {
            let expected = declared
                .iter()
                .find(|(from, on, _)| *from == state && *on == step)
                .map(|(_, _, to)| *to);
            match (acceptance::next(state, step), expected) {
                (Ok(after), Some(expected)) => assert_eq!(after, expected, "{state:?} {step:?}"),
                (Err(undeclared), None) => {
                    assert_eq!(undeclared.machine, Machine::Acceptance);
                    assert_eq!(
                        kind(&Error::from(undeclared)),
                        (ErrorCode::Interrupted, ErrorLayer::Request)
                    );
                }
                (outcome, expected) => panic!("{state:?} {step:?}: {outcome:?}, {expected:?}"),
            }
        }
    }
    use NonceState::{Consumed, Pruned, Unseen};
    for state in [Unseen, Consumed, Pruned] {
        for step in [NonceStep::Consume, NonceStep::Prune] {
            let expected = match (state, step) {
                (Unseen, NonceStep::Consume) => Some(Consumed),
                (Consumed, NonceStep::Prune) => Some(Pruned),
                _ => None,
            };
            assert_eq!(
                replay::next(state, step).ok(),
                expected,
                "{state:?} {step:?}"
            );
        }
    }
}

#[test]
#[trace(
    "FR-002-AC-2",
    "FR-017-AC-1",
    "FR-016-AC-4",
    "FR-016-AC-10",
    "FR-003-AC-2"
)]
fn an_approved_set_is_accepted_once_and_records_the_applied_policy() {
    let receiving = Receiving::new();
    let verdict = receiving.accept(&receiving.response, NOW).unwrap();
    assert_eq!(verdict.grade(), Grade::Approved);
    assert!(verdict.accepted() && verdict.window_open() && verdict.refusal().is_none());
    assert_eq!(verdict.tier(), Some(Tier::Classical256));
    assert_eq!(verdict.signatures().len(), 1);
    let signature = &verdict.signatures()[0];
    assert_eq!(signature.observed_key_type, Some(KeyType::Ed25519));
    assert_eq!(
        signature.fingerprint.as_deref(),
        Some(receiving.fixture.fingerprint())
    );
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let applied = verdict.policy();
    assert_eq!(applied.source, PolicySource::BuiltIn);
    assert_eq!(
        applied.policy_digest,
        vectors["built_in_policy"]["policy_digest"]
    );
    assert_eq!(applied.rule, RuleName::BuiltInDefault);
    assert_eq!(applied.evaluated_at, NOW);
    assert!(!applied.post_quantum_deferred);
    let json = serde_json::to_value(&verdict).unwrap();
    assert_eq!(json["accepted"], true);
    assert_eq!(json["helper_enrollment_trusted"], false);
    assert_eq!(json["trusted_display"], false);
    let stored = std::fs::read(receiving.store()).unwrap();
    let replayed = receiving.accept(&receiving.response, NOW).unwrap_err();
    assert_eq!(kind(&replayed), (ErrorCode::Replay, ErrorLayer::Replay));
    assert_eq!(std::fs::read(receiving.store()).unwrap(), stored);
}

#[test]
#[trace("FR-002-AC-2", "FR-002-AC-4")]
fn concurrent_acceptances_of_one_nonce_accept_exactly_once() {
    let receiving = Receiving::new();
    let (response, receiver, policy) =
        (&receiving.response, &receiving.receiver, &receiving.policy);
    let (tool, replay) = (&receiving.fixture.tool, &receiving.replay);
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(move || {
                    accept(response, receiver, policy, "local", &At(NOW), tool, replay)
                        .map(|verdict| verdict.accepted())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|o| matches!(o, Ok(true))).count(), 1);
    let refusals: Vec<_> = outcomes
        .into_iter()
        .filter_map(Result::err)
        .map(|error| kind(&error))
        .collect();
    assert_eq!(refusals, [(ErrorCode::Replay, ErrorLayer::Replay); 3]);
}

/// A commit that finds the store locked waits for the holder, so the loser of a
/// race reads the committed nonce instead of refusing as locked.
#[test]
#[trace("FR-002-AC-2")]
fn an_acceptance_waits_for_the_commit_that_holds_the_store() {
    let receiving = Receiving::new();
    let directory = receiving.store().parent().unwrap().to_owned();
    let held = session::lock_file(&directory.join("lock"), ErrorLayer::Replay).unwrap();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| receiving.accept(&receiving.response, NOW));
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(!waiting.is_finished());
        drop(held);
        assert!(waiting.join().unwrap().unwrap().accepted());
    });
}

/// A crash before the commit leaves the old store, the lock file and a partial
/// temporary file; a crash after it leaves the whole new store.
#[test]
#[trace("FR-002-AC-4")]
fn the_state_a_crash_leaves_around_the_commit_is_unseen_or_consumed() {
    let receiving = Receiving::new();
    receiving.accept(&receiving.response, NOW).unwrap();
    let directory = receiving.store().parent().unwrap().to_owned();
    assert!(directory.join("lock").is_file());
    let response = windowed(&receiving, 100, 400);
    let before = std::fs::read(receiving.store()).unwrap();
    let partial = directory.join(".tmpCrash0");
    session::write_new(&partial, &before[..before.len() / 2], ErrorLayer::Replay).unwrap();
    // Unseen: the interrupted nonce is accepted, once.
    assert!(receiving.accept(&response, NOW).unwrap().accepted());
    // Consumed: what the commit wrote refuses it, and keeps the earlier nonce.
    let committed = std::fs::read(receiving.store()).unwrap();
    for consumed in [&response, &receiving.response] {
        let replayed = receiving.accept(consumed, NOW).unwrap_err();
        assert_eq!(kind(&replayed), (ErrorCode::Replay, ErrorLayer::Replay));
    }
    assert_eq!(std::fs::read(receiving.store()).unwrap(), committed);
}

#[test]
#[trace("FR-002-AC-1", "FR-002-AC-5")]
fn a_wrong_audience_or_closed_window_refuses_and_consumes_nothing() {
    let receiving = Receiving::new();
    let policy_request = (ErrorCode::Policy, ErrorLayer::Request);
    // `/usr/bin/false` fails every command, so these refuse before any.
    let silent = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    for (audience, now) in [("other", NOW), ("local", 99), ("local", 200)] {
        let error = accept(
            &receiving.response,
            &receiving.receiver,
            &receiving.policy,
            audience,
            &At(now),
            &silent,
            &receiving.replay,
        )
        .unwrap_err();
        assert_eq!(kind(&error), policy_request, "{audience} {now}");
    }
    // Open at admission, closed by the commit.
    let error = accept(
        &receiving.response,
        &receiving.receiver,
        &receiving.policy,
        "local",
        &Stepping(Cell::new(NOW)),
        &receiving.fixture.tool,
        &receiving.replay,
    )
    .unwrap_err();
    assert_eq!(kind(&error), policy_request);
    assert!(!receiving.store().exists());
}

#[test]
#[trace(
    "FR-001-AC-3",
    "FR-003-AC-1",
    "FR-003-AC-2",
    "FR-003-AC-12",
    "FR-017-AC-3",
    "FR-017-AC-4",
    "FR-017-AC-5"
)]
fn a_set_that_is_not_approved_names_its_grade_code_and_consumes_nothing() {
    let receiving = Receiving::new();
    let fixture = &receiving.fixture;
    let request = receiving.response.request().clone();
    let genuine = receiving.response.signatures()[0].signature.clone();
    let hostile =
        String::from_utf8(include_bytes!("fixtures/unknown-key-type.sig").to_vec()).unwrap();
    for response in [
        Response::new(
            request.clone(),
            vec![primary_entry("not a signature".into())],
        )
        .unwrap(),
        Response::new(request.clone(), vec![primary_entry(hostile)]).unwrap(),
        // The right key in another namespace.
        receiving.signed(fixture.fields(), Some("git")),
        // The second-signature namespace the signer line also permits.
        receiving.signed(
            fixture.fields(),
            Some("engineering-assurance-second-signature"),
        ),
        // A genuine signature of a different request.
        Response::new(
            receiving.signed(fixture.fields(), None).request().clone(),
            vec![primary_entry(genuine)],
        )
        .unwrap(),
    ] {
        let verdict = receiving.accept(&response, NOW).unwrap();
        assert_eq!(verdict.grade(), Grade::InvalidSignature);
        assert_eq!(
            refusal(&verdict),
            (ErrorCode::Signature, ErrorLayer::Request)
        );
        assert!(!verdict.accepted() && verdict.tier().is_none());
    }
    // Another principal, and another enrolled signer.
    let other = Fixture::new();
    let stranger = receiving.signed(
        StatementFields {
            principal: "someone-else".into(),
            ..fixture.fields()
        },
        None,
    );
    let unknown = other.policy.receiver().unwrap();
    for (response, receiver) in [
        (&stranger, &receiving.receiver),
        (&receiving.response, &unknown),
    ] {
        let verdict = accept(
            response,
            receiver,
            &receiving.policy,
            "local",
            &At(NOW),
            &fixture.tool,
            &receiving.replay,
        )
        .unwrap();
        assert_eq!(verdict.grade(), Grade::Untrusted);
        assert_eq!(refusal(&verdict), (ErrorCode::Identity, ErrorLayer::Policy));
    }
    // Enrolled ed25519, observed ecdsa. A line naming another type than the
    // enrolled one no longer reads as a policy at all.
    let ecdsa = fixture.directory.path().join("ecdsa");
    assert!(std::process::Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ecdsa", "-N", "", "-C", "test", "-f"])
        .arg(&ecdsa)
        .status()
        .unwrap()
        .success());
    let signature = sign(
        fixture,
        &ecdsa,
        &request,
        request.statement().fields().purpose.namespace(),
    );
    let response = Response::new(request, vec![primary_entry(signature)]).unwrap();
    let verdict = accept(
        &response,
        &receiving.receiver,
        &receiving.policy,
        "local",
        &At(NOW),
        &fixture.tool,
        &receiving.replay,
    )
    .unwrap();
    assert_eq!(verdict.grade(), Grade::KeyTypeMismatch);
    assert_eq!(
        refusal(&verdict),
        (ErrorCode::Identity, ErrorLayer::Identity)
    );
    assert!(!receiving.store().exists());
}

#[test]
#[trace("FR-016-AC-6", "FR-017-AC-5")]
fn a_key_below_the_rule_is_refused_as_an_algorithm_error() {
    let mut receiving = Receiving::new();
    for (rule, grade) in [
        (CLASSICAL_384, Grade::BelowPolicy),
        (POST_QUANTUM, Grade::PostQuantumMissing),
        (
            r#"{"accepted_key_types":["ecdsa"],"minimum_tier":"classical_256","require_post_quantum":false}"#,
            Grade::WeakAlgorithm,
        ),
    ] {
        receiving.policy = rule_policy(rule, "");
        let verdict = receiving.accept(&receiving.response, NOW).unwrap();
        assert_eq!(verdict.grade(), grade);
        assert_eq!(
            refusal(&verdict),
            (ErrorCode::Algorithm, ErrorLayer::Policy)
        );
        assert!(!receiving.store().exists());
    }
}

#[test]
#[trace("FR-017-AC-6", "FR-017-AC-7", "FR-002-AC-3")]
fn an_accepted_response_is_regraded_under_todays_rule_without_touching_replay() {
    let receiving = Receiving::new();
    assert!(receiving
        .accept(&receiving.response, NOW)
        .unwrap()
        .accepted());
    let stored = std::fs::read(receiving.store()).unwrap();
    // GV-19 and GV-20: long after the window closed, and under stricter rules.
    for (policy, grade) in [
        (SelectedPolicy::built_in().unwrap(), Grade::Approved),
        (rule_policy(CLASSICAL_384, ""), Grade::BelowPolicy),
        (rule_policy(POST_QUANTUM, ""), Grade::PostQuantumMissing),
    ] {
        let verdict = receiving.again(&receiving.receiver, &policy, 1_000_000);
        assert_eq!(verdict.grade(), grade);
        assert!(!verdict.accepted() && !verdict.window_open());
        assert_eq!(verdict.policy().source, policy.source());
        assert_eq!(verdict.policy().policy_digest, policy.digest());
    }
    let today = receiving.again(&receiving.receiver, &rule_policy(CLASSICAL_384, ""), NOW);

    assert!(today.window_open());

    assert_eq!(today.policy().source, PolicySource::Library);

    assert_eq!(today.policy().rule, RuleName::ConfiguredDefault);
    assert_eq!(std::fs::read(receiving.store()).unwrap(), stored);
}

#[test]
#[trace("FR-016-AC-5", "FR-016-AC-7", "FR-016-AC-8")]
fn the_rule_in_force_follows_the_purpose_and_the_cut_over() {
    let receiving = Receiving::new();
    let deferred = rule_policy(POST_QUANTUM, ",\"cut_over\":1000");
    let before = receiving.again(&receiving.receiver, &deferred, NOW);
    assert_eq!(before.grade(), Grade::Approved);
    assert!(before.policy().post_quantum_deferred);
    assert_eq!(
        before.grade_after_cut_over(),
        Some(Grade::PostQuantumMissing)
    );
    let after = receiving.again(&receiving.receiver, &deferred, 1000);
    assert_eq!(after.grade(), Grade::PostQuantumMissing);
    assert!(!after.policy().post_quantum_deferred);
    assert_eq!(after.grade_after_cut_over(), None);
    // The fixture statement is a command approval.
    let purpose = rule_policy(
        POST_QUANTUM,
        r#","purpose_rules":[{"purpose":"cli_approval","rule":{"accepted_key_types":["ed25519"],"minimum_tier":"classical_256","require_post_quantum":false}}]"#,
    );
    let verdict = receiving.again(&receiving.receiver, &purpose, NOW);
    assert_eq!(verdict.grade(), Grade::Approved);
    assert_eq!(
        serde_json::to_value(verdict.policy()).unwrap()["rule"],
        "cli_approval"
    );
}

#[test]
#[trace("FR-017-AC-2")]
fn a_set_of_the_wrong_shape_refuses_before_any_command() {
    let receiving = Receiving::new();
    let fixture = &receiving.fixture;
    let request = receiving.response.request().clone();
    let primary = receiving.response.signatures()[0].clone();
    let other = SignatureEntry {
        role: KeyRole::Companion,
        ..primary.clone()
    };
    let dual = receiver_of(
        fixture.directory.path(),
        vec![companion(), hardware_primary(fixture, KeyType::Ed25519Sk)],
    );
    // Every command fails with this tool, so an invalid refusal ran none.
    let silent = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    for (receiver, entries) in [
        // GV-24: an unenrolled role, and one role twice.
        (&receiving.receiver, vec![other.clone(), primary.clone()]),
        (&receiving.receiver, vec![primary.clone(), primary.clone()]),
        (&receiving.receiver, vec![other.clone()]),
        // GV-25: the primary entry first.
        (&dual, vec![primary.clone(), other.clone()]),
        (&dual, vec![other.clone(), other]),
    ] {
        let response = Response::new(request.clone(), entries).unwrap();
        let error = accept(
            &response,
            receiver,
            &receiving.policy,
            "local",
            &At(NOW),
            &silent,
            &receiving.replay,
        )
        .unwrap_err();
        assert_eq!(kind(&error), (ErrorCode::Invalid, ErrorLayer::Request));
    }
    assert!(!receiving.store().exists());
}

#[test]
#[trace("FR-017-AC-8", "FR-003-AC-12", "FR-003-AC-5")]
fn an_unrecognized_type_or_unanswering_tool_refuses_the_whole_verification() {
    let receiving = Receiving::new();
    let unavailable = (ErrorCode::Unavailable, ErrorLayer::Tool);
    // No released OpenSSH recognizes ecdsa384-sk.
    let unsupported = receiver_of(
        receiving.fixture.directory.path(),
        vec![hardware_primary(&receiving.fixture, KeyType::Ecdsa384Sk)],
    );
    let tool = &receiving.fixture.tool;
    let hung = tool.clone().with_limits(Duration::ZERO, 1024);
    let flooded = tool.clone().with_limits(Duration::from_secs(5), 0);
    for (receiver, tool) in [
        (&unsupported, tool),
        (&receiving.receiver, &hung),
        (&receiving.receiver, &flooded),
    ] {
        let error = accept(
            &receiving.response,
            receiver,
            &receiving.policy,
            "local",
            &At(NOW),
            tool,
            &receiving.replay,
        )
        .unwrap_err();
        assert_eq!(kind(&error), unavailable);
    }
    assert!(!receiving.store().exists());
}

/// Verification asks only whether the tool recognizes a type. The macOS system
/// build has no FIDO provider.
#[test]
#[trace("FR-003-AC-13")]
fn verification_never_asks_for_a_fido_provider() {
    let receiving = Receiving::new();
    let security_key = receiver_of(
        receiving.fixture.directory.path(),
        vec![hardware_primary(&receiving.fixture, KeyType::Ed25519Sk)],
    );
    // The software signature is observed and graded, not refused as unavailable.
    let verdict = receiving.again(&security_key, &receiving.policy, NOW);
    assert_eq!(verdict.grade(), Grade::KeyTypeMismatch);
    assert!(receiving
        .accept(&receiving.response, NOW)
        .unwrap()
        .accepted());
}

#[test]
#[trace("FR-005-AC-3")]
fn an_absent_damaged_or_shared_receiver_policy_refuses_as_policy() {
    let fixture = Fixture::new();
    let refused = (ErrorCode::Policy, ErrorLayer::Policy);
    let absent = LocalPolicy::new(&fixture.directory.path().join("absent"));
    assert_eq!(kind(&absent.receiver().unwrap_err()), refused);
    let signers = fixture.policy.directory().join("allowed-signers");
    let original = std::fs::read(&signers).unwrap();
    session::atomic_write(&signers, b"other\n", ErrorLayer::Policy).unwrap();
    assert_eq!(kind(&fixture.policy.receiver().unwrap_err()), refused);
    session::atomic_write(&signers, &original, ErrorLayer::Policy).unwrap();
    fixture.policy.receiver().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            fixture.policy.directory(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert_eq!(kind(&fixture.policy.receiver().unwrap_err()), refused);
    }
}

/// A version 1 record in a policy directory is a damaged policy, whether it is
/// the signer's enrollment or the public metadata shared with a receiver.
#[test]
#[trace("FR-003-AC-9", "FR-005-AC-3")]
fn a_policy_directory_record_of_another_version_refuses_as_policy() {
    let fixture = Fixture::new();
    let refused = (ErrorCode::Policy, ErrorLayer::Policy);
    let shared = fixture.directory.path().join("shared");
    let public = PublicEnrollment::new("operator", vec![public_key(&fixture)]).unwrap();
    session::private_dir(&shared, ErrorLayer::Policy).unwrap();
    for (name, bytes) in [
        ("allowed-signers", public.allowed_signers()),
        ("trusted-signer.json", serde_json::to_vec(&public).unwrap()),
    ] {
        session::write_new(&shared.join(name), &bytes, ErrorLayer::Policy).unwrap();
    }
    for (policy, record) in [
        (LocalPolicy::new(&shared), "trusted-signer.json"),
        (fixture.policy.clone(), "enrollment.json"),
    ] {
        policy.receiver().unwrap();
        let path = policy.directory().join(record);
        let mut document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["version"], 2, "{record}");
        document["version"] = 1.into();
        let old = serde_json::to_vec(&document).unwrap();
        session::atomic_write(&path, &old, ErrorLayer::Policy).unwrap();
        assert_eq!(kind(&policy.receiver().unwrap_err()), refused, "{record}");
        assert_eq!(std::fs::read(&path).unwrap(), old, "{record}");
    }
}

#[test]
#[trace("FR-016-AC-2", "FR-016-AC-3", "FR-016-AC-10")]
fn the_receiver_selects_the_policy_file_and_a_bad_one_never_falls_back() {
    let directory = tempfile::tempdir().unwrap();
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let vector = &vectors["policy_digest_vectors"][0];
    let good = directory.path().join("good.json");
    std::fs::write(&good, vector["file_text"].as_str().unwrap()).unwrap();
    let bad = directory.path().join("bad.json");
    std::fs::write(&bad, b"{\"version\":2}").unwrap();
    let huge = directory.path().join("huge.json");
    std::fs::write(&huge, vec![b' '; VerifierPolicy::MAX_BYTES + 1]).unwrap();
    let missing = directory.path().join("missing.json");
    let sources =
        |flag: Option<&PathBuf>, environment: Option<&PathBuf>, config: Option<&PathBuf>| {
            PolicySources {
                flag: flag.cloned(),
                environment: environment.cloned(),
                config: config.cloned(),
            }
            .select()
        };
    for (selected, source) in [
        (
            sources(Some(&good), Some(&bad), Some(&bad)),
            PolicySource::Flag,
        ),
        (
            sources(None, Some(&good), Some(&bad)),
            PolicySource::Environment,
        ),
        (sources(None, None, Some(&good)), PolicySource::ConfigFile),
    ] {
        let selected = selected.unwrap();
        assert_eq!(selected.source(), source);
        assert_eq!(selected.digest(), vector["policy_digest"]);
    }
    assert_eq!(
        sources(None, None, None).unwrap().source(),
        PolicySource::BuiltIn
    );
    for refused in [&bad, &huge, &missing, &directory.path().to_path_buf()] {
        let error = sources(Some(refused), Some(&good), Some(&good)).unwrap_err();
        assert_eq!(kind(&error), (ErrorCode::Invalid, ErrorLayer::Policy));
        assert!(sources(None, Some(refused), Some(&good)).is_err());
    }
}

fn windowed(receiving: &Receiving, issued_at: u64, expires_at: u64) -> Response {
    receiving.signed(
        StatementFields {
            issued_at,
            expires_at: Some(expires_at),
            ..receiving.fixture.fields()
        },
        None,
    )
}
fn stored(receiving: &Receiving) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(receiving.store()).unwrap()).unwrap()
}

/// A store outlives the program that wrote it. Another spelling of the key
/// would let an answer that was already accepted count again.
#[test]
#[trace("FR-002-AC-2", "FR-001-AC-2")]
fn a_stored_nonce_key_keeps_its_exact_bytes() {
    const KEY_BYTES: &str =
        r#"["signet.cli-approval.v2","local","operator","6f1c2b7e-0d4a-4c39-9a51-3e8d7b20c4f6"]"#;
    const KEY: &str = "sha256:7bb1d61b8817acb4e8312e931928a11231bcef324f8f28db3e382458ff88f29d";
    assert_eq!(ix_signet::statement::digest(KEY_BYTES.as_bytes()), KEY);

    let receiving = Receiving::new();
    let response = receiving.signed(
        StatementFields {
            nonce: Some("6f1c2b7e-0d4a-4c39-9a51-3e8d7b20c4f6".into()),
            ..receiving.fixture.fields()
        },
        None,
    );
    assert!(receiving.accept(&response, NOW).unwrap().accepted());
    assert_eq!(stored(&receiving)["entries"][0]["key"], KEY);

    let earlier = format!(
        r#"{{"version":1,"high_water":100,"entries":[{{"key":"{KEY}","expires_at":200}}]}}"#
    );
    session::atomic_write(&receiving.store(), earlier.as_bytes(), ErrorLayer::Replay).unwrap();
    let error = receiving.accept(&response, NOW).unwrap_err();
    assert_eq!(kind(&error), (ErrorCode::Replay, ErrorLayer::Replay));
}

#[test]
#[trace("FR-002-AC-4")]
fn pruning_keeps_the_high_water_and_never_evicts_a_live_nonce() {
    let receiving = Receiving::new();
    receiving.accept(&receiving.response, NOW).unwrap();
    let later = windowed(&receiving, 200, 400);
    receiving.accept(&later, 250).unwrap();
    assert_eq!(stored(&receiving)["high_water"], 250);
    assert_eq!(stored(&receiving)["entries"].as_array().unwrap().len(), 1);
    // A clock behind the high-water refuses, although the first entry is gone.
    let before = std::fs::read(receiving.store()).unwrap();
    let rolled_back = receiving.accept(&receiving.response, NOW).unwrap_err();
    assert_eq!(kind(&rolled_back), (ErrorCode::Policy, ErrorLayer::Replay));
    assert_eq!(std::fs::read(receiving.store()).unwrap(), before);
    let entries: Vec<_> = (0..8192)
        .map(|i| {
            serde_json::json!({
                "key": ix_signet::statement::digest(i.to_string().as_bytes()),
                "expires_at": 400,
            })
        })
        .collect();
    let full = serde_json::to_vec(
        &serde_json::json!({"version": 1, "high_water": 250, "entries": entries}),
    )
    .unwrap();
    session::atomic_write(&receiving.store(), &full, ErrorLayer::Replay).unwrap();
    let error = receiving
        .accept(&windowed(&receiving, 200, 400), 250)
        .unwrap_err();
    assert_eq!(kind(&error), (ErrorCode::Oversized, ErrorLayer::Replay));
    assert_eq!(std::fs::read(receiving.store()).unwrap(), full);
}

#[test]
#[trace("FR-002-AC-4")]
fn a_corrupt_unknown_or_unwritable_store_accepts_nothing() {
    let receiving = Receiving::new();
    let storage = (ErrorCode::Storage, ErrorLayer::Replay);
    assert!(!receiving.store().exists());
    receiving.accept(&receiving.response, NOW).unwrap();
    let committed = std::fs::read(receiving.store()).unwrap();
    let response = windowed(&receiving, 100, 400);
    for damaged in [
        b"{".as_slice(),
        br#"{"version":2,"high_water":0,"entries":[]}"#,
        br#"{"version":1,"high_water":0,"entries":[{"key":"x","expires_at":1}]}"#,
        br#"{"version":1,"high_water":0,"entries":[],"extra":0}"#,
    ] {
        session::atomic_write(&receiving.store(), damaged, ErrorLayer::Replay).unwrap();
        assert_eq!(
            kind(&receiving.accept(&response, NOW).unwrap_err()),
            storage
        );
        assert_eq!(std::fs::read(receiving.store()).unwrap(), damaged);
    }
    session::atomic_write(&receiving.store(), &committed, ErrorLayer::Replay).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let directory = receiving.store().parent().unwrap().to_owned();
        let mode = |bits| {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        mode(0o500);
        let error = receiving.accept(&response, NOW).unwrap_err();
        mode(0o700);
        assert_eq!(kind(&error), storage);
        assert_eq!(std::fs::read(receiving.store()).unwrap(), committed);
    }
}

#[test]
#[trace("FR-016-AC-10", "FR-017-AC-6")]
fn the_evidence_export_carries_the_verdict_and_its_applied_policy() {
    let fixture = Fixture::new();
    let signed = fixture.signed();
    let id = signed.record().session_id;
    drop(signed);
    let session = session::SessionView::read(&fixture.root, id).unwrap();
    let policy = rule_policy(POST_QUANTUM, "");
    let export = workflow::export(&session, &fixture.tool, &fixture.policy, &policy).unwrap();
    assert_eq!(export.verification.grade(), Grade::PostQuantumMissing);
    assert!(!export.verification.accepted());
    let json = serde_json::to_value(&export).unwrap();
    assert_eq!(json["version"], 2);
    assert_eq!(json["verification"]["policy"]["source"], "library");
    assert_eq!(
        json["verification"]["policy"]["policy_digest"],
        policy.digest()
    );
    assert_eq!(
        json["response"]["request"]["statement"]["signers"][0]["key_type"],
        "ed25519"
    );
    let text = json.to_string();
    let handle = fixture.enrollment.primary().handle.display().to_string();
    assert!(!text.contains(&handle) && !text.contains("check_stderr"));
}

/// What the requester of `request` expects of an answer of `purpose`.
fn expecting(request: &Request, purpose: PurposeKind) -> ExpectedContext<'_> {
    ExpectedContext {
        purpose,
        audience: "local",
        subject_digest: &request.statement().fields().subject_digest,
    }
}
impl Receiving {
    /// The denial of this fixture's request, signed by the same key.
    fn denied(&self) -> Response {
        let request = self.response.request().denial().unwrap();
        let signature = sign(
            &self.fixture,
            &self.fixture.enrollment.primary().handle,
            &request,
            request.statement().fields().purpose.namespace(),
        );
        Response::new(request, vec![primary_entry(signature)]).unwrap()
    }
    fn accept_as(
        &self,
        response: &Response,
        purpose: PurposeKind,
    ) -> ix_signet::Result<AcceptanceVerdict> {
        accept_expected(
            response,
            &self.receiver,
            &self.policy,
            expecting(response.request(), purpose),
            &At(NOW),
            &self.fixture.tool,
            &self.replay,
        )
    }
}
const NOT_AN_APPROVAL: (ErrorCode, ErrorLayer) = (ErrorCode::Policy, ErrorLayer::Request);

#[test]
#[trace("FR-029-AC-2", "FR-001-AC-3")]
fn a_signed_denial_is_never_taken_for_an_approval() {
    let receiving = Receiving::new();
    let denied = receiving.denied();
    // Any run of this tool would fail with another code.
    let no_tool = OpenSsh::new(Path::new("/bin/false")).unwrap();
    let accepted = accept(
        &denied,
        &receiving.receiver,
        &receiving.policy,
        "local",
        &At(NOW),
        &no_tool,
        &receiving.replay,
    );
    assert_eq!(kind(&accepted.unwrap_err()), NOT_AN_APPROVAL);
    let again = reevaluate(
        &denied,
        &receiving.receiver,
        &receiving.policy,
        "local",
        &At(NOW),
        &no_tool,
    );
    assert_eq!(kind(&again.unwrap_err()), NOT_AN_APPROVAL);

    // Expected as the other kind, each refuses before a nonce is consumed.
    for (response, purpose) in [
        (&denied, PurposeKind::CliApproval),
        (&receiving.response, PurposeKind::CliDenial),
    ] {
        let refused = receiving.accept_as(response, purpose).unwrap_err();
        assert_eq!(kind(&refused), NOT_AN_APPROVAL);
    }
    assert!(!receiving.store().exists());

    // The shared namespace does not let one signature serve the other.
    let swapped = Response::new(
        receiving.response.request().clone(),
        denied.signatures().to_vec(),
    )
    .unwrap();
    let verdict = receiving
        .accept_as(&swapped, PurposeKind::CliApproval)
        .unwrap();
    assert_eq!(verdict.grade(), Grade::InvalidSignature);
    assert!(!verdict.accepted());

    assert!(receiving
        .accept_as(&denied, PurposeKind::CliDenial)
        .unwrap()
        .accepted());
}

#[test]
#[trace("FR-029-AC-2", "FR-008-AC-2")]
fn the_evidence_export_refuses_a_signed_denial() {
    let fixture = Fixture::new();
    let approval = Request::new(fixture.live(), Profile::FullV2).unwrap();
    let mut session = workflow::import_request(
        &fixture.root,
        &fixture.tool,
        &fixture.policy,
        approval.denial().unwrap(),
    )
    .unwrap();
    fixture.sign_session(&mut session).unwrap();
    let id = session.record().session_id;
    drop(session);
    let session = session::SessionView::read(&fixture.root, id).unwrap();
    workflow::response(&session).unwrap();
    let refused = workflow::export(
        &session,
        &fixture.tool,
        &fixture.policy,
        &SelectedPolicy::built_in().unwrap(),
    )
    .unwrap_err();
    assert_eq!(kind(&refused), NOT_AN_APPROVAL);
}

#[test]
#[trace("FR-029-AC-3", "FR-002-AC-2")]
fn an_approval_and_its_denial_share_one_nonce() {
    for denial_first in [false, true] {
        let receiving = Receiving::new();
        let denied = receiving.denied();
        let mut answers = [
            (&receiving.response, PurposeKind::CliApproval),
            (&denied, PurposeKind::CliDenial),
        ];
        if denial_first {
            answers.reverse();
        }
        let [first, second] = answers;
        assert!(receiving.accept_as(first.0, first.1).unwrap().accepted());
        assert_eq!(
            kind(&receiving.accept_as(second.0, second.1).unwrap_err()),
            (ErrorCode::Replay, ErrorLayer::Replay)
        );
    }
    // Both at once: exactly one of them is accepted.
    let receiving = Receiving::new();
    let denied = receiving.denied();
    let (receiver, policy) = (&receiving.receiver, &receiving.policy);
    let (tool, replay) = (&receiving.fixture.tool, &receiving.replay);
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = [
            (&receiving.response, PurposeKind::CliApproval),
            (&denied, PurposeKind::CliDenial),
        ]
        .into_iter()
        .map(|(response, purpose)| {
            scope.spawn(move || {
                let expected = expecting(response.request(), purpose);
                accept_expected(response, receiver, policy, expected, &At(NOW), tool, replay)
                    .map(|verdict| verdict.accepted())
                    .map_err(|error| kind(&error))
            })
        })
        .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|o| **o == Ok(true)).count(), 1);
    assert!(outcomes.contains(&Err((ErrorCode::Replay, ErrorLayer::Replay))));
}
