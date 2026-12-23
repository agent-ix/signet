// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::process::{Command, Stdio};

use ix_trace_rs::trace;
use serde_json::json;

use super::super::policy::tests::{document, ISSUER, PERSON};
use super::super::token::tests::{claims, Provider};
use super::*;
use crate::acceptance::SelectedPolicy;
use crate::identity::archive::{Archive, Verifier};
use crate::identity::canonical_line;
use crate::keys::KeyType;
use crate::replay::ReplayStore;
use crate::session::private_dir;
use crate::statement::{
    Profile, Purpose, Request, Response, SignatureEntry, SignerKey, Statement, StatementFields,
    PROTOCOL_VERSION,
};

#[path = "../../../tests/common/security_key.rs"]
mod security_key;
use security_key::{SecurityKey, TOUCHED, VERIFIED};

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> Result<u64> {
        Ok(self.0)
    }
}
fn kind<T: std::fmt::Debug>(result: Result<T>) -> (ErrorCode, ErrorLayer) {
    let error = result.unwrap_err();
    (error.code, error.layer)
}
const POLICY: (ErrorCode, ErrorLayer) = (ErrorCode::Policy, ErrorLayer::Policy);
const IDENTITY: (ErrorCode, ErrorLayer) = (ErrorCode::Identity, ErrorLayer::Identity);
const SIGNATURE: (ErrorCode, ErrorLayer) = (ErrorCode::Signature, ErrorLayer::Request);
const INVALID: (ErrorCode, ErrorLayer) = (ErrorCode::Invalid, ErrorLayer::Request);

/// A software key of the person or of somebody else.
struct SoftwareKey {
    directory: tempfile::TempDir,
    public: PublicKey,
}
impl SoftwareKey {
    fn new(tool: &OpenSsh) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        let made = Command::new(tool.path())
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
            .arg(&path)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(made.success());
        let line = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        let (name, blob) = line.trim_end().split_once(' ').unwrap();
        let public = PublicKey {
            role: KeyRole::Primary,
            mode: SignerMode::Software,
            key_type: KeyType::Ed25519,
            declared_class: AuthenticatorClass::Software,
            fingerprint: tool.fingerprint(&path.with_extension("pub")).unwrap(),
            allowed_signers_line: canonical_line("operator", name, blob),
        };
        Self { directory, public }
    }
    fn enrollment(&self) -> PublicEnrollment {
        PublicEnrollment::new("operator", vec![self.public.clone()]).unwrap()
    }
    fn line(&self) -> &str {
        public_key_line(&self.public).unwrap()
    }
    fn sign(&self, namespace: &str, payload: &[u8]) -> String {
        let work = tempfile::tempdir().unwrap();
        let message = work.path().join("message");
        std::fs::write(&message, payload).unwrap();
        let signed = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
            .arg(self.directory.path().join("key"))
            .arg(&message)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(signed.success());
        std::fs::read_to_string(work.path().join("message.sig")).unwrap()
    }
}

struct Bench {
    directory: tempfile::TempDir,
    tool: OpenSsh,
    provider: Provider,
}
impl Bench {
    fn new() -> Self {
        let bench = Self {
            directory: tempfile::tempdir().unwrap(),
            tool: OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap(),
            provider: Provider::new(),
        };
        private_dir(&bench.home(), ErrorLayer::Policy).unwrap();
        bench.set_policy(&document());
        bench
    }
    fn home(&self) -> PathBuf {
        self.directory.path().canonicalize().unwrap().join("ca")
    }
    fn set_policy(&self, document: &serde_json::Value) {
        atomic_write(
            &self.home().join("organisation.json"),
            &serde_json::to_vec(document).unwrap(),
            ErrorLayer::Policy,
        )
        .unwrap();
    }
    fn store(&self) -> Enrollments {
        Enrollments::open(&self.home(), "main").unwrap()
    }
    /// Challenge for these keys at 150.
    fn challenge(&self, keys: &PublicEnrollment) -> EnrollmentChallenge {
        let expected = keys.keys().iter().map(ExpectedKey::of).collect();
        self.store()
            .challenge(ISSUER, "operator", "laptop-1", expected, 150)
            .unwrap()
    }
    /// The person's answer with a login at 160 as `subject`.
    fn answer_as(
        &self,
        binding: KeyBinding,
        key: &SoftwareKey,
        subject: &str,
    ) -> EnrollmentRequest {
        let mut token = claims(&binding.nonce().unwrap());
        token["sub"] = json!(subject);
        let signature = key.sign(ENROLLMENT_NAMESPACE, &binding.signing_bytes().unwrap());
        EnrollmentRequest {
            id_token: self.provider.sign(&token),
            signatures: vec![signature],
            binding,
        }
    }
    fn answer(&self, challenge: &EnrollmentChallenge, key: &SoftwareKey) -> EnrollmentRequest {
        let binding = KeyBinding::new(challenge, &key.enrollment()).unwrap();
        self.answer_as(binding, key, PERSON)
    }
    fn take(&self, request: EnrollmentRequest, now: u64) -> Result<IntakeRecord> {
        self.store()
            .take(request, self.provider.keys(), &At(now), &self.tool)
    }
    /// One completed enrollment, taken at 200.
    fn enrolled(&self, key: &SoftwareKey) -> u64 {
        let challenge = self.challenge(&key.enrollment());
        let number = self
            .take(self.answer(&challenge, key), 200)
            .unwrap()
            .number();
        self.store().complete(number).unwrap();
        number
    }
    fn resolve(&self, key: &SoftwareKey, at: u64) -> std::result::Result<Binding, NonApproval> {
        EnrollmentEvidence::new(self.store()).resolve(
            &Credential::Key {
                public_key: key.line(),
            },
            at,
            None,
        )
    }
}

/// PM-400.
#[test]
#[trace("FR-024-AC-1", "FR-024-AC-2")]
fn every_field_of_the_statement_is_covered_by_the_login_and_by_the_key() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let challenge = bench.challenge(&key.enrollment());
    let good = bench.answer(&challenge, &key);
    assert_eq!(good.binding.nonce().unwrap().len(), 43);

    let encoded = serde_json::to_value(&good).unwrap();
    for (field, value) in [
        ("version", json!(2)),
        ("authority", json!("other")),
        ("issuer", json!("https://login.example/realms/other")),
        ("device", json!("laptop-2")),
        ("challenge", json!("0".repeat(64))),
        ("issued_at", json!(151)),
        ("expires_at", json!(751)),
    ] {
        let mut changed = encoded.clone();
        changed["binding"][field] = value;
        let request = EnrollmentRequest::decode(&serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(kind(bench.take(request, 200)), POLICY, "{field}");
    }
    // The same statement with the parts of another one.
    let other = bench.challenge(&key.enrollment());
    let other = bench.answer(&other, &key);
    let mut token = good.clone();
    token.id_token = other.id_token.clone();
    assert_eq!(kind(bench.take(token, 200)), POLICY);
    let mut signature = good.clone();
    signature.signatures = other.signatures;
    assert_eq!(kind(bench.take(signature, 200)), SIGNATURE);
    let mut namespace = good.clone();
    namespace.signatures =
        vec![key.sign("signet.release.v2", &good.binding.signing_bytes().unwrap())];
    assert_eq!(kind(bench.take(namespace, 200)), SIGNATURE);
    let mut unsigned = good.clone();
    unsigned.signatures.clear();
    assert_eq!(kind(bench.take(unsigned, 200)), INVALID);

    // After all of that the challenge is still open for the right answer.
    let record = bench.take(good, 200).unwrap();
    assert_eq!((record.number(), record.accepted_at()), (1, 200));
    assert_eq!(record.subject(), PERSON);
    assert_eq!(record.state(), EnrollmentState::Taken);
}

/// PM-401, PM-403. The agent on the person's machine opens the real login page
/// for its own key: everything is valid except which key it is.
#[test]
#[trace("FR-024-AC-2")]
fn a_valid_login_never_enrolls_a_key_nobody_agreed() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let agent = SoftwareKey::new(&bench.tool);
    let challenge = bench.challenge(&key.enrollment());

    assert_eq!(
        kind(KeyBinding::new(&challenge, &agent.enrollment())),
        IDENTITY
    );
    let mut binding = KeyBinding::new(&challenge, &key.enrollment()).unwrap();
    binding.keys = vec![agent.public.clone()];
    let request = bench.answer_as(binding, &agent, PERSON);
    assert_eq!(kind(bench.take(request, 200)), IDENTITY);
    assert!(bench.resolve(&agent, 210).is_err());

    // The open window is half-open; one use; then unknown.
    let good = bench.answer(&challenge, &key);
    assert_eq!(kind(bench.take(good.clone(), 149)), POLICY);
    assert_eq!(kind(bench.take(good.clone(), 750)), POLICY);
    bench.take(good.clone(), 749).unwrap();
    assert_eq!(kind(bench.take(good, 200)), POLICY);
}

#[test]
#[trace("FR-024-AC-2")]
fn concurrent_answers_enroll_once() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let challenge = bench.challenge(&key.enrollment());
    let request = bench.answer(&challenge, &key);
    let (home, keys, tool) = (bench.home(), bench.provider.keys(), &bench.tool);
    let taken = std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..4)
            .map(|_| {
                let (request, keys, home) = (request.clone(), keys.clone(), &home);
                scope.spawn(move || {
                    let store = Enrollments::open(home, "main").unwrap();
                    store.take(request, keys, &At(200), tool).is_ok()
                })
            })
            .collect();
        attempts
            .into_iter()
            .map(|attempt| attempt.join().unwrap())
            .filter(|taken| *taken)
            .count()
    });
    assert_eq!(taken, 1);
    assert_eq!(bench.store().record(1).unwrap().number(), 1);
}

/// PM-402.
#[test]
#[trace("FR-024-AC-2", "FR-022-AC-3", "FR-019-AC-2")]
fn a_login_of_another_kind_or_person_enrolls_nothing() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let challenge = bench.challenge(&key.enrollment());
    let binding = KeyBinding::new(&challenge, &key.enrollment()).unwrap();
    for subject in ["service-1", "somebody"] {
        let request = bench.answer_as(binding.clone(), &key, subject);
        assert_eq!(kind(bench.take(request, 200)), POLICY, "{subject}");
    }
    for (claim, value) in [
        ("acr", json!("0")),
        ("auth_time", json!(149)),
        ("signet_roles", json!([])),
    ] {
        let mut token = claims(&binding.nonce().unwrap());
        token[claim] = value;
        let mut request = bench.answer(&challenge, &key);
        request.id_token = bench.provider.sign(&token);
        assert_eq!(kind(bench.take(request, 200)), POLICY, "{claim}");
    }
    // Keys of the provider that arrive with the request are no field of it.
    let mut document = serde_json::to_value(bench.answer(&challenge, &key)).unwrap();
    document["provider_keys"] = serde_json::to_value(bench.provider.keys()).unwrap();
    assert_eq!(
        kind(EnrollmentRequest::decode(
            &serde_json::to_vec(&document).unwrap()
        )),
        INVALID
    );
}

#[test]
#[trace("FR-024-AC-1")]
fn a_key_must_show_the_flags_of_its_mode_when_it_enrolls() {
    let bench = Bench::new();
    let device = SecurityKey::new(7);
    let line = device.public_key();
    let file = bench.directory.path().join("device.pub");
    std::fs::write(&file, format!("{line}\n")).unwrap();
    let (name, blob) = line.split_once(' ').unwrap();
    let keys = PublicEnrollment::new(
        "operator",
        vec![PublicKey {
            role: KeyRole::Primary,
            mode: SignerMode::YubikeyUv,
            key_type: KeyType::Ed25519Sk,
            declared_class: AuthenticatorClass::YubikeyFido2,
            fingerprint: bench.tool.fingerprint(&file).unwrap(),
            allowed_signers_line: canonical_line("operator", name, blob),
        }],
    )
    .unwrap();
    let challenge = bench.challenge(&keys);
    let binding = KeyBinding::new(&challenge, &keys).unwrap();
    let request = |flags| EnrollmentRequest {
        id_token: bench.provider.sign(&claims(&binding.nonce().unwrap())),
        signatures: vec![device.sign(
            ENROLLMENT_NAMESPACE,
            &binding.signing_bytes().unwrap(),
            flags,
        )],
        binding: binding.clone(),
    };
    assert_eq!(kind(bench.take(request(TOUCHED), 200)), SIGNATURE);
    bench.take(request(VERIFIED), 200).unwrap();
}

#[test]
#[trace("FR-024-AC-4", "FR-019-AC-3")]
fn ownership_rests_on_the_intake_record_until_freshness_or_revocation() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let challenge = bench.challenge(&key.enrollment());
    let number = bench
        .take(bench.answer(&challenge, &key), 200)
        .unwrap()
        .number();
    assert_eq!(
        bench.resolve(&key, 210).unwrap_err().reasons(),
        ["unknown_key"]
    );
    bench.store().complete(number).unwrap();
    // The token ended at 760. The policy trusts an intake for one day.
    let binding = bench.resolve(&key, 5_000).unwrap();
    assert_eq!((binding.valid_from(), binding.valid_until()), (200, 86_600));
    assert_eq!(binding.subject(), PERSON);
    assert_eq!(binding.key(), &key.public);
    assert_eq!(
        bench.resolve(&key, 199).unwrap_err().outcome(),
        Outcome::Invalid
    );
    assert!(bench.resolve(&key, 86_599).is_ok());
    assert_eq!(
        bench.resolve(&key, 86_600).unwrap_err().outcome(),
        Outcome::Expired
    );
    bench.store().revoke(number).unwrap();
    assert_eq!(
        bench.resolve(&key, 5_000).unwrap_err().reasons(),
        ["revoked"]
    );
}

#[test]
#[trace("FR-024-AC-5", "FR-025-AC-2")]
fn a_renewal_covers_exactly_the_keys_and_the_person_on_record() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let number = bench.enrolled(&key);
    let renewal = bench.store().renew(number, 150).unwrap();
    assert_eq!(renewal.renews, Some(number));
    assert_eq!(renewal.device, "laptop-1");
    assert_eq!(renewal.keys, [ExpectedKey::of(&key.public)]);

    let other = SoftwareKey::new(&bench.tool);
    assert_eq!(
        kind(KeyBinding::new(&renewal, &other.enrollment())),
        IDENTITY
    );
    // The policy moved the principal to another account since.
    let mut moved = document();
    moved["subjects"][0]["subject"] = json!("person-2");
    bench.set_policy(&moved);
    let binding = KeyBinding::new(&renewal, &key.enrollment()).unwrap();
    let request = bench.answer_as(binding, &key, "person-2");
    assert_eq!(kind(bench.take(request, 200)), POLICY);
    bench.set_policy(&document());

    let second = bench.take(bench.answer(&renewal, &key), 200).unwrap();
    assert_eq!(second.number(), number + 1);
    // Not completed, unknown, revoked.
    assert_eq!(kind(bench.store().renew(second.number(), 150)), POLICY);
    assert_eq!(kind(bench.store().renew(9, 150)), POLICY);
    bench.store().revoke(second.number()).unwrap();
    assert_eq!(kind(bench.store().renew(number, 150)), POLICY);
    let again = bench.store().challenge(
        ISSUER,
        "operator",
        "laptop-1",
        vec![ExpectedKey::of(&key.public)],
        150,
    );
    assert_eq!(kind(again), POLICY);
}

/// PM-404.
#[test]
#[trace("FR-025-AC-8")]
fn a_stop_after_the_ledger_spends_the_number_and_a_lost_ledger_stops_everything() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let challenge = bench.challenge(&key.enrollment());
    let request = bench.answer(&challenge, &key);
    let blocked = bench.home().join("enrollment-1.json");
    std::fs::create_dir(&blocked).unwrap();
    assert!(bench.take(request.clone(), 200).is_err());
    std::fs::remove_dir(&blocked).unwrap();
    // The challenge is used and the number is gone.
    assert_eq!(kind(bench.take(request, 200)), POLICY);
    assert_eq!(bench.enrolled(&key), 2);

    std::fs::remove_file(bench.home().join("ledger.json")).unwrap();
    let refused = bench.store().challenge(
        ISSUER,
        "operator",
        "laptop-1",
        vec![ExpectedKey::of(&key.public)],
        150,
    );
    assert_eq!(kind(refused), (ErrorCode::Artifact, ErrorLayer::Policy));
}

#[test]
#[trace("FR-024-AC-2")]
fn a_challenge_is_only_made_for_keys_the_policy_lets_this_person_use() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let ask = |issuer, principal, device, keys: Vec<ExpectedKey>| {
        bench
            .store()
            .challenge(issuer, principal, device, keys, 150)
            .map(drop)
    };
    let expected = || vec![ExpectedKey::of(&key.public)];
    ask(ISSUER, "operator", "laptop-1", expected()).unwrap();
    let other = "https://login.example/realms/other";
    assert_eq!(kind(ask(other, "operator", "laptop-1", expected())), POLICY);
    assert_eq!(kind(ask(ISSUER, "someone", "laptop-1", expected())), POLICY);
    assert_eq!(
        kind(ask(ISSUER, "operator", "laptop 1", expected())),
        INVALID
    );
    assert_eq!(kind(ask(ISSUER, "operator", "laptop-1", vec![])), INVALID);
    let mut touch = expected();
    touch[0].mode = SignerMode::YubikeyTouch;
    touch[0].declared_class = AuthenticatorClass::YubikeyFido2;
    assert_eq!(kind(ask(ISSUER, "operator", "laptop-1", touch)), POLICY);
}

#[test]
#[trace("FR-019-AC-6", "FR-024-AC-4")]
fn a_decision_by_an_enrolled_key_is_judged_from_its_intake_record() {
    let bench = Bench::new();
    let key = SoftwareKey::new(&bench.tool);
    let number = bench.enrolled(&key);
    let statement = Statement::try_from(StatementFields {
        version: PROTOCOL_VERSION,
        purpose: Purpose::CliApproval {
            command: "cargo check".into(),
            working_directory: "/src".into(),
        },
        audience: "local".into(),
        subject_digest: digest(b"subject"),
        principal: "operator".into(),
        signers: vec![SignerKey {
            role: KeyRole::Primary,
            key_type: KeyType::Ed25519,
            fingerprint: key.public.fingerprint.clone(),
        }],
        request_id: "request-1".into(),
        nonce: Some("nonce-1".into()),
        issued_at: 4_900,
        expires_at: Some(5_100),
    })
    .unwrap();
    let request = Request::new(statement, Profile::FullV2).unwrap();
    let signature = key.sign(
        request.statement().fields().purpose.namespace(),
        &request.signing_bytes().unwrap(),
    );
    let role = KeyRole::Primary;
    let response = Response::new(request, vec![SignatureEntry { role, signature }]).unwrap();
    let base = bench.directory.path().canonicalize().unwrap();
    let archive = Archive::new(&base.join("records"), &base.join("anchors")).unwrap();
    let replay = ReplayStore::new(&base.join("replay")).unwrap();
    let selected = SelectedPolicy::built_in().unwrap();
    let accept = |number, now| {
        archive.accept_enrolled(
            &response,
            &EnrollmentEvidence::new(bench.store()),
            number,
            &Verifier {
                policy: &selected,
                audience: "local",
                clock: &At(now),
                tool: &bench.tool,
                replay: &replay,
            },
        )
    };
    assert_eq!(kind(accept(number + 1, 5_000)), POLICY);
    // The person renewed the key since: only the newest enrollment serves.
    let renewal = bench.store().renew(number, 150).unwrap();
    let newer = bench
        .take(bench.answer(&renewal, &key), 200)
        .unwrap()
        .number();
    bench.store().complete(newer).unwrap();
    assert_eq!(kind(accept(number, 5_000)), POLICY);
    let (verdict, name) = accept(newer, 5_000).unwrap();
    assert!(verdict.accepted());

    // Another revision, a revoked key and an ended login change no record.
    let mut document = document();
    document["revision"] = json!(2);
    bench.set_policy(&document);
    bench.store().revoke(newer).unwrap();
    let replayed = archive.replay(&name.unwrap(), &bench.tool).unwrap();
    assert_eq!(
        (replayed.recorded_at(), replayed.subject()),
        (5_000, PERSON)
    );
    assert_eq!(replayed.policy_revision(), 1);
}
