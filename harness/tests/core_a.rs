// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Key capability and graded acceptance with a real OpenSSH build that makes
//! post-quantum keys, and security-key signatures from the fake provider. Run
//! only in the harness image (`make fido-harness`).
mod support;

use std::path::{Path, PathBuf};

use ix_signet::{
    acceptance::{accept, AcceptanceVerdict, ReceiverClock, SelectedPolicy},
    capability::{KeyCapability, TypeRecognition},
    enrollment::{EnrollmentPlan, KeyRequest, PublicEnrollment, PublicKey},
    grading::{Grade, VerifierPolicy},
    identity::{LocalPolicy, ReceiverEnrollment},
    keys::{default_class, KeyRole, KeyType, SignerMode, Tier},
    openssh::{signature_path, OpenSsh},
    replay::ReplayStore,
    session,
    statement::{
        digest, Profile, Purpose, Request, Response, SignatureEntry, Statement, StatementFields,
        NAMESPACES, PROTOCOL_VERSION,
    },
    workflow, ErrorCode, ErrorLayer,
};
use ix_trace_rs::trace;
use signet_fido_harness::image;
use support::{assert_contained, Installation, Terminal, PIN};

/// The canonical line of the principal `operator` from a public key record
/// split after its type name; any comment is dropped.
fn canonical((type_name, rest): (&str, &str)) -> String {
    format!(
        "operator namespaces=\"{}\" {type_name} {}",
        NAMESPACES.join(","),
        rest.split_ascii_whitespace().next().unwrap()
    )
}
/// A golden vector line, `operator <type> <key>`, with the namespaces option.
fn canonical_vector(line: &str) -> String {
    canonical(
        line.strip_prefix("operator ")
            .unwrap()
            .split_once(' ')
            .unwrap(),
    )
}

const VECTORS: &str = include_str!("../../spec/assurance/golden-vectors-v2.json");
/// Inside the window of every request here and of every vector.
const NOW: u64 = 150;

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> ix_signet::Result<u64> {
        Ok(self.0)
    }
}

struct Key {
    handle: PathBuf,
    public: PublicKey,
}

struct Bench {
    installation: Installation,
    tool: OpenSsh,
}
impl Bench {
    fn new() -> Self {
        let installation = Installation::new();
        let tool = OpenSsh::new(Path::new(image::KEYGEN)).unwrap();
        Self { installation, tool }
    }
    /// A new key from the installation, whose security keys come from the fake
    /// provider.
    fn key(&self, name: &str, role: KeyRole, mode: SignerMode, key_type: KeyType) -> Key {
        let handle = self.installation.path(name);
        let finished = Terminal::spawn(&[
            self.installation.keygen().display().to_string(),
            "-q".into(),
            "-t".into(),
            key_type.keygen_name().into(),
            "-C".into(),
            "test".into(),
            "-f".into(),
            handle.display().to_string(),
        ])
        .answer(PIN);
        assert_eq!(finished.exit, 0, "{name}: {}", finished.transcript);
        let public_file = handle.with_extension("pub");
        let (observed, fingerprint) = self.tool.observe_public_key(&public_file).unwrap();
        assert_eq!(*observed.get(), key_type, "{name}");
        let line = std::fs::read_to_string(public_file).unwrap();
        Key {
            handle,
            public: PublicKey {
                role,
                mode,
                key_type,
                declared_class: default_class(mode),
                fingerprint: fingerprint.get().clone(),
                allowed_signers_line: canonical(line.split_once(" ").unwrap()),
            },
        }
    }
    fn sign(&self, key: &Key, request: &Request, role: KeyRole) -> SignatureEntry {
        SignatureEntry {
            role,
            signature: self.sign_bytes(
                key,
                &request.signing_bytes().unwrap(),
                request.statement().fields().purpose.namespace(),
            ),
        }
    }
    fn sign_bytes(&self, key: &Key, bytes: &[u8], namespace: &str) -> String {
        let payload = self.installation.path(&uuid::Uuid::new_v4().to_string());
        std::fs::write(&payload, bytes).unwrap();
        let finished = Terminal::spawn(&[
            self.installation.keygen().display().to_string(),
            "-Y".into(),
            "sign".into(),
            "-f".into(),
            key.handle.display().to_string(),
            "-n".into(),
            namespace.into(),
            payload.display().to_string(),
        ])
        .answer(PIN);
        assert_eq!(finished.exit, 0, "{}", finished.transcript);
        std::fs::read_to_string(signature_path(&payload)).unwrap()
    }
    /// A receiver's imported public enrollment.
    fn receiver(&self, keys: Vec<PublicKey>) -> ReceiverEnrollment {
        let directory = self.installation.path(&uuid::Uuid::new_v4().to_string());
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
    fn replay(&self) -> ReplayStore {
        ReplayStore::new(&self.installation.path("replay")).unwrap()
    }
    fn nonces(&self) -> PathBuf {
        self.installation.path("replay/nonces.json")
    }
    fn accept(
        &self,
        response: &Response,
        receiver: &ReceiverEnrollment,
        policy: &SelectedPolicy,
    ) -> AcceptanceVerdict {
        accept(
            response,
            receiver,
            policy,
            "local",
            &At(NOW),
            &self.tool,
            &self.replay(),
        )
        .unwrap()
    }
}

fn request(keys: &[&Key]) -> Request {
    let statement = Statement::try_from(StatementFields {
        version: PROTOCOL_VERSION,
        purpose: Purpose::CliApproval {
            command: "cargo check".into(),
            working_directory: "/src".into(),
        },
        audience: "local".into(),
        subject_digest: digest(b"subject"),
        principal: "operator".into(),
        signers: PublicEnrollment::new(
            "operator",
            keys.iter().map(|key| key.public.clone()).collect(),
        )
        .unwrap()
        .signers(),
        request_id: uuid::Uuid::new_v4().to_string(),
        nonce: Some(uuid::Uuid::new_v4().to_string()),
        issued_at: 100,
        expires_at: Some(200),
    })
    .unwrap();
    Request::new(statement, Profile::FullV2).unwrap()
}
fn policy(rule: &str) -> SelectedPolicy {
    let text = format!("{{\"version\":1,\"default_rule\":{rule}}}");
    SelectedPolicy::library(VerifierPolicy::decode(text.as_bytes()).unwrap()).unwrap()
}
fn response(request: &Request, entries: &[&SignatureEntry]) -> Response {
    Response::new(
        request.clone(),
        entries.iter().map(|&entry| entry.clone()).collect(),
    )
    .unwrap()
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-6", "FR-005-AC-9", "FR-003-AC-13")]
fn a_build_with_a_builtin_provider_makes_security_keys_and_ml_dsa_available() {
    assert_contained();
    let tool = OpenSsh::new(Path::new(image::KEYGEN)).unwrap();
    for (key_type, mode) in [
        (KeyType::Ed25519Sk, SignerMode::YubikeyTouch),
        (KeyType::EcdsaSk, SignerMode::YubikeyUv),
        (KeyType::Mldsa44Ed25519, SignerMode::Software),
    ] {
        let assessed = tool.assess(key_type, mode).unwrap();
        assert_eq!(
            assessed.capability(),
            KeyCapability::Available,
            "{key_type:?}: {:?}",
            assessed.reason()
        );
        assessed.admit().unwrap();
        assert_eq!(
            tool.type_recognition(key_type).unwrap(),
            TypeRecognition::Recognized
        );
    }
    // No released OpenSSH recognizes ecdsa384-sk.
    assert_eq!(
        tool.type_recognition(KeyType::Ecdsa384Sk).unwrap(),
        TypeRecognition::Refused
    );
}

/// PM-048: native import is refused before any session where the provider is
/// absent, as it is on every host but macOS.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-7", "FR-005-AC-11", "FR-005-AC-12")]
fn a_native_plan_is_refused_where_the_native_provider_is_absent() {
    let installation = Installation::new();
    let tool = OpenSsh::new(&installation.keygen()).unwrap();
    let plan = EnrollmentPlan::admit(
        "operator",
        [
            KeyRequest {
                role: KeyRole::Companion,
                mode: SignerMode::Software,
                declared_class: default_class(SignerMode::Software),
                key_type: Some(KeyType::Mldsa44Ed25519),
            },
            KeyRequest::primary(SignerMode::MacosNative),
        ],
    )
    .unwrap();
    let root = installation.path("sessions");
    let policy = LocalPolicy::new(&installation.path("policy"));
    let Err(refused) = workflow::begin_enrollment(&root, &tool, &plan, &policy, None) else {
        panic!("a native plan began without its provider");
    };
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Unavailable, ErrorLayer::Provider)
    );
    assert!(!root.exists());
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace(
    "FR-017-AC-9",
    "FR-017-AC-4",
    "FR-017-AC-5",
    "FR-015-AC-9",
    "FR-016-AC-6",
    "FR-003-AC-11"
)]
fn a_dual_set_is_accepted_only_whole_valid_and_of_its_enrolled_types() {
    let bench = Bench::new();
    let companion = bench.key(
        "companion",
        KeyRole::Companion,
        SignerMode::Software,
        KeyType::Mldsa44Ed25519,
    );
    let primary = bench.key(
        "primary",
        KeyRole::Primary,
        SignerMode::YubikeyTouch,
        KeyType::Ed25519Sk,
    );
    let receiver = bench.receiver(vec![companion.public.clone(), primary.public.clone()]);
    let built_in = SelectedPolicy::built_in().unwrap();
    let signed_request = request(&[&companion, &primary]);
    let first = bench.sign(&companion, &signed_request, KeyRole::Companion);
    let second = bench.sign(&primary, &signed_request, KeyRole::Primary);

    // GV-07: either signature alone.
    for partial in [&first, &second] {
        let verdict = bench.accept(&response(&signed_request, &[partial]), &receiver, &built_in);
        assert_eq!(verdict.grade(), Grade::Incomplete);
        assert!(!verdict.accepted());
    }
    // GV-08 and GV-09: one signature of another request.
    let other = request(&[&companion, &primary]);
    let stale_companion = bench.sign(&companion, &other, KeyRole::Companion);
    let stale_primary = bench.sign(&primary, &other, KeyRole::Primary);
    for entries in [[&stale_companion, &second], [&first, &stale_primary]] {
        let verdict = bench.accept(&response(&signed_request, &entries), &receiver, &built_in);
        assert_eq!(verdict.grade(), Grade::InvalidSignature);
        assert!(!verdict.accepted());
    }
    // GV-12: the primary entry signed by the companion key.
    let swapped = bench.sign(&companion, &signed_request, KeyRole::Primary);
    let verdict = bench.accept(
        &response(&signed_request, &[&first, &swapped]),
        &receiver,
        &built_in,
    );
    assert_eq!(verdict.grade(), Grade::KeyTypeMismatch);
    assert_eq!(
        verdict.signatures()[1].observed_key_type,
        Some(KeyType::Mldsa44Ed25519)
    );
    assert!(!verdict.accepted() && !bench.nonces().exists());

    // GV-05 and GV-06: both, under a rule that requires post-quantum.
    let post_quantum = policy(
        r#"{"accepted_key_types":["ed25519_sk","mldsa44_ed25519"],"minimum_tier":"classical_384","require_post_quantum":true}"#,
    );
    let verdict = bench.accept(
        &response(&signed_request, &[&first, &second]),
        &receiver,
        &post_quantum,
    );
    assert_eq!(verdict.grade(), Grade::Approved);
    assert_eq!(verdict.tier(), Some(Tier::PostQuantumDual));
    assert!(verdict.accepted() && bench.nonces().exists());
    assert_eq!(verdict.signatures()[1].user_present, Some(true));
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-005-AC-15", "FR-017-AC-3", "FR-015-AC-9", "FR-016-AC-6")]
fn a_software_p256_key_never_passes_as_a_native_identity() {
    let bench = Bench::new();
    let companion = bench.key(
        "companion",
        KeyRole::Companion,
        SignerMode::Software,
        KeyType::Mldsa44Ed25519,
    );
    let primary = bench.key(
        "native",
        KeyRole::Primary,
        SignerMode::MacosNative,
        KeyType::EcdsaSk,
    );
    let software = bench.key(
        "software",
        KeyRole::Primary,
        SignerMode::Software,
        KeyType::Ecdsa,
    );
    let receiver = bench.receiver(vec![companion.public.clone(), primary.public.clone()]);
    let signed_request = request(&[&companion, &primary]);
    let first = bench.sign(&companion, &signed_request, KeyRole::Companion);
    let forged = bench.sign(&software, &signed_request, KeyRole::Primary);
    let verdict = bench.accept(
        &response(&signed_request, &[&first, &forged]),
        &receiver,
        &SelectedPolicy::built_in().unwrap(),
    );
    assert_eq!(verdict.grade(), Grade::KeyTypeMismatch);
    assert!(!verdict.accepted() && !bench.nonces().exists());

    // GV-14 and GV-15: the genuine security-key signature under two rules.
    let genuine = bench.sign(&primary, &signed_request, KeyRole::Primary);
    // The native signature alone does not approve: its companion is missing.
    let alone = bench.accept(
        &response(&signed_request, &[&genuine]),
        &receiver,
        &SelectedPolicy::built_in().unwrap(),
    );
    assert_eq!(alone.grade(), Grade::Incomplete);
    assert!(!alone.accepted() && !bench.nonces().exists());
    let signed = response(&signed_request, &[&first, &genuine]);
    let without_p256 = policy(
        r#"{"accepted_key_types":["mldsa44_ed25519"],"minimum_tier":"classical_256","require_post_quantum":false}"#,
    );
    let verdict = bench.accept(&signed, &receiver, &without_p256);
    assert_eq!(verdict.grade(), Grade::WeakAlgorithm);
    let verdict = bench.accept(&signed, &receiver, &SelectedPolicy::built_in().unwrap());
    assert_eq!(verdict.grade(), Grade::Approved);
}

/// rv2-002 is accepted, and rv2-003, a companion signature alone, is
/// incomplete for its two enrolled keys.
#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-001-AC-7", "FR-003-AC-11", "FR-017-AC-9")]
fn the_post_quantum_golden_signatures_verify() {
    let bench = Bench::new();
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let key = |id: &str| -> serde_json::Value {
        vectors["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["id"] == id)
            .unwrap()
            .clone()
    };
    let public = |id: &str, role: KeyRole| -> PublicKey {
        let key = key(id);
        PublicKey {
            role,
            mode: SignerMode::Software,
            key_type: KeyType::Mldsa44Ed25519,
            declared_class: default_class(SignerMode::Software),
            fingerprint: key["fingerprint"].as_str().unwrap().into(),
            allowed_signers_line: canonical_vector(key["allowed_signers_line"].as_str().unwrap()),
        }
    };
    let vector = |id: &str| -> Response {
        let vector = vectors["responses"]
            .as_array()
            .unwrap()
            .iter()
            .find(|response| response["id"] == id)
            .unwrap();
        Response::decode(vector["response"].to_string().as_bytes()).unwrap()
    };
    let built_in = SelectedPolicy::built_in().unwrap();

    let single = bench.receiver(vec![public("k-primary-mldsa44", KeyRole::Primary)]);
    let verdict = bench.accept(&vector("rv2-002"), &single, &built_in);
    assert_eq!(verdict.grade(), Grade::Approved);
    assert_eq!(verdict.tier(), Some(Tier::PostQuantumDual));
    assert!(verdict.accepted());

    // The vector's security-key primary is synthetic: it has a fingerprint and
    // no public key, so its line here is only a placeholder that signs nothing.
    let stand_in = bench.key(
        "primary",
        KeyRole::Primary,
        SignerMode::YubikeyTouch,
        KeyType::Ed25519Sk,
    );
    let dual = bench.receiver(vec![
        public("k-companion-mldsa44", KeyRole::Companion),
        PublicKey {
            fingerprint: key("k-primary-ed25519-sk-synthetic")["fingerprint"]
                .as_str()
                .unwrap()
                .into(),
            ..stand_in.public
        },
    ]);
    let verdict = bench.accept(&vector("rv2-003"), &dual, &built_in);
    assert_eq!(verdict.grade(), Grade::Incomplete);
    assert!(verdict.signatures()[0].signature_valid);
    assert!(verdict.signatures()[0].principal_trusted);
    assert!(!verdict.accepted());
}

#[test]
#[ignore = "runs only in the harness image: make fido-harness"]
#[trace("FR-015-AC-6")]
fn a_companion_second_signature_verifies_against_its_signer_line_in_its_namespace_only() {
    let bench = Bench::new();
    let companion = bench.key(
        "companion",
        KeyRole::Companion,
        SignerMode::Software,
        KeyType::Mldsa44Ed25519,
    );
    let line = format!("{}\n", companion.public.allowed_signers_line);
    let recognized = bench.tool.recognize(KeyType::Mldsa44Ed25519).unwrap();
    for (namespace, permitted) in [
        ("engineering-assurance-second-signature", true),
        ("engineering-assurance-approval", false),
    ] {
        let signature = bench.sign_bytes(&companion, b"approval", namespace);
        let observed = bench
            .tool
            .verify_raw(
                b"approval",
                signature.as_bytes(),
                namespace,
                "operator",
                &companion.public.fingerprint,
                &recognized,
                line.as_bytes(),
            )
            .unwrap();
        assert!(observed.signature_valid, "{namespace}");
        assert_eq!(observed.principal_trusted, permitted, "{namespace}");
    }
}
