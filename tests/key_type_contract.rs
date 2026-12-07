// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Key capability of real `ssh-keygen` executables, and what the enrollment,
//! signing and verification paths do with it. No test here asks a FIDO device
//! to do anything. ML-DSA signatures are verified in the harness.
mod common;
use common::Fixture;
use ix_signet::acceptance::{accept, AcceptanceVerdict, ReceiverClock, SelectedPolicy};
use ix_signet::enrollment::{EnrollmentPlan, KeyRequest};
use ix_signet::identity::{IdentityPolicy, ImportedIdentity, LocalPolicy, NativeImport};
use ix_signet::keys::KeyRole;
use ix_signet::statement::SignatureEntry;
use ix_signet::{
    capability::KeyCapability,
    keys::{KeyType, SignerMode, Tier},
    openssh::{KeyUse, OpenSsh, PromptMode},
    replay::ReplayStore,
    session::{self, OperatorAction, Session, Stage},
    statement::Response,
    workflow, ErrorCode, ErrorLayer,
};
#[cfg(target_os = "macos")]
use ix_signet::{
    enrollment::{EnrolledKey, Enrollment},
    identity::IdentitySnapshot,
    statement::{Profile, Statement, StatementFields},
};
use ix_trace_rs::trace;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> ix_signet::Result<u64> {
        Ok(self.0)
    }
}
/// The fixture's receiver accepting `response` with `tool`.
fn receive(
    fixture: &Fixture,
    response: &Response,
    tool: &OpenSsh,
) -> ix_signet::Result<AcceptanceVerdict> {
    accept(
        response,
        &fixture.policy.receiver()?,
        &SelectedPolicy::built_in()?,
        "local",
        &At(150),
        tool,
        &ReplayStore::new(&fixture.directory.path().join("replay"))?,
    )
}

const SYSTEM_KEYGEN: &str = "/usr/bin/ssh-keygen";
/// A real signature whose key type name was altered to one no tool implements.
const UNKNOWN_TYPE: &[u8] = include_bytes!("fixtures/unknown-key-type.sig");
/// A hand-built signature whose hash algorithm field spells out the tool's own
/// "unknown or unsupported key type" diagnostic on a line of its own.
const FORGED_DIAGNOSTIC: &[u8] = include_bytes!("fixtures/forged-diagnostic.sig");

fn local_keygens() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = [
        "/opt/homebrew/opt/openssh/bin/ssh-keygen",
        "/usr/local/opt/openssh/bin/ssh-keygen",
        "/usr/local/bin/ssh-keygen",
        SYSTEM_KEYGEN,
    ]
    .map(PathBuf::from)
    .to_vec();
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|d| d.join("ssh-keygen")));
    }
    let mut found: Vec<PathBuf> = candidates
        .into_iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The types the prerequisite report names, with the algorithm each tool lists.
const REPORTED: [(KeyType, &str); 5] = [
    (KeyType::Ed25519Sk, "sk-ssh-ed25519@openssh.com"),
    (KeyType::EcdsaSk, "sk-ecdsa-sha2-nistp256@openssh.com"),
    (KeyType::Ecdsa384Sk, "sk-ecdsa-sha2-nistp384@openssh.com"),
    (KeyType::Mldsa44Ed25519, "ssh-mldsa44-ed25519"),
    (KeyType::Mldsa87P384, "ssh-mldsa87-p384"),
];

#[test]
#[trace("FR-005-AC-1", "FR-005-AC-6", "FR-005-AC-10", "FR-005-AC-17")]
fn the_setup_report_agrees_with_each_local_tool() {
    let mut compared = 0;
    for keygen in local_keygens() {
        // The sibling client's own key list is an oracle the probe does not use.
        let listed = Command::new(keygen.with_file_name("ssh"))
            .args(["-Q", "key"])
            .output();
        let Ok(listed) = listed else {
            eprintln!("unavailable: no sibling ssh beside {}", keygen.display());
            continue;
        };
        let listed = String::from_utf8(listed.stdout).unwrap();
        let tool = OpenSsh::new(&keygen).unwrap();
        let report = workflow::setup(&tool).unwrap();
        assert_eq!(report.software.capability, KeyCapability::Available);
        assert_eq!(report.software.tier, Tier::Classical256);
        assert_eq!(report.key_types.len(), REPORTED.len());
        for (route, (key_type, algorithm)) in report.key_types.iter().zip(REPORTED) {
            assert_eq!(route.key_type, key_type);
            assert_eq!(route.tier, key_type.tier());
            let recognized = listed.lines().any(|line| line == algorithm);
            assert_eq!(
                route.capability == KeyCapability::Unsupported,
                !recognized,
                "{} {route:?}",
                keygen.display()
            );
            if !key_type.keygen_name().ends_with("-sk") && recognized {
                assert_eq!(route.capability, KeyCapability::Available);
            }
            assert_eq!(
                route.reason.is_none(),
                route.capability == KeyCapability::Available,
                "{route:?}"
            );
        }
        assert_eq!(report.macos_native.tier, Tier::Classical256);
        assert!(report.macos_native_requires.contains("companion"));
        assert!(report.macos_native_requires.contains("below policy"));
        compared += 1;
    }
    assert!(compared > 0, "no ssh-keygen with a sibling ssh");
    let silent = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let report = workflow::setup(&silent).unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["software"]["capability"], "undetermined");
    assert_eq!(json["software"]["tier"], "classical_256");
    assert_eq!(json["key_types"][2]["tier"], "classical_384");
    assert_eq!(json["key_types"][3]["tier"], "post_quantum_dual");
    assert!(json["software"]["reason"]
        .as_str()
        .unwrap()
        .contains(&silent.path().display().to_string()));
}

/// PM-021 and PM-020.
#[test]
#[trace("FR-005-AC-2", "FR-005-AC-7", "FR-005-AC-12")]
fn enrollment_begins_only_with_an_available_capability() {
    let directory = tempfile::tempdir().unwrap();
    let tool = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let root = directory.path().join("sessions");
    for (mode, name) in [
        (SignerMode::Software, "ed25519"),
        (SignerMode::YubikeyTouch, "ed25519-sk"),
    ] {
        let plan = EnrollmentPlan::admit("operator", [KeyRequest::primary(mode)]).unwrap();
        let refused = workflow::begin_enrollment(&root, &tool, &plan).err();
        let refused = refused.expect("enrollment must be refused");
        assert_eq!(refused.code, ErrorCode::Unavailable);
        assert_eq!(refused.context["capability"], name);
        assert_eq!(refused.context["keygen"], tool.path().display().to_string());
        assert!(refused.message.contains(name));
        assert!(refused.message.contains(&tool.path().display().to_string()));
    }
    assert!(!root.exists(), "a refused enrollment left session state");
    // Apple's build recognizes ed25519-sk and has no built-in FIDO provider.
    #[cfg(target_os = "macos")]
    {
        let apple = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
        let plan =
            EnrollmentPlan::admit("operator", [KeyRequest::primary(SignerMode::YubikeyTouch)])
                .unwrap();
        let Err(refused) = workflow::begin_enrollment(&root, &apple, &plan) else {
            panic!("a build without a provider began a security-key enrollment");
        };
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Unavailable, ErrorLayer::Provider)
        );
        assert!(!root.exists());
    }
    // No released OpenSSH makes an ecdsa384-sk key.
    let system = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
    let unreleased = EnrollmentPlan::admit(
        "operator",
        [KeyRequest {
            key_type: Some(KeyType::Ecdsa384Sk),
            ..KeyRequest::primary(SignerMode::YubikeyTouch)
        }],
    )
    .unwrap();
    let Err(refused) = workflow::begin_enrollment(&root, &system, &unreleased) else {
        panic!("an unreleased key type began a session");
    };
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Unavailable, ErrorLayer::Tool)
    );
    assert!(!root.exists());
    let plan = common::software_plan();
    let session = workflow::begin_enrollment(&root, &system, &plan).unwrap();
    assert_eq!(session.record().stage, Stage::NotStarted);
    assert!(!session.key_path().exists());
}

/// A capability for another tool or mode starts no child.
#[test]
#[trace("FR-005-AC-12")]
fn a_capability_serves_only_its_own_tool_mode_and_type() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("key");
    let system = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
    let capability = common::software_capability(&system);
    let other = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    for (tool, mode, key_type) in [
        (&other, SignerMode::Software, KeyType::Ed25519),
        (&system, SignerMode::YubikeyTouch, KeyType::Ed25519),
        (&system, SignerMode::Software, KeyType::Ecdsa),
    ] {
        let use_key = KeyUse {
            mode,
            key_type,
            handle: &key,
        };
        let refused = tool
            .generate(&capability, use_key, PromptMode::BatchFixture)
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Unavailable, ErrorLayer::Tool)
        );
        assert!(!key.exists());
    }
}

/// PM-053, interim: today's import refuses a Request whose key the tool cannot
/// sign with, before any claim.
#[cfg(target_os = "macos")]
#[test]
#[trace("FR-004-AC-13", "FR-005-AC-7", "FR-005-AC-10")]
fn import_refuses_an_unavailable_signer_capability_before_any_claim() {
    let fixture = Fixture::new();
    let mut public = fixture.enrollment.primary().public.clone();
    public.mode = SignerMode::YubikeyTouch;
    public.key_type = KeyType::Ed25519Sk;
    public.declared_class = ix_signet::keys::default_class(SignerMode::YubikeyTouch);
    let enrollment = Enrollment::new(
        "operator",
        vec![EnrolledKey {
            public,
            ..fixture.enrollment.primary().clone()
        }],
    )
    .unwrap();
    let selected = Selected(IdentitySnapshot {
        allowed_signers: enrollment.allowed_signers(),
        enrollment: enrollment.clone(),
    });
    let statement = Statement::try_from(StatementFields {
        signers: enrollment.signers(),
        ..fixture.fields()
    })
    .unwrap();
    // Apple's build recognizes the type and has no built-in FIDO provider.
    let Err(refused) = workflow::begin_request(
        &fixture.root,
        &fixture.tool,
        &selected,
        statement,
        Profile::FullV2,
    ) else {
        panic!("import must refuse");
    };
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Unavailable, ErrorLayer::Provider)
    );
    // Only the fixture's own enrollment session exists.
    assert_eq!(std::fs::read_dir(&fixture.root).unwrap().count(), 1);
}
#[cfg(target_os = "macos")]
struct Selected(IdentitySnapshot);
#[cfg(target_os = "macos")]
impl IdentityPolicy for Selected {
    fn snapshot(&self) -> ix_signet::Result<IdentitySnapshot> {
        Ok(self.0.clone())
    }
}

/// The preflight of an existing session refuses the same way and starts nothing.
#[test]
#[trace("FR-004-AC-13", "FR-005-AC-7")]
fn the_signing_preflight_refuses_an_unavailable_capability_and_changes_nothing() {
    let fixture = Fixture::new();
    let session = fixture.request();
    let id = session.record().session_id;
    let path = session.directory().join("session.json");
    // A tool that answers nothing, with the same sibling ssh and so version.
    let incapable = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let mut record = session.record().clone();
    record.provenance.keygen = incapable.path().to_owned();
    drop(session);
    session::atomic_write(
        &path,
        &serde_json::to_vec(&record).unwrap(),
        ErrorLayer::Session,
    )
    .unwrap();
    let mut session = Session::open(&fixture.root, id).unwrap();
    let refused = workflow::sign(
        &mut session,
        &incapable,
        &fixture.policy,
        PromptMode::BatchFixture,
        OperatorAction::Unknown,
    )
    .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert_eq!(refused.context["capability"], "ed25519");
    assert_eq!(session.record().stage, Stage::NotStarted);
    assert!(!session.signature_path().exists());
}

/// Non-test Rust sources of the crate and its helpers, by repository path.
fn product_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut pending = vec![root.join("src"), root.join("helpers")];
    let mut sources = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "target" && name != "tests" {
                    pending.push(path);
                }
            } else if name.ends_with(".rs") && name != "tests.rs" {
                let text = std::fs::read_to_string(&path).unwrap();
                let product = text.split("#[cfg(test)]\nmod tests").next().unwrap();
                let path = path.strip_prefix(root).unwrap().display().to_string();
                sources.push((path, product.to_owned()));
            }
        }
    }
    sources.sort();
    sources
}

/// Each function's name and the lines up to the next function.
fn functions(source: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for line in source.lines() {
        let mut head = line.trim_start();
        for qualifier in ["pub ", "pub(crate) ", "pub(super) ", "const ", "unsafe "] {
            head = head.strip_prefix(qualifier).unwrap_or(head);
        }
        if let Some(rest) = head.strip_prefix("fn ") {
            let name = rest.split(['(', '<']).next().unwrap_or_default();
            found.push((name.to_owned(), String::new()));
        } else if let Some((_, body)) = found.last_mut() {
            if !line.trim_start().starts_with("//") {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    found
}

fn calls(body: &str, name: &str) -> bool {
    let call = format!("{name}(");
    body.match_indices(&call).any(|(at, _)| {
        !body[..at].ends_with(|before: char| before.is_alphanumeric() || before == '_')
    })
}

/// Resume, export, publication and completion ask no capability question: no
/// product function asks one outside the listed places, and no function of the
/// workflow that reaches one is reachable from those operations.
#[test]
#[trace("FR-004-AC-14")]
fn only_generation_import_and_signing_ask_for_a_signer_capability() {
    let sources = product_sources();
    let mut askers = Vec::new();
    for (path, source) in &sources {
        for (name, body) in functions(source) {
            if ["signer_capability", "assess", "provider_fact"]
                .iter()
                .any(|question| calls(&body, question))
            {
                askers.push(format!("{path}:{name}"));
            }
        }
    }
    assert_eq!(
        askers,
        [
            "src/capability.rs:assess",
            "src/capability.rs:signer_capability",
            "src/workflow.rs:route",
            "src/workflow.rs:begin_enrollment",
            "src/workflow.rs:run_enrollment",
            "src/workflow.rs:begin_request",
            "src/workflow/sign_work.rs:preflight",
        ]
    );

    let flow: Vec<_> = sources
        .iter()
        .filter(|(path, _)| {
            path.starts_with("src/workflow")
                || path == "src/session.rs"
                || path == "src/identity.rs"
        })
        .flat_map(|(_, source)| functions(source))
        .collect();
    let mut reaching: Vec<String> = ["route", "begin_enrollment", "run_enrollment"]
        .into_iter()
        .chain(["begin_request", "preflight"])
        .map(str::to_owned)
        .collect();
    loop {
        let more: Vec<_> = flow
            .iter()
            .filter(|(name, body)| {
                !reaching.contains(name) && reaching.iter().any(|asker| calls(body, asker))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        reaching.extend(more);
    }
    // The walk follows calls: signing reaches the question through preparation.
    assert!(reaching.iter().any(|name| name == "sign"), "{reaching:?}");
    for operation in [
        "resume",
        "response",
        "export",
        "publish_enrollment",
        "complete",
        "complete_guarded",
        "open",
    ] {
        assert!(
            flow.iter().any(|(name, _)| name == operation),
            "{operation}"
        );
        assert!(
            !reaching.iter().any(|name| name == operation),
            "{operation} asks a capability question: {reaching:?}"
        );
    }
}

/// PM-193: the public key a session finds must be of the planned type.
#[test]
#[trace("FR-015-AC-4", "FR-005-AC-3")]
fn a_public_key_of_another_type_than_the_plan_is_not_recorded() {
    let directory = tempfile::tempdir().unwrap();
    let tool = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
    let root = directory.path().join("sessions");
    let mut session = workflow::begin_enrollment(&root, &tool, &common::software_plan()).unwrap();
    assert!(Command::new(SYSTEM_KEYGEN)
        .args(["-q", "-t", "ecdsa", "-N", "", "-C", "test", "-f"])
        .arg(session.key_path())
        .status()
        .unwrap()
        .success());
    let policy = LocalPolicy::new(&directory.path().join("policy"));
    let refused = workflow::resume(&mut session, &tool, &policy).unwrap_err();
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Identity, ErrorLayer::Identity)
    );
    assert!(session.record().enrollment.is_none());
}

/// FND-006: a software P-256 key is never imported as a native identity.
#[test]
#[trace("FR-005-AC-15")]
fn native_import_refuses_every_type_but_a_p256_security_key() {
    let directory = tempfile::tempdir().unwrap();
    let tool = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
    for key_type in ["ecdsa", "ed25519"] {
        let key = directory.path().join(key_type);
        assert!(Command::new(SYSTEM_KEYGEN)
            .args(["-q", "-t", key_type, "-N", "", "-C", "test", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success());
        let public = key.with_extension("pub");
        let fingerprint = tool.fingerprint(&public).unwrap();
        let refused = ImportedIdentity::observe(
            &tool,
            &NativeImport {
                handle: &key,
                public_key: &public,
                identity_reference: "native-reference",
                expected_fingerprint: &fingerprint,
            },
        )
        .map(|_| ())
        .unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Identity, ErrorLayer::Identity),
            "{key_type}"
        );
    }
}

#[test]
#[trace("FR-003-AC-12")]
fn signature_text_never_turns_a_rejection_into_unavailable() {
    for signature in [UNKNOWN_TYPE, FORGED_DIAGNOSTIC] {
        let fixture = Fixture::new();
        let genuine = workflow::response(&fixture.signed()).unwrap();
        let statement = genuine.request().statement().fields();
        let payload = genuine.request().signing_bytes().unwrap();
        let allowed = fixture.policy.snapshot().unwrap().allowed_signers;
        let observed = fixture
            .tool
            .verify_raw(
                &payload,
                signature,
                statement.purpose.namespace(),
                &statement.principal,
                &statement.signers[0].fingerprint,
                &fixture.tool.recognize(KeyType::Ed25519).unwrap(),
                &allowed,
            )
            .unwrap();
        // The input really does produce the diagnostic that must not be trusted.
        assert!(observed
            .check_stderr
            .lines()
            .any(|line| line.ends_with("parse signature object: unknown or unsupported key type")));
        assert!(!observed.signature_valid && !observed.principal_trusted);

        let hostile = Response::new(
            genuine.request().clone(),
            vec![SignatureEntry {
                role: KeyRole::Primary,
                signature: String::from_utf8(signature.to_vec()).unwrap(),
            }],
        );
        // Bytes outside printable ASCII never decode into a response.
        let Ok(hostile) = hostile else {
            continue;
        };
        let report = receive(&fixture, &hostile, &fixture.tool).unwrap();
        assert!(!report.signatures()[0].signature_valid && !report.accepted());
        assert!(receive(&fixture, &genuine, &fixture.tool)
            .unwrap()
            .accepted());

        // One admitted attempt whose signature file is replaced by the hostile one.
        let mut pending = fixture.request();
        let path = pending.signature_path();
        let selection = workflow::prepare_sign(&pending, &fixture.tool, &fixture.policy).unwrap();
        let ticket = workflow::begin_sign_work(
            &mut pending,
            &fixture.tool,
            &fixture.policy,
            &selection,
            OperatorAction::Unknown,
        )
        .unwrap();
        session::write_new(&path, signature, ix_signet::ErrorLayer::Session).unwrap();
        let refused = ticket
            .complete(
                &fixture.tool,
                &fixture.policy,
                workflow::CompletionEvidence::observed(Some(0)),
            )
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Signature, ErrorLayer::Identity)
        );
        assert_eq!(pending.record().stage, Stage::ObservedFailure);
        let retained = pending.record().verification.as_ref().unwrap();
        assert!(!retained.signature_valid);
        assert!(!retained.check_stderr.is_empty());
    }
}

#[test]
#[trace("FR-003-AC-12")]
fn product_verify_and_resume_take_the_expected_type_from_the_enrolled_mode() {
    let fixture = Fixture::new();
    let genuine = workflow::response(&fixture.signed()).unwrap();
    // A tool that gives no evidence of supporting the enrolled Ed25519 type.
    let incapable = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let refused = receive(&fixture, &genuine, &incapable).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert_eq!(refused.context["capability"], "ed25519");
    // The refusal consumed no nonce.
    assert!(receive(&fixture, &genuine, &fixture.tool)
        .unwrap()
        .accepted());

    // An admitted attempt with a genuine signature, not yet reconciled.
    let mut pending = fixture.request();
    let signature = pending.signature_path();
    let payload = pending.payload_path();
    let selection = workflow::prepare_sign(&pending, &fixture.tool, &fixture.policy).unwrap();
    let ticket = workflow::begin_sign_work(
        &mut pending,
        &fixture.tool,
        &fixture.policy,
        &selection,
        OperatorAction::Unknown,
    )
    .unwrap();
    common::sign(
        &fixture.tool,
        &fixture.enrollment.primary().handle,
        &payload,
        selection.namespace(),
    )
    .unwrap();
    assert!(signature.is_file());
    drop(ticket);
    let id = pending.record().session_id;
    let path = pending.directory().join("session.json");
    let original = pending.record().clone();
    drop(pending);
    // Point the session at the incapable tool so resume passes provenance. Its
    // sibling ssh, and so the recorded version, is the same.
    let mut repointed = original.clone();
    repointed.provenance.keygen = incapable.path().to_owned();
    session::atomic_write(
        &path,
        &serde_json::to_vec(&repointed).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    let mut pending = Session::open(&fixture.root, id).unwrap();
    let refused = workflow::resume(&mut pending, &incapable, &fixture.policy).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable, "{refused:?}");
    assert_eq!(pending.record().stage, Stage::AwaitingHuman);
    assert!(pending.record().verification.is_none());
    drop(pending);
    session::atomic_write(
        &path,
        &serde_json::to_vec(&original).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    let mut pending = Session::open(&fixture.root, id).unwrap();
    workflow::resume(&mut pending, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(pending.record().stage, Stage::Verified);
}

/// A P-256 security-key public line is plain data the tool reads with no device.
/// The checked-in point is of a discarded software key, so nothing can sign for
/// it, and any regular file stands as the handle.
#[test]
#[trace("FR-005-AC-15")]
fn native_import_records_a_p256_security_key_with_the_selected_fingerprint() {
    const FINGERPRINT: &str = "SHA256:/7pqKZiMC9mkXN3abor+4e2zWbpSkGi1xUmosuyIrm8";
    let directory = tempfile::tempdir().unwrap();
    let tool = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
    let handle = directory.path().join("handle");
    let public = directory.path().join("handle.pub");
    std::fs::write(&handle, b"not a key").unwrap();
    std::fs::write(&public, include_bytes!("fixtures/native-p256-sk.pub")).unwrap();
    let observe = |expected_fingerprint| {
        ImportedIdentity::observe(
            &tool,
            &NativeImport {
                handle: &handle,
                public_key: &public,
                identity_reference: "native-reference",
                expected_fingerprint,
            },
        )
        .map(|_| ())
    };
    observe(FINGERPRINT).unwrap();
    let refused = observe("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap_err();
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Identity, ErrorLayer::Identity)
    );
}
