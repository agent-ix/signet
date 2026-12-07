// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Key type support of real `ssh-keygen` executables. No test here asks a FIDO
//! device to do anything. Tests that need a tool this host lacks print
//! `unavailable:` and assert nothing for that tool.
mod common;
use common::Fixture;
use ix_signet::{
    capability::TypeRecognition,
    identity::IdentityPolicy,
    keys::{KeyType, SignerMode},
    openssh::{OpenSsh, PromptMode},
    session::{self, OperatorAction, ReplayStore, Session, Stage},
    statement::Response,
    workflow, ErrorCode,
};
use ix_trace_rs::trace;
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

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

/// Independent of Signet's probe: really generate a throwaway software key.
fn generates_mldsa(keygen: &Path, key: &Path) -> bool {
    Command::new(keygen)
        .args(["-q", "-t", "mldsa44-ed25519", "-N", "", "-C", "test", "-f"])
        .arg(key)
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// One tool that generates ML-DSA keys and one that does not, where present.
fn mldsa_tools() -> (Option<PathBuf>, Option<PathBuf>) {
    let scratch = tempfile::tempdir().unwrap();
    let (capable, incapable): (Vec<_>, Vec<_>) = local_keygens()
        .into_iter()
        .enumerate()
        .partition(|(index, path)| generates_mldsa(path, &scratch.path().join(index.to_string())));
    let first = |tools: Vec<(usize, PathBuf)>| tools.into_iter().map(|(_, path)| path).next();
    (first(capable), first(incapable))
}

#[test]
#[trace("FR-005-AC-6")]
fn key_type_support_agrees_with_each_local_tool() {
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
        let expected: Vec<_> = [
            (KeyType::Ed25519Sk, "sk-ssh-ed25519@openssh.com"),
            (KeyType::Ecdsa384Sk, "sk-ecdsa-sha2-nistp384@openssh.com"),
            (KeyType::Mldsa44Ed25519, "ssh-mldsa44-ed25519"),
            (KeyType::Mldsa87P384, "ssh-mldsa87-p384"),
        ]
        .into_iter()
        .map(|(key_type, algorithm)| workflow::KeyTypeSupport {
            key_type,
            support: if listed.lines().any(|line| line == algorithm) {
                TypeRecognition::Recognized
            } else {
                TypeRecognition::Refused
            },
        })
        .collect();
        assert_eq!(report.key_types, expected, "{}", keygen.display());
        assert_eq!(
            tool.type_recognition(KeyType::Ed25519).unwrap(),
            TypeRecognition::Recognized
        );
        eprintln!("compared {}: {:?}", keygen.display(), report.key_types);
        compared += 1;
    }
    if compared == 0 {
        eprintln!("unavailable: no ssh-keygen with a sibling ssh");
    }
    let silent = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    assert_eq!(
        silent.type_recognition(KeyType::Ed25519).unwrap(),
        TypeRecognition::Unanswered
    );
}

#[test]
#[trace("FR-005-AC-7")]
fn generation_and_enrollment_refuse_an_unsupported_type_before_creating_anything() {
    let directory = tempfile::tempdir().unwrap();
    let tool = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
    let root = directory.path().join("sessions");
    for (mode, name) in [
        (SignerMode::Software, "ed25519"),
        (SignerMode::YubikeyTouch, "ed25519-sk"),
    ] {
        let refused = workflow::begin_enrollment(&root, &tool, mode, "operator").err();
        let refused = refused.expect("enrollment must be refused");
        assert_eq!(refused.code, ErrorCode::Unavailable);
        assert_eq!(refused.context["capability"], name);
        assert_eq!(refused.context["keygen"], tool.path().display().to_string());
        assert!(refused.message.contains(name));
        assert!(refused.message.contains(&tool.path().display().to_string()));
    }
    assert!(!root.exists(), "a refused enrollment left session state");
    let key = directory.path().join("key");
    let refused = tool
        .generate(SignerMode::Software, &key, PromptMode::BatchFixture)
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert!(!key.exists());

    let system = OpenSsh::new(Path::new(SYSTEM_KEYGEN)).unwrap();
    if system.type_recognition(KeyType::Mldsa87P384).unwrap() == TypeRecognition::Recognized {
        eprintln!("unavailable: system ssh-keygen implements mldsa87-p384");
        return;
    }
    let refused = system.require_key_type(KeyType::Mldsa87P384).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert!(refused.message.contains("does not support"));
    assert!(refused.message.contains("mldsa87-p384"));
    assert!(refused
        .message
        .contains(&system.path().display().to_string()));
}

#[test]
#[trace("FR-003-AC-12")]
fn signature_text_never_turns_a_rejection_into_unavailable() {
    for signature in [UNKNOWN_TYPE, FORGED_DIAGNOSTIC] {
        let fixture = Fixture::new();
        let genuine = workflow::response(&fixture.signed()).unwrap();
        let statement = &genuine.request.statement;
        let payload = genuine.request.signing_bytes().unwrap();
        let allowed = fixture.policy.snapshot().unwrap().allowed_signers;
        let observed = fixture
            .tool
            .verify_raw(
                &payload,
                signature,
                statement.purpose.namespace(),
                &statement.principal,
                &statement.signer_fingerprint,
                Some(KeyType::Ed25519),
                &allowed,
            )
            .unwrap();
        // The input really does produce the diagnostic that must not be trusted.
        assert!(observed
            .check_stderr
            .lines()
            .any(|line| line.ends_with("parse signature object: unknown or unsupported key type")));
        assert!(!observed.signature_valid && !observed.principal_trusted);

        let hostile = Response {
            version: 1,
            request: genuine.request.clone(),
            signature: String::from_utf8(signature.to_vec()).unwrap(),
        };
        let replay = ReplayStore::new(&fixture.directory.path().join("replay")).unwrap();
        let verify = |response: &Response| {
            workflow::verify(
                response,
                &fixture.tool,
                &fixture.policy,
                "local",
                150,
                &replay,
            )
            .unwrap()
        };
        let report = verify(&hostile);
        assert!(!report.signature_valid && !report.accepted);
        assert!(verify(&genuine).accepted);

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
        ticket
            .complete(
                &fixture.tool,
                &fixture.policy,
                workflow::CompletionEvidence::observed(Some(0)),
            )
            .unwrap();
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
    let replay = ReplayStore::new(&fixture.directory.path().join("replay")).unwrap();
    let verify =
        |tool: &OpenSsh| workflow::verify(&genuine, tool, &fixture.policy, "local", 150, &replay);
    let refused = verify(&incapable).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert_eq!(refused.context["capability"], "ed25519");
    // The refusal consumed no nonce.
    assert!(verify(&fixture.tool).unwrap().accepted);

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
    fixture
        .tool
        .sign(
            SignerMode::Software,
            &fixture.enrollment.handle,
            &payload,
            selection.namespace(),
            PromptMode::BatchFixture,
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
    assert_eq!(refused.code, ErrorCode::Unavailable);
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

#[test]
#[trace("FR-003-AC-12")]
fn an_unsupported_expected_type_is_unavailable_before_verification() {
    let fixture = Fixture::new();
    if fixture.tool.type_recognition(KeyType::Mldsa87P384).unwrap() == TypeRecognition::Recognized {
        eprintln!("unavailable: system ssh-keygen implements mldsa87-p384");
        return;
    }
    let genuine = workflow::response(&fixture.signed()).unwrap();
    let statement = &genuine.request.statement;
    let refused = fixture
        .tool
        .verify_raw(
            &genuine.request.signing_bytes().unwrap(),
            genuine.signature.as_bytes(),
            statement.purpose.namespace(),
            &statement.principal,
            &statement.signer_fingerprint,
            Some(KeyType::Mldsa87P384),
            &fixture.policy.snapshot().unwrap().allowed_signers,
        )
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert!(refused.message.contains("mldsa87-p384"));
}

#[test]
#[trace("FR-003-AC-2", "FR-003-AC-11", "FR-003-AC-12")]
fn a_real_mldsa_signature_verifies_and_an_older_tool_reports_unavailable() {
    let (capable, incapable) = mldsa_tools();
    let Some(capable) = capable else {
        eprintln!("unavailable: no local ssh-keygen generates mldsa44-ed25519 (OpenSSH 10.4+)");
        return;
    };
    eprintln!("ML-DSA round trip with {}", capable.display());
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("key");
    assert!(generates_mldsa(&capable, &key));
    let tool = OpenSsh::new(&capable).unwrap();
    let payload = directory.path().join("payload");
    session::write_new(&payload, b"exact payload", ix_signet::ErrorLayer::Session).unwrap();
    assert_eq!(
        tool.sign(
            SignerMode::Software,
            &key,
            &payload,
            "git",
            PromptMode::BatchFixture
        )
        .unwrap(),
        Some(0)
    );
    let signature = std::fs::read(ix_signet::openssh::signature_path(&payload)).unwrap();
    let public = key.with_extension("pub");
    let fingerprint = tool.fingerprint(&public).unwrap();
    let allowed = format!("operator {}", std::fs::read_to_string(&public).unwrap());
    let verify = |tool: &OpenSsh| {
        tool.verify_raw(
            b"exact payload",
            &signature,
            "git",
            "operator",
            &fingerprint,
            Some(KeyType::Mldsa44Ed25519),
            allowed.as_bytes(),
        )
    };
    let valid = verify(&tool).unwrap();
    assert!(valid.signature_valid && valid.principal_trusted);
    assert_eq!(valid.fingerprint.as_deref(), Some(fingerprint.as_str()));
    assert!(valid.verify_stdout.contains("with MLDSA44-ED25519 key "));
    assert_eq!(
        valid.ea_observation("operator").fingerprint.as_deref(),
        Some(fingerprint.as_str())
    );

    let Some(incapable) = incapable else {
        eprintln!("unavailable: every local ssh-keygen generates mldsa44-ed25519");
        return;
    };
    eprintln!("older tool branch with {}", incapable.display());
    let older = OpenSsh::new(&incapable).unwrap();
    let refused = verify(&older).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert!(refused.message.contains("mldsa44-ed25519"));
    assert!(refused
        .message
        .contains(&older.path().display().to_string()));
    // Without a trusted expected type there is no availability claim.
    let raw = older
        .observe_raw(
            b"exact payload",
            &signature,
            "git",
            "operator",
            allowed.as_bytes(),
        )
        .unwrap();
    assert!(!raw.signature_valid);
}

/// An imported identity declares no key type, so the tool must read the enrolled
/// public key. The import route exists only on macOS.
#[cfg(target_os = "macos")]
#[test]
#[trace("FR-003-AC-12")]
fn an_imported_identity_the_tool_cannot_read_is_unavailable() {
    use ix_signet::{
        identity::LocalPolicy,
        statement::{digest, Profile, Purpose, Request, Statement},
    };
    let (Some(capable), Some(incapable)) = mldsa_tools() else {
        eprintln!("unavailable: needs both an ML-DSA capable and an older ssh-keygen");
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("key");
    assert!(generates_mldsa(&capable, &key));
    let public = key.with_extension("pub");
    let tool = OpenSsh::new(&capable).unwrap();
    let fingerprint = tool.fingerprint(&public).unwrap();
    let mut enrolling = workflow::begin_enrollment(
        &directory.path().join("sessions"),
        &tool,
        SignerMode::MacosNative,
        "operator",
    )
    .unwrap();
    workflow::run_enrollment(
        &mut enrolling,
        &tool,
        PromptMode::LocalTerminal,
        Some(workflow::NativeImport {
            handle: &key,
            public_key: &public,
            identity_reference: "synthetic-reference",
            expected_fingerprint: &fingerprint,
        }),
    )
    .unwrap();
    let policy = LocalPolicy::new(&directory.path().join("policy"));
    workflow::publish_enrollment(&mut enrolling, &tool, &policy).unwrap();
    let request = Request::new(
        Statement {
            version: 1,
            purpose: Purpose::CliApproval {
                command: "cargo check".into(),
                working_directory: "/src".into(),
            },
            audience: "local".into(),
            subject_digest: digest(b"subject"),
            principal: "operator".into(),
            signer_fingerprint: fingerprint,
            request_id: uuid::Uuid::new_v4().to_string(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            issued_at: 100,
            expires_at: Some(200),
        },
        Profile::FullV1,
    )
    .unwrap();
    let payload = directory.path().join("payload");
    session::write_new(
        &payload,
        &request.signing_bytes().unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    tool.sign(
        SignerMode::Software,
        &key,
        &payload,
        request.statement.purpose.namespace(),
        PromptMode::BatchFixture,
    )
    .unwrap();
    let response = Response {
        version: 1,
        signature: std::fs::read_to_string(ix_signet::openssh::signature_path(&payload)).unwrap(),
        request,
    };
    let replay = ReplayStore::new(&directory.path().join("replay")).unwrap();
    let older = OpenSsh::new(&incapable).unwrap();
    let refused = workflow::verify(&response, &older, &policy, "local", 150, &replay).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);
    assert!(refused
        .message
        .contains(&older.path().display().to_string()));
    // The refusal consumed no nonce.
    assert!(
        workflow::verify(&response, &tool, &policy, "local", 150, &replay)
            .unwrap()
            .accepted
    );
}
