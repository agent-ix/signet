// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
use ix_trace_rs::trace;
use std::{path::Path, process::Command};
fn command(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet"));
    cmd.args(["--home", home.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .env_remove("SIGNET_HOME")
        .env_remove("SIGNET_KEYGEN");
    cmd
}
#[test]
#[trace("FR-006-AC-1", "FR-006-AC-2", "FR-005-AC-1")]
fn json_and_plain_contracts_keep_results_and_diagnostics_separate() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        ["--json", "setup"],
        ["--plain", "setup"],
        ["--json", "status"],
    ] {
        let output = command(dir.path()).args(args).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(!output.stdout.contains(&27));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
    }
    let output = command(dir.path())
        .args(["--json", "enroll", "--principal", "operator"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.contains(&27));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["kind"], "unqualified");
    let invalid = command(dir.path()).arg("unknown-command").output().unwrap();
    assert_eq!(invalid.status.code(), Some(3));
    assert!(invalid.stdout.is_empty());
}
#[test]
#[trace("FR-006-AC-3", "FR-006-AC-4")]
fn flags_environment_file_defaults_and_version_agree() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    std::fs::write(&config, r#"{"keygen":"/absent/from-config"}"#).unwrap();
    let file = command(dir.path())
        .args(["--json", "--config", config.to_str().unwrap(), "setup"])
        .output()
        .unwrap();
    assert_eq!(file.status.code(), Some(2));
    let env = command(dir.path())
        .args(["--json", "--config", config.to_str().unwrap(), "setup"])
        .env("SIGNET_KEYGEN", "/usr/bin/ssh-keygen")
        .output()
        .unwrap();
    assert!(env.status.success());
    let flag = command(dir.path())
        .args([
            "--json",
            "--config",
            config.to_str().unwrap(),
            "--keygen",
            "/usr/bin/ssh-keygen",
            "setup",
        ])
        .env("SIGNET_KEYGEN", "/absent/from-env")
        .output()
        .unwrap();
    assert!(flag.status.success());
    std::fs::write(&config, b"{").unwrap();
    let malformed = command(dir.path())
        .args(["--json", "--config", config.to_str().unwrap(), "setup"])
        .output()
        .unwrap();
    assert_eq!(malformed.status.code(), Some(3));
    assert!(malformed.stdout.is_empty());
    ix_cli_kit::version::Agreement::new()
        .surface("manifest", env!("CARGO_PKG_VERSION"))
        .command(
            "version",
            Path::new(env!("CARGO_BIN_EXE_signet")),
            &["--version"],
        )
        .command("help", Path::new(env!("CARGO_BIN_EXE_signet")), &["--help"])
        .check()
        .unwrap();
    let version = command(dir.path()).arg("--version").output().unwrap();
    assert!(String::from_utf8(version.stdout)
        .unwrap()
        .contains("source "));
}
#[test]
#[trace(
    "FR-006-AC-1",
    "FR-006-AC-2",
    "FR-006-AC-5",
    "FR-002-AC-1",
    "FR-002-AC-2"
)]
fn file_routed_software_workflow_accepts_once_and_refuses_replay() {
    let fixture = common::Fixture::new();
    let mut statement = fixture.fields();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    statement.issued_at = now;
    statement.expires_at = Some(now + 300);
    let input = fixture.directory.path().join("statement.json");
    std::fs::write(&input, serde_json::to_vec(&statement).unwrap()).unwrap();
    let request = fixture.directory.path().join("request.json");
    let created = command(fixture.directory.path())
        .args([
            "--json",
            "request",
            "--statement",
            input.to_str().unwrap(),
            "--output",
            request.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(created.status.success(), "request failed");
    let receiver_home = fixture.directory.path().join("receiver");
    let policy_path = fixture.directory.path().join("policy");
    let response = fixture.directory.path().join("response.json");
    let signed = command(&receiver_home)
        .args([
            "--json",
            "sign",
            "--request",
            request.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--batch-fixture",
            "--output",
            response.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(signed.status.success(), "sign failed");
    assert!(signed.stderr.is_empty());
    assert!(!signed.stdout.contains(&27));
    let result = command(fixture.directory.path())
        .args([
            "--json",
            "verify",
            "--response",
            response.to_str().unwrap(),
            "--audience",
            "local",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["accepted"], true);
    assert_eq!(value["trusted_display"], false);
    assert_eq!(value["grade"], "approved");
    assert_eq!(value["policy"]["source"], "built_in");
    let replay = command(fixture.directory.path())
        .args([
            "--json",
            "verify",
            "--response",
            response.to_str().unwrap(),
            "--audience",
            "local",
        ])
        .output()
        .unwrap();
    assert_eq!(replay.status.code(), Some(2));
    assert!(replay.stdout.is_empty());
}

#[test]
#[trace("FR-006-AC-1", "FR-004-AC-2", "FR-005-AC-3")]
fn recovered_enrollment_can_publish_without_creating_another_key() {
    let fixture = common::Fixture::new();
    let mut enrollment = ix_signet::workflow::begin_enrollment(
        &fixture.root,
        &fixture.tool,
        &common::software_plan(),
    )
    .unwrap();
    ix_signet::workflow::run_enrollment(
        &mut enrollment,
        &fixture.tool,
        ix_signet::openssh::PromptMode::BatchFixture,
        None,
    )
    .unwrap();
    let id = enrollment.record().session_id.to_string();
    drop(enrollment);
    let new_policy = fixture.directory.path().join("recovered-policy");
    let output = command(fixture.directory.path())
        .args([
            "--json",
            "enroll",
            "--session",
            &id,
            "--policy",
            new_policy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "publishing a recovered enrollment failed"
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["session_id"], id);
    assert!(new_policy.join("allowed-signers").exists());
    let no_command = command(fixture.directory.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(no_command.status.code(), Some(3));
    assert!(no_command.stdout.is_empty());
    assert!(serde_json::from_slice::<serde_json::Value>(&no_command.stderr).is_ok());
}

#[test]
#[trace("FR-004-AC-11", "FR-006-AC-1")]
fn status_refuses_a_verified_label_without_terminal_evidence() {
    let fixture = common::Fixture::new();
    let session = fixture.request();
    let id = session.record().session_id.to_string();
    let path = session.directory().join("session.json");
    let mut record = session.record().clone();
    record.stage = ix_signet::session::Stage::Verified;
    drop(session);
    ix_signet::session::atomic_write(
        &path,
        &serde_json::to_vec(&record).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    let output = command(fixture.directory.path())
        .args(["--json", "status", "--session", &id])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["kind"], "invalid");
}

/// The command line takes the verifier policy from the flag, then the
/// environment variable's file, then the named config, and a named file that
/// refuses stops verification.
#[test]
#[trace("FR-016-AC-3", "FR-016-AC-10", "FR-006-AC-3")]
fn verify_takes_the_receivers_selected_policy_and_never_falls_back() {
    let fixture = common::Fixture::new();
    let directory = fixture.directory.path();
    // A manual attestation is not single use, so one response verifies often.
    // It is issued now and has no expiry.
    let statement =
        ix_signet::statement::Statement::try_from(ix_signet::statement::StatementFields {
            purpose: ix_signet::statement::Purpose::ManualAttestation {
                criterion: "FR-016-AC-3".into(),
                record_id: "record".into(),
            },
            nonce: None,
            issued_at: 0,
            expires_at: None,
            ..fixture.fields()
        })
        .unwrap();
    let mut session = ix_signet::workflow::begin_request(
        &fixture.root,
        &fixture.tool,
        &fixture.policy,
        statement,
        ix_signet::statement::Profile::FullV2,
    )
    .unwrap();
    ix_signet::workflow::sign(
        &mut session,
        &fixture.tool,
        &fixture.policy,
        ix_signet::openssh::PromptMode::BatchFixture,
        ix_signet::session::OperatorAction::Unknown,
    )
    .unwrap();
    let response = directory.join("response.json");
    std::fs::write(
        &response,
        serde_json::to_vec(&ix_signet::workflow::response(&session).unwrap()).unwrap(),
    )
    .unwrap();
    let rule = r#"{"version":1,"default_rule":{"accepted_key_types":["ed25519"],"minimum_tier":"classical_256","require_post_quantum":false}}"#;
    let good = directory.join("good.json");
    std::fs::write(&good, rule).unwrap();
    let missing = directory.join("missing.json");
    let config = directory.join("config.json");
    std::fs::write(
        &config,
        serde_json::json!({"verifier_policy": good}).to_string(),
    )
    .unwrap();
    let verify = |flag: Option<&Path>, environment: Option<&Path>| {
        let mut cmd = command(directory);
        cmd.env_remove("SIGNET_VERIFIER_POLICY");
        cmd.args(["--json", "--config", config.to_str().unwrap()]);
        if let Some(flag) = flag {
            cmd.args(["--verifier-policy", flag.to_str().unwrap()]);
        }
        if let Some(environment) = environment {
            cmd.env("SIGNET_VERIFIER_POLICY", environment);
        }
        cmd.args([
            "verify",
            "--policy",
            fixture.policy.directory().to_str().unwrap(),
            "--response",
            response.to_str().unwrap(),
            "--audience",
            "local",
        ])
        .output()
        .unwrap()
    };
    for (output, source) in [
        (verify(None, None), "config_file"),
        (verify(None, Some(&good)), "environment"),
        (verify(Some(&good), Some(&missing)), "flag"),
    ] {
        assert!(output.status.success(), "{source}");
        let verdict: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(verdict["policy"]["source"], source);
        assert_eq!(verdict["accepted"], true);
    }
    for output in [
        verify(None, Some(&missing)),
        verify(Some(&missing), Some(&good)),
    ] {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["kind"], "invalid");
    }
}
