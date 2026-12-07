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
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.contains(&27));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["kind"], "terminal");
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
/// PM-023 and PM-065: without a local terminal nothing is created, claimed or
/// signed.
#[test]
#[trace("FR-005-AC-13", "FR-004-AC-16", "NFR-001-AC-2", "FR-006-AC-2")]
fn without_a_terminal_nothing_is_enrolled_or_signed() {
    let fixture = common::Fixture::new();
    let home = fixture.directory.path().join("home");
    let refused = |arguments: &[&str]| {
        let output = command(&home)
            .arg("--json")
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["kind"], "terminal", "{arguments:?}");
    };
    refused(&["enroll", "--principal", "operator", "--mode", "software"]);
    assert!(!home.join("sessions").exists());
    assert!(!home.join("policy").exists());

    let request =
        ix_signet::statement::Request::new(fixture.live(), ix_signet::statement::Profile::FullV2)
            .unwrap();
    let path = fixture.directory.path().join("request.json");
    std::fs::write(&path, serde_json::to_vec(&request).unwrap()).unwrap();
    let policy = fixture.policy.directory().to_str().unwrap();
    refused(&[
        "sign",
        "--request",
        path.to_str().unwrap(),
        "--policy",
        policy,
    ]);
    assert!(!home.join("sessions").exists());
    let session = fixture.request();
    let id = session.record().session_id.to_string();
    let saved = std::fs::read(session.directory().join("session.json")).unwrap();
    let directory = session.directory().to_owned();
    drop(session);
    refused(&["sign", "--session", &id, "--policy", policy]);
    assert_eq!(
        std::fs::read(directory.join("session.json")).unwrap(),
        saved
    );

    let no_command = command(&home).arg("--json").output().unwrap();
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
    let mut record = serde_json::to_value(session.record()).unwrap();
    record["work"]["sign"]["stage"] = "verified".into();
    drop(session);
    ix_signet::session::atomic_write(
        &path,
        &serde_json::to_vec(&record).unwrap(),
        ix_signet::ErrorLayer::Session,
    )
    .unwrap();
    // The fixture keeps its sessions beside the command's home.
    let output = command(fixture.directory.path())
        .args(["--json", "status", "--session", &id])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(diagnostic["kind"], "artifact");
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
    let mut session = fixture.import(statement).unwrap();
    fixture.sign_session(&mut session).unwrap();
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
