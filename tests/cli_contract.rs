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
    let mut statement = fixture.statement();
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
    let response = fixture.directory.path().join("response.json");
    let signed = command(fixture.directory.path())
        .args([
            "--json",
            "sign",
            "--request",
            request.to_str().unwrap(),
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
