// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
mod common;
#[path = "support/timestamp_issuer.rs"]
mod timestamp_issuer;
use ix_trace_rs::trace;
use serde_json::Value;
use std::{path::Path, process::Command};
fn command(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet"));
    cmd.args(["--home", home.to_str().unwrap()])
        .env("HOME", home)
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
// Keep resolver environment cases isolated from other tests and the user's profile.
#[test]
#[trace("FR-006-AC-3", "FR-007-AC-12")]
fn guided_host_uses_cli_path_precedence_without_creating_state() {
    use ix_signet::settings::{resolve, Overrides};
    const CHILD: &str = "SIGNET_TEST_RESOLVER_PROFILE";
    if let Some(profile) = std::env::var_os(CHILD) {
        let profile = Path::new(&profile);
        let explicit = profile.join("selected.json");
        let from_env = std::env::var_os("SIGNET_KEYGEN").is_some();
        let paths = resolve(Default::default()).unwrap();
        let source = if from_env { "env" } else { "auto" };
        assert_eq!(paths.home, profile.join(source).join("state"));
        assert_eq!(paths.keygen, profile.join(source).join("tool"));
        let named = resolve(Overrides {
            config: Some(&explicit),
            ..Default::default()
        })
        .unwrap();
        let source = if from_env { "env" } else { "named" };
        assert_eq!(named.home, profile.join(source).join("state"));
        assert_eq!(named.keygen, profile.join(source).join("tool"));
        let overrides = Overrides {
            home: Some(Path::new("chosen-home")),
            keygen: Some(Path::new("chosen-tool")),
            config: Some(&explicit),
        };
        let chosen = resolve(overrides).unwrap();
        assert_eq!(chosen.home, Path::new("chosen-home"));
        assert_eq!(chosen.keygen, Path::new("chosen-tool"));
        assert!(resolve(Overrides {
            config: Some(Path::new("missing.json")),
            ..overrides
        })
        .is_err());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path();
    let folder = profile.join(".ix/signet");
    std::fs::create_dir_all(&folder).unwrap();
    for (file, source) in [
        (folder.join("config.json"), "auto"),
        (profile.join("selected.json"), "named"),
    ] {
        let base = profile.join(source);
        let settings = serde_json::json!({"home":base.join("state"),"keygen":base.join("tool"),"verifier_policy":base.join("algorithm.json")});
        std::fs::write(file, settings.to_string()).unwrap();
    }
    for environment in [false, true] {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .current_dir(profile)
            .env(CHILD, profile)
            .env("HOME", profile)
            .env("USERPROFILE", profile)
            .env_remove("SIGNET_HOME")
            .env_remove("SIGNET_KEYGEN")
            .args([
                "--exact",
                "guided_host_uses_cli_path_precedence_without_creating_state",
                "--test-threads=1",
            ]);
        if environment {
            child
                .env("SIGNET_HOME", profile.join("env/state"))
                .env("SIGNET_KEYGEN", profile.join("env/tool"));
        }
        let result = child.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
    assert_eq!(std::fs::read_dir(profile).unwrap().count(), 2);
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

#[test]
#[trace("FR-017-AC-10", "FR-017-AC-11")]
fn detached_timestamp_reports_the_exact_response_without_changing_replay() {
    let fixture = common::Fixture::new();
    let home = fixture.directory.path();
    let statement =
        ix_signet::statement::Statement::try_from(ix_signet::statement::StatementFields {
            issued_at: common::now() - 1,
            expires_at: Some(common::now() + 300),
            ..fixture.fields()
        })
        .unwrap();
    let mut session = fixture.import(statement).unwrap();
    fixture.sign_session(&mut session).unwrap();
    let signed = ix_signet::workflow::response(&session).unwrap();
    let exact_bytes = serde_json::to_vec(&signed).unwrap();
    let response = home.join("signed.json");
    std::fs::write(&response, &exact_bytes).unwrap();
    let issuer = timestamp_issuer::Issuer::new(home, &response);
    let generation = issuer.generation_time();
    let time = generation.to_string();
    // Observe a later second so a retained authority ending at genTime has expired.
    wait_for_receiver_clock(generation.unix_duration().as_secs() + 1);
    let verify = |operation, flags: &[&str], policy: &Path| {
        let mut args = vec![
            "--policy",
            text(policy),
            operation,
            "--response",
            text(&response),
            "--audience",
            "local",
        ];
        args.extend_from_slice(flags);
        answered(home, &args)
    };
    let shared_flags = [
        "--timestamp-response",
        text(&issuer.proof),
        "--timestamp-trusted-root",
        text(&issuer.root),
    ];
    let policy = fixture.policy.directory();
    for partial in [&shared_flags[..2], &shared_flags[2..]] {
        let (code, output, _) = verify("verify", partial, policy);
        assert_ne!(code, 0);
        assert!(output.is_none());
    }
    let root_bytes = std::fs::read(&issuer.root).unwrap();
    std::fs::write(&issuer.root, b"bad trust configuration").unwrap();
    let (code, output, diagnostic) = verify("verify", &shared_flags, policy);
    assert_ne!(code, 0);
    assert!(output.is_none());
    assert_eq!(named(&diagnostic), pair("invalid", "policy"));
    assert!(!home.join("replay").exists());
    std::fs::write(&issuer.root, &root_bytes).unwrap();
    let (code, verdict, diagnostic) = verify("verify", &shared_flags, policy);
    assert_eq!((code, diagnostic), (0, None));
    let verdict = verdict.unwrap();
    assert_eq!(verdict["trusted_at"], time);
    assert_eq!(verdict["accepted"], true);
    assert_eq!(verdict["trusted_at_source"], "rfc3161");
    assert_eq!(
        verdict["timestamp_trusted_root_sha256"],
        ix_signet::statement::digest(&root_bytes)
    );
    assert_eq!(
        verdict["timestamp_response_sha256"],
        ix_signet::statement::digest(&issuer.proof_bytes)
    );
    let replay = verify("verify", &shared_flags, policy);
    assert_ne!(replay.0, 0);
    let again = || {
        let (code, verdict, diagnostic) = verify("reevaluate", &shared_flags, policy);
        assert_eq!((code, diagnostic), (0, None));
        let verdict = verdict.unwrap();
        assert_eq!(verdict["grade"], "approved");
        assert_eq!(verdict["accepted"], false);
        verdict
    };
    assert_eq!(again()["trusted_at"], time);
    let mut archived: Value = serde_json::from_slice(&root_bytes).unwrap();
    archived["timestampAuthorities"][0]["validFor"] = serde_json::json!({"start":time, "end":time});
    std::fs::write(&issuer.root, archived.to_string()).unwrap();
    assert_eq!(
        again()["trusted_at"],
        time,
        "retained authority now expired"
    );
    std::fs::write(&issuer.root, &root_bytes).unwrap();
    std::fs::write(&response, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
    assert_eq!(again()["trusted_at_missing"], "rfc3161_unverified");
    std::fs::write(&response, &exact_bytes).unwrap();
    issuer.write_bare_token();
    assert_eq!(again()["trusted_at_missing"], "rfc3161_unverified");
    std::fs::remove_file(&issuer.proof).unwrap();
    assert_eq!(again()["trusted_at_missing"], "rfc3161_missing");
    let different_artifact = home.join("different-artifact.txt");
    std::fs::write(&different_artifact, b"a separate timestamp subject").unwrap();
    issuer.issue(&different_artifact);
    assert_eq!(again()["trusted_at_missing"], "rfc3161_unverified");
    std::fs::write(&issuer.proof, &issuer.proof_bytes).unwrap();
    let other_issuer = tempfile::tempdir().unwrap();
    let independent = timestamp_issuer::Issuer::new(other_issuer.path(), &response);
    assert_ne!(std::fs::read(&independent.root).unwrap(), root_bytes);
    std::fs::copy(&independent.root, &issuer.root).unwrap();
    assert_eq!(again()["trusted_at_missing"], "rfc3161_unverified");
    let mut expired: Value = serde_json::from_slice(&root_bytes).unwrap();
    expired["timestampAuthorities"][0]["validFor"] = serde_json::json!({
        "start":"1970-01-01T00:00:00Z", "end":"1970-01-01T00:00:00Z"
    });
    std::fs::write(&issuer.root, expired.to_string()).unwrap();
    assert_eq!(again()["trusted_at_missing"], "rfc3161_unverified");
    let other = common::Fixture::new();
    let (code, refusal, _) = verify("reevaluate", &shared_flags, other.policy.directory());
    assert_ne!(code, 0);
    let refusal = refusal.unwrap();
    assert!(refusal.get("trusted_at").is_none() && refusal.get("trusted_at_missing").is_none());
}

#[test]
#[trace("FR-017-AC-11", "FR-002-AC-1")]
fn a_verified_timestamp_cannot_reopen_the_receiver_window() {
    use ix_signet::statement::{Statement, StatementFields};
    let fixture = common::Fixture::new();
    let home = fixture.directory.path();
    let now = common::now();
    let issued_at = now - 60;
    let expires_at = now + 5;
    let statement = Statement::try_from(StatementFields {
        issued_at,
        expires_at: Some(expires_at),
        ..fixture.fields()
    })
    .unwrap();
    let mut session = fixture.import(statement).unwrap();
    fixture.sign_session(&mut session).unwrap();
    let signed = ix_signet::workflow::response(&session).unwrap();
    let response = home.join("expired.json");
    std::fs::write(&response, serde_json::to_vec(&signed).unwrap()).unwrap();
    let issuer = timestamp_issuer::Issuer::new(home, &response);
    let generation = issuer.generation_time();
    let generation_second = generation.unix_duration().as_secs();
    assert!(
        issued_at < generation_second && generation_second < expires_at,
        "fixture genTime {generation} must be inside the original request window"
    );
    wait_for_receiver_clock(expires_at);
    let check =
        |operation| timestamp_answer(&fixture, operation, &response, &issuer.proof, &issuer.root);

    let (code, verdict, diagnostic) = check("reevaluate");
    assert_eq!((code, diagnostic), (0, None));
    let verdict = verdict.unwrap();
    assert_eq!(verdict["grade"], "approved");
    assert_eq!(verdict["window_open"], false);
    assert_eq!(verdict["trusted_at"], generation.to_string());
    let (code, verdict, diagnostic) = check("verify");
    assert_ne!(code, 0);
    assert!(verdict.is_none());
    assert_eq!(named(&diagnostic), pair("policy", "request"));
    assert!(!home.join("replay/nonces.json").exists());
}

fn wait_for_receiver_clock(second: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while common::now() < second {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture clock did not reach {second}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
#[trace("FR-017-AC-12")]
fn timestamp_bounds_distinguish_policy_refusal_from_unverified_evidence() {
    let fixture = common::Fixture::new();
    let home = fixture.directory.path();
    let response = home.join("signed.json");
    let signed = ix_signet::workflow::response(&fixture.signed()).unwrap();
    std::fs::write(&response, serde_json::to_vec(&signed).unwrap()).unwrap();
    let issuer = timestamp_issuer::Issuer::new(home, &response);
    let check = |proof: &Path, root: &Path| {
        timestamp_answer(&fixture, "reevaluate", &response, proof, root)
    };
    let mut trust: Value = serde_json::from_slice(&std::fs::read(&issuer.root).unwrap()).unwrap();
    let authority = trust["timestampAuthorities"][0].clone();
    trust["timestampAuthorities"] = Value::Array(vec![authority.clone(); 32]);
    let mut at_limit = serde_json::to_vec(&trust).unwrap();
    assert!(at_limit.len() < 1024 * 1024);
    at_limit.resize(1024 * 1024, b' ');
    std::fs::write(&issuer.root, &at_limit).unwrap();
    let proof_at_limit = issuer.proof_of_size(64 * 1024);
    std::fs::write(&issuer.proof, &proof_at_limit).unwrap();
    let (code, verdict, diagnostic) = check(&issuer.proof, &issuer.root);
    assert_eq!((code, diagnostic), (0, None));
    let verdict = verdict.unwrap();
    assert_eq!(verdict["grade"], "approved");
    assert_eq!(verdict["trusted_at_source"], "rfc3161");
    assert_eq!(
        verdict["timestamp_response_sha256"],
        ix_signet::statement::digest(&proof_at_limit)
    );

    std::fs::write(&issuer.proof, issuer.proof_of_size(64 * 1024 + 1)).unwrap();
    for proof in [issuer.proof.as_path(), home] {
        let (code, verdict, diagnostic) = check(proof, &issuer.root);
        assert_eq!((code, diagnostic), (0, None));
        let verdict = verdict.unwrap();
        assert_eq!(verdict["grade"], "approved");
        assert_eq!(verdict["trusted_at_missing"], "rfc3161_unverified");
    }

    std::fs::write(&issuer.proof, &proof_at_limit).unwrap();
    at_limit.push(b' ');
    trust["timestampAuthorities"]
        .as_array_mut()
        .unwrap()
        .push(authority);
    let too_many = serde_json::to_vec(&trust).unwrap();
    assert!(too_many.len() < 1024 * 1024);
    for (bytes, path) in [
        (at_limit, issuer.root.as_path()),
        (too_many, issuer.root.as_path()),
        (Vec::new(), home),
    ] {
        std::fs::write(&issuer.root, bytes).unwrap();
        let (code, verdict, diagnostic) = check(&issuer.proof, path);
        assert_ne!(code, 0);
        assert!(verdict.is_none());
        assert_eq!(named(&diagnostic), pair("invalid", "policy"));
        assert_eq!(
            diagnostic.unwrap()["message"],
            "timestamp trust root must be bounded Sigstore trusted-root JSON with valid TSA \
             certificates"
        );
    }
}

fn timestamp_answer(
    fixture: &common::Fixture,
    operation: &str,
    response: &Path,
    proof: &Path,
    trust: &Path,
) -> (i32, Option<Value>, Option<Value>) {
    answered(
        fixture.directory.path(),
        &[
            "--policy",
            text(fixture.policy.directory()),
            operation,
            "--response",
            text(response),
            "--audience",
            "local",
            "--timestamp-response",
            text(proof),
            "--timestamp-trusted-root",
            text(trust),
        ],
    )
}

/// Run the command in JSON mode and return its exit status, stdout document and
/// stderr diagnostic.
fn answered(home: &Path, arguments: &[&str]) -> (i32, Option<Value>, Option<Value>) {
    let output = command(home)
        .env_remove("SIGNET_VERIFIER_POLICY")
        .arg("--json")
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let document =
        |bytes: &[u8]| (!bytes.is_empty()).then(|| serde_json::from_slice::<Value>(bytes).unwrap());
    (
        output.status.code().unwrap(),
        document(&output.stdout),
        document(&output.stderr),
    )
}
fn named(diagnostic: &Option<Value>) -> (String, String) {
    let diagnostic = diagnostic.as_ref().unwrap();
    assert_eq!(diagnostic["kind"], diagnostic["code"]);
    assert!(!diagnostic["message"].as_str().unwrap().is_empty());
    (
        diagnostic["code"].as_str().unwrap().into(),
        diagnostic["layer"].as_str().unwrap().into(),
    )
}
fn pair(code: &str, layer: &str) -> (String, String) {
    (code.into(), layer.into())
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// PM-105, PM-106 and PM-203: the Response of a verified session is written
/// again without signing; no other session yields one.
#[test]
#[trace("FR-006-AC-8", "FR-006-AC-9", "FR-008-AC-2", "FR-006-AC-1")]
fn a_verified_response_is_written_again_without_signing() {
    let fixture = common::Fixture::new();
    let home = fixture.directory.path();
    let unsigned = fixture.request();
    let pending = unsigned.record().session_id.to_string();
    drop(unsigned);
    let output = home.join("response.json");
    let (code, stdout, diagnostic) = answered(
        home,
        &["response", "--session", &pending, "--output", text(&output)],
    );
    assert_eq!((code, stdout), (2, None));
    assert_eq!(named(&diagnostic), pair("interrupted", "session"));
    assert!(!output.exists());

    let signed = fixture.signed();
    let id = signed.record().session_id.to_string();
    let saved = std::fs::read(signed.directory().join("session.json")).unwrap();
    let directory = signed.directory().to_owned();
    drop(signed);
    let write = ["response", "--session", &id, "--output", text(&output)];
    let (code, stdout, diagnostic) = answered(home, &write);
    assert_eq!((code, diagnostic), (0, None));
    let written: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(Some(&written), stdout.as_ref());
    assert_eq!(
        std::fs::read(directory.join("session.json")).unwrap(),
        saved
    );
    // A file is never replaced.
    let (code, stdout, diagnostic) = answered(home, &write);
    assert_eq!((code, stdout), (3, None));
    assert_eq!(named(&diagnostic), pair("invalid", "output"));
}

/// PM-161: a malformed flag, config or environment has no effect.
#[test]
#[trace("FR-006-AC-3", "FR-006-AC-10", "FR-006-AC-11")]
fn malformed_flags_config_and_environment_have_no_effect() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().join("home");
    let config = directory.path().join("config.json");
    std::fs::write(&config, r#"{"policy":"/elsewhere"}"#).unwrap();
    let output = directory.path().join("public.json");
    let enroll = ["enroll", "--principal", "operator"];
    for arguments in [
        vec!["--unknown", "setup"],
        vec!["enroll", "--principal", "operator", "--mode", "hardware"],
        vec!["enroll", "--principal", "operator", "--key-type", "ed448"],
        // The receiver states the expected class and mode itself.
        vec![
            "trust",
            "import",
            "--file",
            "f",
            "--fingerprint",
            "x",
            "--mode",
            "software",
        ],
        vec!["sign"],
        vec!["response", "--session", "not-a-uuid", "--output", "o"],
        // No config key selects a policy directory.
        vec![
            "--config",
            text(&config),
            "trust",
            "export",
            "--output",
            "o",
        ],
    ] {
        let (code, stdout, diagnostic) = answered(&home, &arguments);
        assert_eq!((code, stdout), (3, None), "{arguments:?}");
        assert_eq!(
            named(&diagnostic),
            pair("invalid", "request"),
            "{arguments:?}"
        );
    }
    // Human diagnostics lead with the code and layer too.
    let human = command(&home).arg("--unknown").output().unwrap();
    assert!(String::from_utf8(human.stderr)
        .unwrap()
        .starts_with("invalid/request: "));
    // A key type the mode does not admit is refused before any session.
    let refused = command(&home)
        .args(enroll)
        .args(["--key-type", "ed25519-sk"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    assert!(String::from_utf8(refused.stderr)
        .unwrap()
        .contains("invalid/request: "));
    // The environment names no policy directory either.
    let (code, _, diagnostic) = {
        let output_path = text(&output).to_owned();
        let output = command(&home)
            .env("SIGNET_POLICY", directory.path())
            .args(["--json", "trust", "export", "--output", &output_path])
            .output()
            .unwrap();
        (
            output.status.code(),
            output.stdout,
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
        )
    };
    assert_eq!(code, Some(2));
    assert!(diagnostic["message"].as_str().unwrap().contains("absent"));
    assert!(!home.exists() && !output.exists());
}

/// The hand-over and both verifications through the command line: previewing
/// writes nothing, a shortfall keeps its payload and names its refusal.
#[test]
#[trace(
    "FR-006-AC-1",
    "FR-006-AC-10",
    "FR-006-AC-11",
    "FR-014-AC-1",
    "FR-014-AC-5",
    "FR-017-AC-6"
)]
fn trust_commands_and_reevaluation_report_payload_and_refusal() {
    let fixture = common::Fixture::new();
    let directory = fixture.directory.path();
    let home = directory.join("receiver-home");
    let signer = fixture.policy.directory();
    let public = directory.join("public.json");
    let (code, stdout, _) = answered(
        &home,
        &[
            "trust",
            "export",
            "--policy",
            text(signer),
            "--output",
            text(&public),
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(stdout.unwrap()["principal"], "operator");

    let verifier = directory.join("verifier");
    let import = [
        "--policy",
        text(&verifier),
        "trust",
        "import",
        "--file",
        text(&public),
        "--fingerprint",
        fixture.fingerprint(),
        "--mode",
        "software",
        "--class",
        "software",
    ];
    let (code, preview, _) = answered(&home, &import);
    assert_eq!(code, 0);
    let preview = preview.unwrap();
    assert_eq!(preview["imported"], false);
    assert_eq!(preview["keys"][0]["declared_class"], "software");
    assert_eq!(preview["keys"][0]["tier"], "classical_256");
    assert!(preview["keys"][0]["promise"].is_string());
    assert!(!verifier.exists());
    let digest = preview["digest"].as_str().unwrap();
    let confirmed: Vec<&str> = import
        .iter()
        .copied()
        .chain(["--confirm", digest])
        .collect();
    // The file is exchanged after the preview for one that passes every other
    // check, then put back.
    let original = std::fs::read_to_string(&public).unwrap();
    std::fs::write(&public, original.replace("operator", "intruder")).unwrap();
    let (code, written, diagnostic) = answered(&home, &confirmed);
    assert_ne!(code, 0);
    assert_eq!(written, None);
    assert_eq!(named(&diagnostic), pair("identity", "identity"));
    assert!(!verifier.exists());
    std::fs::write(&public, original).unwrap();
    let (code, written, _) = answered(&home, &confirmed);
    assert_eq!(code, 0);
    assert_eq!(written.unwrap()["imported"], true);

    let signed = fixture
        .import(
            ix_signet::statement::Statement::try_from(ix_signet::statement::StatementFields {
                purpose: ix_signet::statement::Purpose::ManualAttestation {
                    criterion: "FR-006-AC-10".into(),
                    record_id: "record".into(),
                },
                nonce: None,
                issued_at: 0,
                expires_at: None,
                ..fixture.fields()
            })
            .unwrap(),
        )
        .and_then(|mut session| {
            fixture.sign_session(&mut session)?;
            ix_signet::workflow::response(&session)
        })
        .unwrap();
    let response = directory.join("response.json");
    std::fs::write(&response, serde_json::to_vec(&signed).unwrap()).unwrap();
    let reevaluate = |policy: &Path| {
        answered(
            &home,
            &[
                "--policy",
                text(policy),
                "reevaluate",
                "--response",
                text(&response),
                "--audience",
                "local",
            ],
        )
    };
    let (code, verdict, diagnostic) = reevaluate(&verifier);
    assert_eq!((code, diagnostic), (0, None));
    let verdict = verdict.unwrap();
    assert_eq!(verdict["grade"], "approved");
    assert_eq!(verdict["accepted"], false);
    assert!(!home.join("replay").exists());

    // A receiver that trusts somebody else.
    let other = common::Fixture::new();
    let (code, verdict, diagnostic) = reevaluate(other.policy.directory());
    assert_eq!(code, 1);
    assert_eq!(verdict.unwrap()["grade"], "untrusted");
    assert_eq!(named(&diagnostic), pair("identity", "policy"));
}

#[test]
#[trace("FR-006-AC-3", "FR-007-AC-12")]
fn automatic_ix_settings_respect_overrides_and_reject_bad_paths() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let folder = home.join(".ix/signet");
    let settings = folder.join("config.json");
    let run = |args: &[&str], keygen: Option<&str>| {
        let mut child = command(home);
        if let Some(value) = keygen {
            child.env("SIGNET_KEYGEN", value);
        }
        child.args(args).args(["--json", "setup"]).output().unwrap()
    };
    assert!(run(&[], None).status.success());
    assert!(!folder.exists());
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(&settings, r#"{"keygen":"/does/not/exist"}"#).unwrap();
    assert_eq!(run(&[], None).status.code(), Some(2));
    assert!(run(&[], Some("/usr/bin/ssh-keygen")).status.success());
    assert!(run(&["--keygen", "/usr/bin/ssh-keygen"], Some("/missing"))
        .status
        .success());
    let explicit = home.join("selected.json");
    std::fs::write(&explicit, "{}").unwrap();
    for bad in [
        "{",
        r#"{"keygen":"./ssh-keygen"}"#,
        r#"{"policy":"/unknown"}"#,
    ] {
        std::fs::write(&settings, bad).unwrap();
        let output = run(&[], None);
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert!(run(&["--config", text(&explicit)], None).status.success());
    }
}
