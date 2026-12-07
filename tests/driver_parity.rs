// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The command line and the terminal view are two drivers of one core: the same
//! bad input gets the same code and failing layer from both.
#![cfg(unix)]
mod common;
#[path = "common/view.rs"]
mod view;

use std::path::Path;
use std::process::{Command, Stdio};

use common::Fixture;
use ix_trace_rs::trace;
use view::{snapshot, ViewDriver, ENTER, ESCAPE};

/// The `code/layer` the command line reports in JSON mode.
fn command_line(home: &Path, arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .arg("--home")
        .arg(home)
        .arg("--json")
        .args(arguments)
        .env_remove("SIGNET_HOME")
        .env_remove("SIGNET_KEYGEN")
        .env_remove("SIGNET_VERIFIER_POLICY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{arguments:?}");
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    format!(
        "{}/{}",
        diagnostic["code"].as_str().unwrap(),
        diagnostic["layer"].as_str().unwrap()
    )
}
/// Drive the view through `steps` and require the same pair on its screen.
fn in_view(home: &Path, policy: &str, steps: &[(&str, &str)], expected: &str) {
    let mut view = ViewDriver::launch(env!("CARGO_BIN_EXE_signet"), home, &["--policy", policy]);
    for &(marker, keys) in steps {
        view.step(marker, keys);
    }
    let screen = view.see("Operation error");
    assert!(screen.contains(&format!("{expected}: ")), "{screen}");
    view.send(ESCAPE);
    assert!(view.ended());
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
/// Down `n` rows from the selected one, then Enter.
fn down(n: usize) -> String {
    format!("{}{ENTER}", "j".repeat(n))
}

/// PM-160.
#[test]
#[trace("FR-012-AC-2", "FR-006-AC-10", "FR-007-AC-10")]
fn the_same_bad_input_gives_the_same_code_and_layer() {
    let fixture = Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(directory.path()).unwrap();
    let home = base.join("home");
    ix_signet::session::private_dir(&home, ix_signet::ErrorLayer::Policy).unwrap();
    let signer = text(fixture.policy.directory()).to_owned();
    let absent = base.join("absent-policy");
    let public = base.join("public.json");
    ix_signet::workflow::export_trust(&fixture.policy, &public).unwrap();
    let garbage = base.join("garbage.json");
    std::fs::write(&garbage, b"{}").unwrap();
    let before = snapshot(&base);
    // The menu is entered from the entry the overview selects: Create request
    // for a signer policy (index 2), Enroll without one (index 1).
    let trust_from_signer = down(5);
    let trust_from_absent = down(6);
    let verify_from_signer = down(2);

    // Trust export without a signer policy.
    let pair = command_line(
        &home,
        &[
            "--policy",
            text(&absent),
            "trust",
            "export",
            "--output",
            text(&base.join("never")),
        ],
    );
    assert_eq!(pair, "policy/policy");
    in_view(
        &home,
        text(&absent),
        &[
            ("Not configured", &trust_from_absent),
            ("Hand a public enrollment over", ENTER),
        ],
        &pair,
    );

    // An output path that already exists.
    let pair = command_line(
        &home,
        &[
            "--policy",
            &signer,
            "trust",
            "export",
            "--output",
            text(&garbage),
        ],
    );
    assert_eq!(pair, "invalid/output");
    let existing = format!("{}{ENTER}", text(&garbage));
    in_view(
        &home,
        &signer,
        &[
            ("Configured as", &trust_from_signer),
            ("Hand a public enrollment over", ENTER),
            ("Fresh public enrollment output path", &existing),
        ],
        &pair,
    );

    // A response file that is not a Response.
    let pair = command_line(
        &home,
        &[
            "--policy",
            &signer,
            "verify",
            "--response",
            text(&garbage),
            "--audience",
            "local",
        ],
    );
    assert_eq!(pair, "invalid/request");
    in_view(
        &home,
        &signer,
        &[
            ("Configured as", &verify_from_signer),
            ("Public response JSON file path", &existing),
            ("Independently expected audience", ENTER),
            ("How should it be verified?", ENTER),
        ],
        &pair,
    );

    // Another fingerprint than the file's.
    let other = format!("SHA256:{}", "A".repeat(43));
    let previewed = ix_signet::statement::digest(&std::fs::read(&public).unwrap());
    let pair = command_line(
        &home,
        &[
            "--policy",
            text(&absent),
            "trust",
            "import",
            "--file",
            text(&public),
            "--fingerprint",
            &other,
            "--mode",
            "software",
            "--class",
            "software",
            "--confirm",
            &previewed,
        ],
    );
    assert_eq!(pair, "identity/identity");
    let file = format!("{}{ENTER}", text(&public));
    let wrong = format!("{other}{ENTER}");
    in_view(
        &home,
        text(&absent),
        &[
            ("Not configured", &trust_from_absent),
            ("Hand a public enrollment over", &down(1)),
            ("Public enrollment file path", &file),
            ("Expected primary fingerprint", &wrong),
            ("Expected signer mode", ENTER),
            ("Expected declared class", ENTER),
            ("Is a companion key expected?", ENTER),
        ],
        &pair,
    );
    assert_eq!(snapshot(&base), before, "a refusal changed something");
}
