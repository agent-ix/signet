// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! `make release-check`: fail when anything test-only is in the dependency tree
//! or release binaries of the Signet package.
#![forbid(unsafe_code)]
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use ix_trace_rs::implements;
use serde_json::Value;
use signet_fido_harness::release_check::{
    forbidden_in, harness_packages_in_closure, CheckCode, CheckError,
};

fn cargo(arguments: &[&str], manifest: &Path) -> Result<Vec<u8>, CheckError> {
    let failed = |message: String| CheckError::new(CheckCode::Cargo, message);
    let output = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(arguments)
        .arg("--manifest-path")
        .arg(manifest)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| failed(format!("cargo could not start: {error}")))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(failed(format!("cargo {} failed", arguments.join(" "))))
    }
}

/// Executables cargo reports for the release build.
fn executables(messages: &[u8]) -> Result<Vec<PathBuf>, CheckError> {
    let mut found = Vec::new();
    for line in messages.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let message: Value = serde_json::from_slice(line).map_err(|error| {
            CheckError::new(
                CheckCode::Metadata,
                format!("unreadable cargo message: {error}"),
            )
        })?;
        if message["reason"] == "compiler-artifact" {
            if let Some(path) = message["executable"].as_str() {
                found.push(PathBuf::from(path));
            }
        }
    }
    Ok(found)
}

#[implements("NFR-002-AC-6")]
fn run() -> Result<(), CheckError> {
    let harness = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = harness
        .parent()
        .ok_or_else(|| CheckError::new(CheckCode::Cargo, "the harness has no parent directory"))?
        .join("Cargo.toml");
    let metadata = cargo(
        &[
            "metadata",
            "--format-version=1",
            "--locked",
            "--all-features",
        ],
        &manifest,
    )?;
    let metadata: Value = serde_json::from_slice(&metadata).map_err(|error| {
        CheckError::new(
            CheckCode::Metadata,
            format!("unreadable cargo metadata: {error}"),
        )
    })?;
    let packages = harness_packages_in_closure(&metadata, "ix-signet", harness)?;
    if !packages.is_empty() {
        return Err(CheckError::new(
            CheckCode::TestOnly,
            format!("ix-signet depends on harness packages: {packages:?}"),
        ));
    }
    let messages = cargo(
        &[
            "build",
            "--release",
            "--locked",
            "--bins",
            "--message-format=json-render-diagnostics",
        ],
        &manifest,
    )?;
    let binaries = executables(&messages)?;
    if binaries.is_empty() {
        return Err(CheckError::new(
            CheckCode::Binary,
            "the release build produced no binary to check",
        ));
    }
    for binary in binaries {
        let bytes = std::fs::read(&binary).map_err(|error| {
            CheckError::new(
                CheckCode::Binary,
                format!("cannot read {}: {error}", binary.display()),
            )
        })?;
        let found = forbidden_in(&bytes);
        if !found.is_empty() {
            return Err(CheckError::new(
                CheckCode::TestOnly,
                format!("{} holds {found:?}", binary.display()),
            ));
        }
        println!("release-check: {} is clean", binary.display());
    }
    println!("release-check: no harness package in the ix-signet tree");
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("release-check: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
