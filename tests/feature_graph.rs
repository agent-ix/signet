// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Resolve a separate host consumer so provider dev-dependencies cannot inflate its closure.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use ix_trace_rs::trace;
use serde_json::Value;

fn compiler_host() -> String {
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .arg("-vV")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "compiler host query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let version = String::from_utf8(output.stdout).unwrap();
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("compiler host triple missing")
        .to_owned()
}
fn consumer_metadata(selection: &str) -> Value {
    let directory = tempfile::tempdir().unwrap();
    let host = compiler_host();
    let provider = serde_json::to_string(env!("CARGO_MANIFEST_DIR")).unwrap();
    let features = match selection {
        "observation" => "default-features = false",
        "policy" => "default-features = false\nfeatures = [\"policy\"]",
        "runtime" => "default-features = false\nfeatures = [\"runtime\"]",
        "default" => "default-features = true",
        _ => panic!("unknown test feature selection"),
    };
    let manifest=format!("[package]\nname = \"signet-feature-consumer\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n[lib]\npath = \"consumer.rs\"\n[dependencies.ix-signet]\npath = {provider}\n{features}\n");
    std::fs::write(directory.path().join("Cargo.toml"), manifest).unwrap();
    // Keep this offline fixture on the checkout's dependency versions. Cargo
    // resolves the consumer's own feature graph from its separate manifest.
    std::fs::write(
        directory.path().join("Cargo.lock"),
        include_bytes!("../Cargo.lock"),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("consumer.rs"),
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n// Copyright (C) 2026 Agent-IX\n// Metadata-only consumer fixture.\n",
    )
    .unwrap();
    let output = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args([
            "metadata",
            "--format-version=1",
            "--offline",
            "--filter-platform",
            &host,
            "--manifest-path",
        ])
        .arg(directory.path().join("Cargo.toml"))
        .current_dir(directory.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "consumer metadata failed for {selection}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn provider(metadata: &Value) -> &Value {
    metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| {
            p["name"] == "ix-signet"
                && Path::new(p["manifest_path"].as_str().unwrap())
                    == Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")
        })
        .unwrap()
}
fn normal_build_closure(metadata: &Value) -> BTreeSet<String> {
    let nodes: BTreeMap<_, _> = metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| (node["id"].as_str().unwrap(), node))
        .collect();
    let names: BTreeMap<_, _> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["id"].as_str().unwrap(), p["name"].as_str().unwrap()))
        .collect();
    let mut pending = vec![provider(metadata)["id"].as_str().unwrap()];
    let mut visited = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        for dependency in nodes[id]["deps"].as_array().unwrap() {
            if dependency["dep_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|kind| kind["kind"].as_str() != Some("dev"))
            {
                pending.push(dependency["pkg"].as_str().unwrap());
            }
        }
    }
    visited.into_iter().map(|id| names[id].to_owned()).collect()
}

#[test]
#[trace("FR-010-AC-1", "FR-010-AC-5")]
fn observation_consumer_excludes_runtime_and_cli_from_normal_and_build_closure() {
    let metadata = consumer_metadata("observation");
    let names = normal_build_closure(&metadata);
    for required in ["ix-signet", "serde", "ix-trace-rs"] {
        assert!(
            names.contains(required),
            "missing pure model dependency {required}"
        );
    }
    for forbidden in [
        "clap",
        "tempfile",
        "ratatui",
        "crossterm",
        "ix-cli-kit",
        "signal-hook",
        "uuid",
        "serde_json",
        "serde_json_canonicalizer",
        "sha2",
        "thiserror",
    ] {
        assert!(
            !names.contains(forbidden),
            "observation consumer includes {forbidden}: {names:?}"
        );
    }
}

#[test]
#[trace("FR-010-AC-6")]
fn policy_consumer_adds_only_the_json_canonicalization_and_hash_libraries() {
    let names = normal_build_closure(&consumer_metadata("policy"));
    for required in ["serde_json", "serde_json_canonicalizer", "sha2"] {
        assert!(
            names.contains(required),
            "missing policy dependency {required}"
        );
    }
    for forbidden in [
        "clap",
        "tempfile",
        "ratatui",
        "crossterm",
        "ix-cli-kit",
        "signal-hook",
        "uuid",
        "thiserror",
    ] {
        assert!(
            !names.contains(forbidden),
            "policy consumer includes {forbidden}: {names:?}"
        );
    }
}

#[test]
#[trace("FR-010-AC-2")]
fn runtime_consumer_has_runtime_dependencies_without_cli_dependencies() {
    let metadata = consumer_metadata("runtime");
    let names = normal_build_closure(&metadata);
    for required in [
        "tempfile",
        "serde_json",
        "serde_json_canonicalizer",
        "sha2",
        "thiserror",
        "uuid",
    ] {
        assert!(
            names.contains(required),
            "missing runtime dependency {required}"
        );
    }
    for forbidden in ["clap", "ratatui", "crossterm", "ix-cli-kit", "signal-hook"] {
        assert!(
            !names.contains(forbidden),
            "runtime consumer includes CLI dependency {forbidden}"
        );
    }
}

#[test]
#[trace("FR-010-AC-3")]
fn default_consumer_enables_product_and_provenance_while_binary_requires_cli() {
    let metadata = consumer_metadata("default");
    let names = normal_build_closure(&metadata);
    for required in [
        "clap",
        "tempfile",
        "ratatui",
        "crossterm",
        "ix-cli-kit",
        "signal-hook",
    ] {
        assert!(
            names.contains(required),
            "default product missing {required}"
        );
    }
    let provider = provider(&metadata);
    let binary = provider["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "signet")
        .unwrap();
    assert_eq!(binary["required-features"], serde_json::json!(["cli"]));
    let kit_id = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "ix-cli-kit")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let node = metadata["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == provider["id"])
        .unwrap();
    assert!(
        node["deps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["pkg"].as_str() == Some(kit_id)
                && d["dep_kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|k| k["kind"] == "build")),
        "default provenance kit build dependency absent"
    );
}
