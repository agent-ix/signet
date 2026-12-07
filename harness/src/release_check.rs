// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What a Signet release must not hold: a harness package in its normal or
//! build dependency tree, or a harness name or image path in a binary.
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use ix_trace_rs::implements;
use serde_json::Value;

/// Why the release check did not pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckCode {
    /// Cargo could not run, or failed.
    Cargo,
    /// Cargo's answer does not have the expected shape.
    Metadata,
    /// There is no binary to check, or one cannot be read.
    Binary,
    /// Something test-only is in the release.
    TestOnly,
}

/// A failed check.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct CheckError {
    /// Stable condition.
    pub code: CheckCode,
    /// What was found.
    pub message: String,
}

impl CheckError {
    /// Describe one failure.
    pub fn new(code: CheckCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn shape(message: impl Into<String>) -> CheckError {
    CheckError::new(CheckCode::Metadata, message)
}

/// Names and paths that exist only in the harness.
pub const FORBIDDEN_IN_BINARY: [&str; 4] = [
    env!("CARGO_PKG_NAME"),
    "signet_fido_harness",
    "/opt/signet-harness",
    "SIGNET_FIDO_",
];

/// The forbidden strings a binary holds.
#[implements("NFR-002-AC-6")]
pub fn forbidden_in(binary: &[u8]) -> Vec<&'static str> {
    FORBIDDEN_IN_BINARY
        .into_iter()
        .filter(|needle| {
            binary
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        })
        .collect()
}

/// Harness packages in the normal and build closure of `package`, from
/// `cargo metadata` output. A package is a harness package by name or because
/// its manifest lies under `harness`. Metadata of another shape is an error,
/// never an empty answer.
#[implements("NFR-002-AC-6")]
pub fn harness_packages_in_closure(
    metadata: &Value,
    package: &str,
    harness: &Path,
) -> Result<Vec<String>, CheckError> {
    let list = |value: &'_ Value, name: &str| {
        value
            .as_array()
            .cloned()
            .ok_or_else(|| shape(format!("cargo metadata has no {name} list")))
    };
    let text = |value: &Value| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| shape("cargo metadata field is not text"))
    };
    let mut packages = BTreeMap::new();
    for entry in list(&metadata["packages"], "package")? {
        packages.insert(
            text(&entry["id"])?,
            (text(&entry["name"])?, text(&entry["manifest_path"])?),
        );
    }
    let mut dependencies = BTreeMap::new();
    for node in list(&metadata["resolve"]["nodes"], "resolve node")? {
        let mut shipped = Vec::new();
        for dependency in list(&node["deps"], "dependency")? {
            let kinds = list(&dependency["dep_kinds"], "dependency kind")?;
            if kinds
                .iter()
                .any(|kind| kind["kind"].as_str() != Some("dev"))
            {
                shipped.push(text(&dependency["pkg"])?);
            }
        }
        dependencies.insert(text(&node["id"])?, shipped);
    }
    let root = packages
        .iter()
        .find(|(_, (name, _))| name == package)
        .map(|(id, _)| id.clone())
        .ok_or_else(|| shape(format!("package {package} is not in the metadata")))?;
    let mut pending = vec![root];
    let mut visited = BTreeSet::new();
    let mut found = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let (name, manifest) = packages
            .get(&id)
            .ok_or_else(|| shape(format!("no package for {id}")))?;
        if name == env!("CARGO_PKG_NAME") || Path::new(manifest).starts_with(harness) {
            found.insert(name.clone());
        }
        pending.extend(
            dependencies
                .get(&id)
                .ok_or_else(|| shape(format!("no resolve node for {id}")))?
                .iter()
                .cloned(),
        );
    }
    Ok(found.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ix_trace_rs::trace;
    use serde_json::{json, Value};

    use super::{forbidden_in, harness_packages_in_closure, CheckCode};

    fn metadata(kind: Value, name: &str, manifest: &str) -> Value {
        json!({
            "packages": [
                {"id": "s", "name": "ix-signet", "manifest_path": "/src/Cargo.toml"},
                {"id": "m", "name": "middle", "manifest_path": "/registry/middle/Cargo.toml"},
                {"id": "h", "name": name, "manifest_path": manifest},
            ],
            "resolve": {"nodes": [
                {"id": "s", "deps": [{"pkg": "m", "dep_kinds": [{"kind": null}]}]},
                {"id": "m", "deps": [{"pkg": "h", "dep_kinds": [{"kind": kind}]}]},
                {"id": "h", "deps": []},
            ]},
        })
    }

    #[test]
    #[trace("NFR-002-AC-6")]
    fn a_harness_package_reached_by_a_normal_or_build_edge_is_found() {
        let find = |value: &Value| {
            harness_packages_in_closure(value, "ix-signet", Path::new("/src/harness")).unwrap()
        };
        for kind in [Value::Null, json!("build")] {
            let by_name = metadata(kind.clone(), "signet-fido-harness", "/elsewhere/Cargo.toml");
            assert_eq!(find(&by_name), ["signet-fido-harness"]);
            let by_path = metadata(kind, "renamed", "/src/harness/extra/Cargo.toml");
            assert_eq!(find(&by_path), ["renamed"]);
        }
        let dev_only = metadata(
            json!("dev"),
            "signet-fido-harness",
            "/src/harness/Cargo.toml",
        );
        assert_eq!(find(&dev_only), Vec::<String>::new());
        let other = metadata(Value::Null, "x", "/x/Cargo.toml");
        for (value, package) in [(json!({}), "ix-signet"), (other, "absent")] {
            let refused =
                harness_packages_in_closure(&value, package, Path::new("/h")).unwrap_err();
            assert_eq!(refused.code, CheckCode::Metadata);
        }
    }

    #[test]
    #[trace("NFR-002-AC-6")]
    fn a_binary_holding_a_harness_name_or_image_path_is_reported() {
        assert!(forbidden_in(b"/usr/bin/ssh-keygen SIGNET_KEYGEN").is_empty());
        for needle in [
            "signet-fido-harness",
            "signet_fido_harness",
            "/opt/signet-harness",
            "SIGNET_FIDO_",
        ] {
            let binary = [b"\x7fELF\0".as_slice(), needle.as_bytes(), b"\0"].concat();
            assert_eq!(forbidden_in(&binary), [needle]);
        }
    }
}
