//! The `ix signet` module: its manifest and its packaging.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

use ix_module::manifest::{DispatchMode, ModuleManifest};
use ix_trace_rs::trace;

const MANIFEST: &str = include_str!("../module/ix-module.toml");

#[trace("FR-030-AC-1")]
#[test]
fn the_manifest_claims_signet_and_passes_everything_through() {
    let manifest = ModuleManifest::parse(MANIFEST).expect("module manifest");
    assert_eq!(manifest.id.to_string(), "agent-ix/signet");
    let [command] = manifest.commands.as_slice() else {
        panic!("one command");
    };
    let [route] = command.routes.as_slice() else {
        panic!("one route");
    };
    assert_eq!(command.root, "signet");
    assert!(route.path.is_empty());
    assert_eq!(route.executable.entrypoint, "bin/signet");
    assert_eq!(route.executable.mode, DispatchMode::Passthrough);
    let platforms: Vec<_> = manifest
        .compatibility
        .platforms
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        platforms,
        ["linux/x86_64", "linux/aarch64", "macos/aarch64"]
    );
}

/// `make module-package` with `arguments`, printed and not run.
fn module_package(arguments: &[&str]) -> std::process::Output {
    Command::new("make")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")))
        .env_remove("MAKEFLAGS")
        .args(["--no-print-directory", "module-package"])
        .args(["CARGO=cargo", "MODULE_TOOLS=tools"])
        .args(arguments)
        .output()
        .expect("make")
}

#[trace("FR-030-AC-2")]
#[test]
fn module_package_packages_each_platform_with_the_pinned_tool() {
    let printed = module_package(&["--dry-run", "VERSION=1.2.3"]);
    assert!(printed.status.success());
    let printed = String::from_utf8(printed.stdout).expect("UTF-8");
    let revision = printed
        .split_once(" --rev ")
        .and_then(|(_, rest)| rest.split(' ').next())
        .expect("a pinned tool");
    assert!(
        revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{revision} is not a full commit"
    );
    let (_, package) = printed
        .split_once("tools/bin/ix-module-release package ")
        .expect("the package command");
    let arguments: Vec<_> = package
        .split_whitespace()
        .filter(|word| *word != "\\")
        .collect();
    let expected = [
        "--version",
        "\"1.2.3\"",
        "--module",
        "module",
        "--out",
        "dist/ix-module",
        "linux/x86_64=dist/bin/x86_64-unknown-linux-gnu/signet",
        "linux/aarch64=dist/bin/aarch64-unknown-linux-gnu/signet",
        "macos/aarch64=dist/bin/aarch64-apple-darwin/signet",
    ];
    assert_eq!(arguments, expected);
}

#[trace("FR-030-AC-2")]
#[test]
fn module_package_stops_without_a_version() {
    let refused = module_package(&["VERSION="]);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stdout);
    assert!(said.contains("name the version"), "{said}");
    assert!(!said.contains("ix-module-release"), "{said}");
}
