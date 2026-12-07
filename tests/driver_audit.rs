// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The command line and the terminal view are drivers: neither reads durable
//! state to decide what is admitted, and neither makes its own refusal of a
//! core operation. This reads their sources and refuses the names such a
//! decision needs. Every allowed use is listed with its reason.
//!
//! `SIGNET_AUDIT_ROOT` selects another source tree.
use std::path::{Path, PathBuf};

use ix_trace_rs::trace;

const DENIED: [&str; 14] = [
    ".stage",
    ".stage()",
    ".record()",
    "Stage::",
    "Error::new",
    ".kind",
    ".outcome",
    "ChildOutcome",
    "PolicyState",
    "KeyRole",
    "KeyRequest",
    "OperationKind",
    "ErrorCode::",
    ".inspect(",
];
const ALSO_DENIED: [&str; 2] = ["SessionKind", ".observe("];

/// One allowed use: the file, text the line holds, and why it decides nothing.
struct Allowed {
    file: &'static str,
    line: &'static str,
    reason: &'static str,
}
const fn allowed(file: &'static str, line: &'static str, reason: &'static str) -> Allowed {
    Allowed { file, line, reason }
}
const ALLOWED: &[Allowed] = &[
    allowed(
        "src/main.rs",
        "Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)",
        "refusal of the command line's own arguments or config file",
    ),
    allowed(
        "src/main.rs",
        "Error::new(ErrorCode::Oversized, ErrorLayer::Request, message)",
        "the config file bound",
    ),
    allowed(
        "src/main.rs",
        "Error::new(ErrorCode::Invalid, ErrorLayer::Output, message)",
        "its own result failed to encode",
    ),
    allowed(
        "src/main.rs",
        "error.kind(),",
        "the argument parser's help or version",
    ),
    allowed(
        "src/main.rs",
        "error.code.outcome()",
        "the exit status a refusal maps to",
    ),
    allowed(
        "src/tui/owner.rs",
        "Error::new(ErrorCode::Terminal, ErrorLayer::Terminal, message)",
        "the terminal itself failed or refused a step",
    ),
    allowed(
        "src/tui/owner.rs",
        "key.kind != KeyEventKind::Press",
        "a key event's kind",
    ),
    allowed(
        "src/tui/owner.rs",
        "key.kind == KeyEventKind::Press",
        "a key event's kind",
    ),
    allowed(
        "src/tui.rs",
        "key.kind != KeyEventKind::Press",
        "a key event's kind",
    ),
    allowed(
        "src/tui/flows.rs",
        "local.kind == ScreenKind::Error",
        "which view the overview built",
    ),
    allowed(
        "src/tui/view.rs",
        "app.screen.kind",
        "layout and palette of the view shown",
    ),
];

fn identifier(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}
/// Whether `line` names `token`, not a longer identifier that contains it.
fn names(line: &str, token: &str) -> bool {
    line.match_indices(token).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + token.len()..].chars().next();
        let starts = !token.starts_with(identifier) || !before.is_some_and(identifier);
        let ends = !token.ends_with(identifier) || !after.is_some_and(identifier);
        starts && ends
    })
}

fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}
fn drivers(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![root.join("src/main.rs"), root.join("src/tui.rs")];
    rust_files(&root.join("src/tui"), &mut files);
    files.sort();
    files
}

/// PM-160's class: no admission is decided in a driver.
#[test]
#[trace("FR-012-AC-2", "FR-007-AC-10", "FR-006-AC-10")]
fn no_driver_decides_what_the_core_admits() {
    let root = std::env::var_os("SIGNET_AUDIT_ROOT")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    let mut violations = Vec::new();
    let mut used = vec![false; ALLOWED.len()];
    let files = drivers(&root);
    assert!(files.len() >= 2);
    for path in files {
        let file = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).unwrap();
        for (number, line) in source.lines().enumerate() {
            // Unit tests build the states the driver must only be told about.
            if line == "#[cfg(test)]" {
                break;
            }
            if line.trim_start().starts_with("//") {
                continue;
            }
            for token in DENIED.iter().chain(&ALSO_DENIED) {
                if !names(line, token) {
                    continue;
                }
                let found = ALLOWED
                    .iter()
                    .position(|allow| allow.file == file && line.contains(allow.line));
                match found {
                    Some(index) => used[index] = true,
                    None => violations.push(format!(
                        "{file}:{} names {token}: {}",
                        number + 1,
                        line.trim()
                    )),
                }
            }
        }
    }
    assert!(violations.is_empty(), "\n{}", violations.join("\n"));
    for (allow, used) in ALLOWED.iter().zip(used) {
        assert!(
            used,
            "stale allowance: {} `{}` ({})",
            allow.file, allow.line, allow.reason
        );
    }
}

#[test]
#[trace("FR-012-AC-2")]
fn the_audit_matches_whole_names_only() {
    assert!(names("if session.stage() == x", ".stage()"));
    assert!(names("Stage::Sign", "Stage::"));
    assert!(!names("summary.stage_name()", ".stage"));
    assert!(!names("summary.kind_name()", ".kind"));
    assert!(!names("SignStage::Verified", "Stage::"));
    assert!(!names("FlowError::new()", "Error::new"));
}
