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

/// Names a driver needs to read durable state or to make a refusal.
const DENIED: [&str; 16] = [
    ".stage",
    ".stage()",
    ".record()",
    "Stage::",
    "Error::new",
    "Error::io_at",
    "Error {",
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
/// The drivers' own refusal helpers: every call is listed.
const HELPERS: [&str; 5] = [
    "invalid(",
    "oversized(",
    "unencodable(",
    "terminal_refusal(",
    "terminal_error(",
];
/// State as text or as a display value: every use is listed, so none can be
/// compared or matched on unseen.
const STATE_TEXT: [&str; 4] = ["stage_name(", "kind_name(", "condition(", ".code.as_str("];

/// One allowed use: the file, text the line holds, how many lines hold it, and
/// why it decides nothing.
struct Allowed {
    file: &'static str,
    line: &'static str,
    times: usize,
    reason: &'static str,
}
const fn allowed(file: &'static str, line: &'static str, reason: &'static str) -> Allowed {
    Allowed {
        file,
        line,
        times: 1,
        reason,
    }
}
const fn repeated(
    file: &'static str,
    line: &'static str,
    times: usize,
    reason: &'static str,
) -> Allowed {
    Allowed {
        file,
        line,
        times,
        reason,
    }
}
const ALLOWED: &[Allowed] = &[
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"interrupted at input boundary\")",
        "the operator interrupted terminal framing",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"unfinished registration paste\")",
        "the terminal still has an unfinished paste frame",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"registration input queue is full\")",
        "the bounded terminal input drain was exhausted",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"cannot lock registration decoder input\")",
        "decoder memory could not be locked",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"cannot lock registration terminal input\")",
        "raw terminal input memory could not be locked",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"cannot discard queued registration input\")",
        "terminal queue flush failed",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"registration input is unavailable\")",
        "terminal readiness check failed",
    ),
    allowed(
        "src/tui/registration/input.rs",
        "terminal_refusal(\"registration input ended\")",
        "terminal read ended",
    ),
    allowed(
        "src/tui/registration.rs",
        "terminal_refusal(\"cannot lock registration credential entry\")",
        "credential entry memory could not be locked",
    ),
    allowed(
        "src/tui/registration.rs",
        "terminal_refusal(\"registration ended without a result\")",
        "the terminal task lost its result channel",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Terminal, _)",
        "terminal warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Cancelled, _)",
        "cancellation warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Interrupted, _)",
        "interruption warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Timeout, _)",
        "deadline warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Identity, ErrorLayer::Device)",
        "qualified PIN warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Unqualified | ErrorCode::Unavailable, _)",
        "route availability warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::AttemptFailed, ErrorLayer::Device | ErrorLayer::Provider)",
        "provider warning",
    ),
    allowed(
        "src/tui/registration.rs",
        "(ErrorCode::Artifact, ErrorLayer::Policy | ErrorLayer::Output)",
        "publication warning",
    ),
    allowed(
        "src/tui/registration/render.rs",
        "{KeyChoice, KeyRole, SignerMode, Tier}",
        "types of public checklist fields",
    ),
    allowed(
        "src/tui/registration/render.rs",
        "const fn role(role: KeyRole)",
        "formats the public role",
    ),
    allowed(
        "src/tui/registration/render.rs",
        "KeyRole::Companion => \"Companion\"",
        "formats the public role",
    ),
    allowed(
        "src/tui/registration/render.rs",
        "KeyRole::Primary => \"Primary\"",
        "formats the public role",
    ),
    allowed(
        "src/main.rs",
        "fn invalid(message: &'static str) -> Error {",
        "defines the refusal of the command line's own input",
    ),
    allowed(
        "src/main.rs",
        "Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)",
        "refusal of the command line's own arguments or config file",
    ),
    allowed(
        "src/settings.rs",
        "fn oversized(message: &'static str) -> Error {",
        "defines the config file bound",
    ),
    allowed(
        "src/settings.rs",
        "Error::new(ErrorCode::Oversized, ErrorLayer::Request, message)",
        "the config file bound",
    ),
    allowed(
        "src/main.rs",
        "fn unencodable(message: &'static str) -> Error {",
        "defines the result encoding failure",
    ),
    allowed(
        "src/main.rs",
        "Error::new(ErrorCode::Invalid, ErrorLayer::Output, message)",
        "its own result failed to encode",
    ),
    allowed(
        "src/settings.rs",
        "invalid(\"named config is missing\")",
        "the config file named on the command line",
    ),
    allowed(
        "src/settings.rs",
        "oversized(\"config exceeds input bound\")",
        "the config file named on the command line",
    ),
    allowed(
        "src/settings.rs",
        "invalid(\"cannot inspect ~/.ix/signet/config.json\")",
        "loading local settings",
    ),
    allowed(
        "src/settings.rs",
        "invalid(\"config must be a regular JSON file\")",
        "loading local settings",
    ),
    allowed(
        "src/settings.rs",
        "invalid(\"invalid JSON config (default ~/.ix/signet/config.json)\")",
        "loading local settings",
    ),
    allowed(
        "src/settings.rs",
        "invalid(\"use absolute paths in ~/.ix/signet/config.json\")",
        "loading local settings",
    ),
    allowed(
        "src/settings.rs",
        "invalid(\"Set --home or SIGNET_HOME for local state\")",
        "refuse an unresolved state directory while loading local settings",
    ),
    allowed(
        "src/settings.rs",
        "fn invalid(message: &'static str) -> Error {",
        "defines the refusal of the settings input",
    ),
    allowed(
        "src/settings.rs",
        "Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)",
        "refusal of the command line's own arguments or config file",
    ),
    allowed(
        "src/main.rs",
        "invalid(\"invalid command arguments; run signet --help\")",
        "the argument parser refused",
    ),
    allowed(
        "src/main.rs",
        "invalid(\"JSON mode requires a command\")",
        "an argument combination with no operation",
    ),
    allowed(
        "src/main.rs",
        "unencodable(\"result encoding failed\")",
        "its own result failed to encode",
    ),
    repeated(
        "src/main.rs",
        ".map_err(Error::io_at(ErrorLayer::Output))?;",
        2,
        "writing the result failed",
    ),
    allowed(
        "src/main.rs",
        "let storage = Error::io_at(ErrorLayer::Output);",
        "writing the help text failed",
    ),
    allowed(
        "src/main.rs",
        "refused.code.as_str(),",
        "prints the refusal's code",
    ),
    allowed(
        "src/main.rs",
        "error.code.as_str(),",
        "prints the refusal's code",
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
        "src/tui/machine.rs",
        "return Err(terminal_refusal(",
        "the terminal's own state table refused a move",
    ),
    allowed(
        "src/tui/owner.rs",
        "fn terminal_refusal(message: &'static str) -> Error {",
        "defines the terminal's own failure",
    ),
    allowed(
        "src/tui/owner.rs",
        "Error::new(ErrorCode::Terminal, ErrorLayer::Terminal, message)",
        "the terminal itself failed or refused a step",
    ),
    allowed(
        "src/tui/owner.rs",
        "fn terminal_error(_: io::Error) -> Error {",
        "defines the terminal I/O failure",
    ),
    allowed(
        "src/tui/owner.rs",
        "terminal_refusal(\"terminal operation failed\")",
        "terminal I/O failed",
    ),
    repeated(
        "src/tui/owner.rs",
        "terminal_error(error)",
        3,
        "terminal I/O failed",
    ),
    allowed(
        "src/tui/owner.rs",
        "terminal_refusal(\"worker ended without a result\")",
        "the view lost its worker thread",
    ),
    repeated(
        "src/tui/owner.rs",
        "key.kind != KeyEventKind::Press",
        2,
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
        "summary.kind_name(),",
        "a session list's label",
    ),
    allowed(
        "src/tui/flows.rs",
        "summary.stage_name()",
        "a session list's label",
    ),
    allowed(
        "src/tui/flows.rs",
        "local.kind == ScreenKind::Error",
        "which view the overview built",
    ),
    allowed(
        "src/tui/screens.rs",
        "let tone = match summary.condition() {",
        "the colour of the stage row",
    ),
    allowed(
        "src/tui/screens.rs",
        "field(\"Kind\", summary.kind_name()),",
        "shows the kind",
    ),
    allowed(
        "src/tui/screens.rs",
        "status(\"Stage\", summary.stage_name(), tone),",
        "shows the stage",
    ),
    repeated(
        "src/tui/view.rs",
        "app.screen.kind",
        6,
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
    let mut files = vec![
        root.join("src/main.rs"),
        root.join("src/approval_cli.rs"),
        root.join("src/settings.rs"),
        root.join("src/tui.rs"),
    ];
    rust_files(&root.join("src/tui"), &mut files);
    files.sort();
    files
}

/// Report each line of one driver source that names a denied token without an
/// allowance, and count the lines each allowance covers.
fn scan(file: &str, source: &str, used: &mut [usize], violations: &mut Vec<String>) {
    for (number, line) in source.lines().enumerate() {
        // Unit tests build the states the driver must only be told about.
        if matches!(line, "#[cfg(test)]" | "#![cfg(test)]") {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        let Some(token) = DENIED
            .iter()
            .chain(&ALSO_DENIED)
            .chain(&HELPERS)
            .chain(&STATE_TEXT)
            .find(|token| names(line, token))
        else {
            continue;
        };
        match ALLOWED
            .iter()
            .position(|allow| allow.file == file && line.contains(allow.line))
        {
            Some(index) => used[index] += 1,
            None => violations.push(format!(
                "{file}:{} names {token}: {}",
                number + 1,
                line.trim()
            )),
        }
    }
}

/// PM-160's class: no admission is decided in a driver.
#[test]
#[trace("FR-012-AC-2", "FR-007-AC-10", "FR-006-AC-10")]
fn no_driver_decides_what_the_core_admits() {
    let root = std::env::var_os("SIGNET_AUDIT_ROOT")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from);
    let mut violations = Vec::new();
    let mut used = vec![0; ALLOWED.len()];
    let files = drivers(&root);
    assert!(files.len() >= 2);
    for path in files {
        let file = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).unwrap();
        scan(&file, &source, &mut used, &mut violations);
    }
    assert!(violations.is_empty(), "\n{}", violations.join("\n"));
    for (allow, used) in ALLOWED.iter().zip(used) {
        assert_eq!(
            used, allow.times,
            "allowance used another number of times: {} `{}` ({})",
            allow.file, allow.line, allow.reason
        );
    }
}

/// A refusal made through a helper, state read as text and a second copy of an
/// allowed line are each caught.
#[test]
#[trace("FR-012-AC-2")]
fn the_audit_sees_helpers_state_text_and_copies() {
    let found = |file: &str, source: &str| {
        let mut violations = Vec::new();
        let mut used = vec![0; ALLOWED.len()];
        scan(file, source, &mut used, &mut violations);
        (violations.len(), used.into_iter().sum::<usize>())
    };
    for source in [
        "return Err(invalid(\"this session cannot sign\").into());",
        "return Err(terminal_refusal(\"nothing to sign\"));",
        "if summary.stage_name() == \"verified\" {",
        "match summary.kind_name() {",
        "let condition = summary.condition();",
        "if error.code.as_str() == \"locked\" {",
        "return Err(Error { code, layer, message, context });",
    ] {
        assert_eq!(found("src/tui/flows/sign.rs", source), (1, 0), "{source}");
    }
    // Counted: the real test then fails on the allowance's number of uses.
    let copied = "field(\"Kind\", summary.kind_name()),\n".repeat(2);
    assert_eq!(found("src/tui/screens.rs", &copied), (0, 2));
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
    assert!(!names("is_invalid(path)", "invalid("));
}
