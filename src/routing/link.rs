// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One run of a source's command: an [`Exchange`] on its stdin, an
//! [`ExchangeReply`] on its stdout. Signet chooses neither the program nor its
//! authentication, and believes nothing it writes.
use std::io::{Seek, Write};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use ix_trace_rs::implements;

use super::{Exchange, ExchangeReply};
use crate::attempt::{capture, Bounds};
use crate::statement::{Response, MAX_INPUT};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Longest run of one command.
const DEADLINE: Duration = Duration::from_secs(20);
/// Most arguments of one command.
const MAX_ARGUMENTS: usize = 64;

/// Refuse an argument vector that is no plain command.
#[implements("FR-027-AC-3")]
pub(super) fn check_command(command: &[String]) -> Result<()> {
    let absolute = command
        .first()
        .is_some_and(|program| Path::new(program).is_absolute());
    let plain =
        |argument: &String| argument.len() <= 4096 && !argument.chars().any(char::is_control);
    if !absolute || command.len() > MAX_ARGUMENTS || !command.iter().all(plain) {
        return Err(super::invalid(
            "a source command is an absolute program path and at most 63 plain arguments",
        ));
    }
    Ok(())
}

/// Run `command` once. Every failure is one refusal at the tool layer, and none
/// of the command's output is kept or shown.
#[implements("FR-027-AC-3")]
pub fn exchange(command: &[String], answer: Option<Response>) -> Result<ExchangeReply> {
    exchange_within(command, answer, DEADLINE)
}
fn exchange_within(
    command: &[String],
    answer: Option<Response>,
    limit: Duration,
) -> Result<ExchangeReply> {
    check_command(command)?;
    let answered = answer.is_some();
    let storage = Error::io_at(ErrorLayer::Tool);
    let document =
        serde_json::to_vec(&Exchange::new(answer)).map_err(Error::json_at(ErrorLayer::Request))?;
    // A file, not a pipe: a command that never reads cannot block this process.
    let mut input = tempfile::tempfile().map_err(&storage)?;
    input
        .write_all(&document)
        .and_then(|()| input.rewind())
        .map_err(&storage)?;
    let mut child = Command::new(command.first().map_or("", String::as_str));
    child.args(command.iter().skip(1)).stdin(input);
    let (status, reply, _) = capture(
        child,
        Bounds {
            output: u64::try_from(MAX_INPUT).unwrap_or(u64::MAX),
            expired: &|started: Instant| started.elapsed() >= limit,
            group: true,
        },
    )?;
    let refused = |message| Error::new(ErrorCode::Unavailable, ErrorLayer::Tool, message);
    if status != Some(0) {
        return Err(refused("the source command failed"));
    }
    ExchangeReply::decode(&reply, answered)
        .map_err(|_| refused("the source command returned no valid reply"))
}

#[cfg(all(test, unix))]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    fn shell(script: &str) -> Vec<String> {
        ["/bin/sh", "-c", script].map(String::from).to_vec()
    }
    const EMPTY: &str = r#"{"version":1,"requests":[]}"#;

    #[test]
    #[trace("FR-027-AC-3")]
    fn a_broken_command_is_unreachable_and_leaves_no_process() {
        let directory = tempfile::tempdir().unwrap();
        let survivor = directory.path().join("survivor");
        let descend = format!(
            "(echo $$ >/dev/null; sleep 3; : >'{}') &",
            survivor.display()
        );
        for (script, code) in [
            ("exit 1".to_owned(), ErrorCode::Unavailable),
            (format!("echo '{EMPTY}'; exit 7"), ErrorCode::Unavailable),
            (format!("{descend} exit 1"), ErrorCode::Unavailable),
            (format!("{descend} sleep 30"), ErrorCode::Timeout),
            (
                "head -c 1100000 /dev/zero; sleep 30".into(),
                ErrorCode::Oversized,
            ),
            (
                "head -c 1100000 /dev/zero >&2; sleep 30".into(),
                ErrorCode::Oversized,
            ),
            ("printf '\\033[2J'".into(), ErrorCode::Unavailable),
            (
                r#"echo '{"version":2,"requests":[]}'"#.into(),
                ErrorCode::Unavailable,
            ),
            (
                r#"echo '{"version":1,"requests":[],"delivery":"stored"}'"#.into(),
                ErrorCode::Unavailable,
            ),
        ] {
            let started = Instant::now();
            let error = exchange_within(&shell(&script), None, Duration::from_secs(1)).unwrap_err();
            assert_eq!(
                (error.code, error.layer),
                (code, ErrorLayer::Tool),
                "{script}"
            );
            assert!(!error.message.contains('\u{1b}'));
            assert!(started.elapsed() < Duration::from_secs(10), "{script}");
        }
        let missing = vec!["/nonexistent/signet-link".to_owned()];
        assert_eq!(
            exchange(&missing, None).unwrap_err().code,
            ErrorCode::Unavailable
        );
        std::thread::sleep(Duration::from_millis(3_500));
        assert!(!survivor.exists(), "a descendant outlived its command");
    }

    #[test]
    #[trace("FR-027-AC-3")]
    fn the_command_reads_one_document_and_answers_with_one() {
        let echo =
            format!(r#"document=$(cat); [ "$document" = '{{"version":1}}' ] && echo '{EMPTY}'"#);
        let reply = exchange(&shell(&echo), None).unwrap();
        assert!(reply.requests().is_empty());
        assert_eq!(reply.delivery(), None);
    }

    #[test]
    #[trace("FR-027-AC-3")]
    fn a_source_command_names_an_absolute_program() {
        for refused in [
            vec![],
            vec!["ssh".to_owned()],
            vec!["./ssh".to_owned()],
            vec!["/bin/sh".to_owned(), "a\nb".to_owned()],
            vec!["/bin/sh".to_owned(); 65],
        ] {
            assert_eq!(
                check_command(&refused).unwrap_err().code,
                ErrorCode::Invalid
            );
        }
        check_command(&shell("exit 0")).unwrap();
    }
}
