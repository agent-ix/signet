// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! A question at the plain terminal: what is written, what is thrown away
//! before it, and the failures of both.
use std::io::Write;

use ix_trace_rs::implements;

use crate::{Error, ErrorCode, ErrorLayer, Result};

fn failed(message: &'static str) -> Error {
    Error::new(ErrorCode::Terminal, ErrorLayer::Terminal, message)
}
/// Write text to standard output and make it visible at once.
#[implements("FR-027-AC-6")]
pub fn show(text: &str) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|_| failed("cannot write to the terminal"))
}
/// Throw away what was typed before the question, so no earlier key press
/// answers it.
#[implements("FR-027-AC-6")]
pub fn discard_typed_input() -> Result<()> {
    #[cfg(unix)]
    rustix::termios::tcflush(std::io::stdin(), rustix::termios::QueueSelector::IFlush)
        .map_err(|_| failed("cannot discard typed input"))?;
    #[cfg(not(unix))]
    while crossterm::event::poll(std::time::Duration::ZERO)
        .map_err(|_| failed("cannot discard typed input"))?
    {
        crossterm::event::read().map_err(|_| failed("cannot discard typed input"))?;
    }
    Ok(())
}
/// The terminal closed before the person chose.
pub fn input_ended() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        ErrorLayer::Terminal,
        "the terminal closed before a choice; nothing was signed",
    )
}
/// Reading the person's line failed.
pub fn unreadable_input(_: std::io::Error) -> Error {
    failed("cannot read from the terminal")
}
