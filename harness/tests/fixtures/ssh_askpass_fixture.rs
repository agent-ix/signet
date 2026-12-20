// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! A deterministic askpass executable that never reads stdin or a terminal.
#![forbid(unsafe_code)]

mod askpass_protocol;

use std::{env, error::Error, fs, io::ErrorKind, process::ExitCode};

use askpass_protocol::{Prompt, Reply, OTHER_PASSPHRASE, PASSPHRASE, PIN, PROMPTS, REPLIES};

fn main() -> Result<ExitCode, Box<dyn Error>> {
    let mut prompts: Vec<Prompt> = match fs::read(PROMPTS) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    let index = prompts.len();
    let text = env::args().nth(1).ok_or("missing OpenSSH prompt")?;
    prompts.push(Prompt {
        text,
        hint: env::var("SSH_ASKPASS_PROMPT").ok(),
    });
    fs::write(PROMPTS, serde_json::to_vec(&prompts)?)?;
    let replies: Vec<Reply> = serde_json::from_slice(&fs::read(REPLIES)?)?;
    match replies.get(index) {
        Some(Reply::Passphrase) => println!("{PASSPHRASE}"),
        Some(Reply::Mismatch) => println!("{OTHER_PASSPHRASE}"),
        Some(Reply::Pin) => println!("{PIN}"),
        Some(Reply::Cancel) => return Ok(ExitCode::FAILURE),
        None => return Err("unexpected extra askpass request".into()),
    }
    Ok(ExitCode::SUCCESS)
}
