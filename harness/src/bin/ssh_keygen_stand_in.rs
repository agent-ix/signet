// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Installed by a test as `<installation>/bin/ssh-keygen`. It gives the fake
//! provider and the installation's scenario to the real `ssh-keygen`, then
//! becomes it. Signet reaches it only by selecting that path.
#![forbid(unsafe_code)]
use std::{os::unix::process::CommandExt, process::Command};

use ix_trace_rs::implements;
use signet_fido_harness::{
    image,
    scenario::{DELAY_FILE, SCENARIO_ENV, SCENARIO_FILE},
};

#[implements("NFR-002-AC-7")]
fn run() -> std::io::Error {
    let installation = match std::env::current_exe() {
        Ok(path) => path
            .parent()
            .and_then(|bin| bin.parent())
            .map(std::path::Path::to_path_buf),
        Err(error) => return error,
    };
    let Some(installation) = installation else {
        return std::io::Error::other("the stand-in is not inside an installation");
    };
    // A test slows the tool to hold Signet in a working state.
    if let Ok(delay) = std::fs::read_to_string(installation.join(DELAY_FILE)) {
        if let Ok(delay) = delay.trim().parse() {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
    }
    let mut keygen = Command::new(image::KEYGEN);
    keygen
        .args(std::env::args_os().skip(1))
        // Replaces any inherited value. A caller's `-w` still wins over it, as
        // in OpenSSH; Signet passes one only in its key type probe, which names
        // no file. What keeps a real authenticator out is the container.
        .env("SSH_SK_PROVIDER", image::PROVIDER)
        .env(SCENARIO_ENV, installation.join(SCENARIO_FILE));
    if std::env::var_os("SSH_SK_HELPER").is_none() {
        keygen.env("SSH_SK_HELPER", installation.join("libexec/ssh-sk-helper"));
    }
    keygen.exec()
}

fn main() -> std::process::ExitCode {
    eprintln!("ssh-keygen stand-in: {}", run());
    std::process::ExitCode::from(127)
}
