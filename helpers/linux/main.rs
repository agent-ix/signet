// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Single connection fingerprint broker started by systemd socket activation.
#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    ix_signet::native::serve()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("The fingerprint broker requires Linux.");
    std::process::ExitCode::FAILURE
}
