// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared statements, OpenSSH observations and durable signing workflows.
//!
//! The baseline exposes pure `openssh` observations and `authenticator` metadata.
//! Enable `runtime` for statements, processes and durable operations; `cli` adds
//! the terminal product and is enabled by default.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod authenticator;
#[cfg(feature = "runtime")]
pub mod error;
#[cfg(feature = "runtime")]
pub mod identity;
pub mod openssh;
#[cfg(feature = "runtime")]
pub mod session;
#[cfg(feature = "runtime")]
pub mod statement;
#[cfg(feature = "cli")]
pub mod tui;
#[cfg(feature = "runtime")]
pub mod workflow;

#[cfg(feature = "runtime")]
pub use error::{Error, ErrorCode, ErrorLayer, Result};
