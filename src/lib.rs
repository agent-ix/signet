// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared statements, OpenSSH observations and durable signing workflows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod authenticator;
pub mod identity;
pub mod openssh;
pub mod session;
pub mod statement;
pub mod tui;
pub mod workflow;

pub use error::{Error, ErrorCode, Result};
