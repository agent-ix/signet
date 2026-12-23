// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared statements, OpenSSH observations and durable signing workflows.
//!
//! The baseline exposes key types and their rules (`keys`), pure `openssh`
//! observations, `grading` and `authenticator` metadata. Enable `runtime` for
//! statements, processes and durable operations; `cli` adds the terminal product
//! and is enabled by default.
#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "runtime")]
pub mod acceptance;
#[cfg(feature = "runtime")]
pub mod attempt;
pub mod authenticator;
#[cfg(feature = "runtime")]
pub mod capability;
#[cfg(feature = "runtime")]
pub mod enrollment;
#[cfg(feature = "runtime")]
pub mod error;
#[cfg(feature = "runtime")]
pub mod git_tag;
pub mod grading;
#[cfg(feature = "runtime")]
pub mod identity;
#[cfg(feature = "cli")]
pub mod interrupt;
pub mod keys;
#[cfg(feature = "runtime")]
pub mod native;
pub mod openssh;
#[cfg(all(feature = "cli", any(target_os = "linux", target_os = "macos")))]
pub mod registration;
#[cfg(feature = "runtime")]
pub mod replay;
#[cfg(feature = "runtime")]
pub mod routing;
#[cfg(feature = "runtime")]
pub mod session;
#[cfg(feature = "cli")]
pub mod settings;
#[cfg(feature = "runtime")]
pub mod statement;
#[cfg(feature = "timestamp")]
pub mod timestamp;
#[cfg(feature = "cli")]
pub mod tui;
#[cfg(feature = "runtime")]
pub mod workflow;

/// The terminal driver of the integration tests, loaded once for the unit tests.
#[cfg(all(test, unix, feature = "cli"))]
#[path = "../tests/common/view.rs"]
mod view_driver;

#[cfg(feature = "runtime")]
pub use error::{Error, ErrorCode, ErrorLayer, Machine, Result, UndeclaredTransition};
