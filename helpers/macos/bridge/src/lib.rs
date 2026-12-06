// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Non-signing macOS qualification boundary (FR-009).
//!
//! Unsafe code is limited to the C buffer boundary in `abi`. The portable crate
//! retains its forbid-unsafe policy. Static artifacts use panic=abort; ordinary
//! malformed input returns the common Signet error code.
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod abi;
mod registry;

pub use abi::*;
