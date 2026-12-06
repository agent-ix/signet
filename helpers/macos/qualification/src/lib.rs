// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Explicit software qualification target. No biometric backend is present.
#![forbid(unsafe_code)]
#![cfg(feature = "software-fixture")]

mod transport;
pub use transport::{qualify, Limits, Qualification, SoftwareKey};
pub use tokio_util::sync::CancellationToken;
