// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use ix_trace_rs::implements;

#[cfg(feature = "cli")]
#[implements("FR-009-AC-3")]
fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let _ = ix_cli_kit::version::build::emit_source_provenance("SIGNET", root);
}

#[cfg(not(feature = "cli"))]
#[implements("FR-009-AC-1", "FR-009-AC-3")]
fn main() {}
