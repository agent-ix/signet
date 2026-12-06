// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let _ = ix_cli_kit::version::build::emit_source_provenance("SIGNET", root);
}
