// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::env;
use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets manifest dir"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets output dir"));
    cbindgen::Builder::new()
        .with_crate(&root)
        .with_language(cbindgen::Language::C)
        .with_include_guard("SIGNET_HELPER_V1_H")
        .with_autogen_warning("/* Generated from the Rust bridge; do not edit. */")
        .generate()
        .expect("bridge C declarations must generate")
        .write_to_file(out.join("SignetHelper.h"));
    std::fs::write(
        out.join("module.modulemap"),
        "module SignetHelper { header \"SignetHelper.h\" export * }\n",
    )
    .expect("Cargo output dir must be writable");
    println!("cargo:rustc-env=SIGNET_HELPER_INCLUDE={}", out.display());
    println!("cargo:rerun-if-changed=src");
}
