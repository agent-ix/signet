// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use ix_trace_rs::implements;

#[cfg(feature = "cli")]
#[implements("FR-010-AC-3")]
fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let _ = ix_cli_kit::version::build::emit_source_provenance("SIGNET", root);
    registration_link();
}

#[cfg(not(feature = "cli"))]
#[implements("FR-010-AC-1", "FR-010-AC-3")]
fn main() {
    println!("cargo:rustc-check-cfg=cfg(signet_registration_linked)");
}

#[cfg(feature = "cli")]
fn registration_link() {
    use std::path::PathBuf;
    use std::process::Command;

    println!("cargo:rustc-check-cfg=cfg(signet_registration_linked)");
    for variable in [
        "SIGNET_REGISTRATION_OPENSSH_BUILD",
        "SIGNET_REGISTRATION_FIDO_LIB",
        "SIGNET_REGISTRATION_CRYPTO_LIB",
        "SIGNET_REGISTRATION_PACKAGE_ROOT",
        "SIGNET_REGISTRATION_PACKAGE_POLICY",
        "SIGNET_REGISTRATION_SIGNER_CERT",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    if !cfg!(feature = "registration-worker")
        || !matches!(
            std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
            Ok("linux" | "macos")
        )
    {
        return;
    }
    let Some(source) = std::env::var_os("SIGNET_REGISTRATION_OPENSSH_BUILD").map(PathBuf::from)
    else {
        return;
    };
    let destination = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let objects = ["ssh-sk.o", "ssh-pkcs11.o", "sk-usbhid.o"].map(|name| source.join(name));
    for artifact in objects.iter().cloned().chain([
        source.join("libssh.a"),
        source.join("openbsd-compat/libopenbsd-compat.a"),
    ]) {
        println!("cargo:rerun-if-changed={}", artifact.display());
    }
    let archive = destination.join("libsignet_registration_ssh.a");
    let status = Command::new("ar")
        .arg("crs")
        .arg(&archive)
        .args(objects)
        .status()
        .expect("archive the pinned OpenSSH objects");
    assert!(
        status.success(),
        "could not archive the pinned OpenSSH objects"
    );
    for path in [&destination, &source, &source.join("openbsd-compat")] {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    for lib in ["signet_registration_ssh", "ssh", "openbsd-compat"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    for variable in [
        "SIGNET_REGISTRATION_CRYPTO_LIB",
        "SIGNET_REGISTRATION_FIDO_LIB",
    ] {
        if let Some(path) = std::env::var_os(variable).map(PathBuf::from) {
            println!("cargo:rustc-link-search=native={}", path.display());
        }
    }
    for lib in ["fido2", "crypto", "z", "resolv"] {
        println!("cargo:rustc-link-lib={lib}");
    }
    println!("cargo:rustc-cfg=signet_registration_linked");
}
