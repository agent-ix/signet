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
    let linux = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux");
    let destination = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let objects = ["ssh-sk.o", "ssh-pkcs11.o", "sk-usbhid.o"].map(|name| source.join(name));
    for artifact in objects.iter().cloned().chain([
        source.join("libssh.a"),
        source.join("openbsd-compat/libopenbsd-compat.a"),
    ]) {
        println!("cargo:rerun-if-changed={}", artifact.display());
    }
    let archive = destination.join("libsignet_registration_ssh.a");
    if linux {
        // libssh and the provider objects reference each other. Bundling a
        // single indexed archive lets both rustc's rlib link and the direct
        // test link resolve those references without archive-order dependence.
        std::fs::copy(source.join("libssh.a"), &archive)
            .expect("copy the pinned OpenSSH archive into Cargo's build directory");
    }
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
    println!("cargo:rustc-link-lib=static=signet_registration_ssh");
    if !linux {
        println!("cargo:rustc-link-lib=static=ssh");
    }
    println!("cargo:rustc-link-lib=static=openbsd-compat");
    let macos_package = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var("SIGNET_REGISTRATION_PACKAGE_POLICY").as_deref()
            == Ok("macos-readonly-v1");
    for (variable, artifacts) in [
        ("SIGNET_REGISTRATION_CRYPTO_LIB", &["libcrypto.a"][..]),
        (
            "SIGNET_REGISTRATION_FIDO_LIB",
            &["libfido2.a", "libcbor.a"][..],
        ),
    ] {
        let path = std::env::var_os(variable).map(PathBuf::from);
        if macos_package {
            let path = path
                .as_ref()
                .expect("macOS package requires static dependency inputs");
            for artifact in artifacts {
                let archive = path.join(artifact);
                assert!(
                    archive.is_file(),
                    "missing static package input {}",
                    archive.display()
                );
                println!("cargo:rerun-if-changed={}", archive.display());
            }
        }
        if let Some(path) = path {
            println!("cargo:rustc-link-search=native={}", path.display());
        }
    }
    if macos_package {
        for lib in ["fido2", "cbor", "crypto"] {
            println!("cargo:rustc-link-lib=static={lib}");
        }
        for framework in ["CoreFoundation", "IOKit"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    } else {
        for lib in ["fido2", "crypto"] {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
    for lib in ["z", "resolv"] {
        println!("cargo:rustc-link-lib={lib}");
    }
    println!("cargo:rustc-cfg=signet_registration_linked");
}
