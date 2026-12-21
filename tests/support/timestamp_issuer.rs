// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;

pub(crate) struct Issuer {
    pub(crate) root: PathBuf,
    pub(crate) proof: PathBuf,
    pub(crate) proof_bytes: Vec<u8>,
}

const ISSUER: &str = r#"
[req]
distinguished_name = dn
[dn]
[ca_extensions]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
[tsa_extensions]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
[signet_tsa]
serial = serial
signer_cert = tsa.crt
signer_key = tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.55555.10
digests = sha256
"#;

impl Issuer {
    pub(crate) fn new(directory: &Path, artifact: &Path) -> Self {
        fs::write(directory.join("issuer.cnf"), ISSUER).unwrap();
        fs::write(directory.join("serial"), "01\n").unwrap();
        let run = |args: &[&str]| openssl(directory, args);
        run(&[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-subj",
            "/CN=Signet fixture CA",
            "-days",
            "2",
            "-extensions",
            "ca_extensions",
            "-out",
            "ca.crt",
            "-keyout",
            "ca.key",
        ]);
        run(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-subj",
            "/CN=Signet fixture TSA",
            "-out",
            "tsa.csr",
            "-keyout",
            "tsa.key",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "1",
            "-days",
            "1",
            "-extfile",
            "issuer.cnf",
            "-extensions",
            "tsa_extensions",
            "-out",
            "tsa.crt",
        ]);
        run(&[
            "ts",
            "-query",
            "-sha256",
            "-cert",
            "-data",
            artifact.to_str().unwrap(),
            "-out",
            "input.tsq",
        ]);
        run(&[
            "ts",
            "-reply",
            "-config",
            "issuer.cnf",
            "-section",
            "signet_tsa",
            "-queryfile",
            "input.tsq",
            "-out",
            "proof.tsr",
        ]);
        let root = directory.join("trusted-root.json");
        let proof = directory.join("proof.tsr");
        let proof_bytes = fs::read(&proof).unwrap();
        let certificates = ["tsa.crt", "ca.crt"].map(|path| {
            json!({"rawBytes": STANDARD.encode(run(&["x509", "-in", path, "-outform", "der"]))})
        });
        fs::write(
            &root,
            json!({
                "mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                "timestampAuthorities":[{"certChain":{"certificates":certificates}}]
            })
            .to_string(),
        )
        .unwrap();
        Self {
            root,
            proof,
            proof_bytes,
        }
    }

    pub(crate) fn write_bare_token(&self) {
        let directory = self.proof.parent().unwrap();
        openssl(
            directory,
            &[
                "ts",
                "-reply",
                "-in",
                "proof.tsr",
                "-token_out",
                "-out",
                "bare.der",
            ],
        );
        fs::copy(directory.join("bare.der"), &self.proof).unwrap();
    }
}

fn openssl(directory: &Path, args: &[&str]) -> Vec<u8> {
    let result = Command::new("openssl")
        .current_dir(directory)
        .env("OPENSSL_CONF", directory.join("issuer.cnf"))
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "{args:?}: {result:?}");
    result.stdout
}
