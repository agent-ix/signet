// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use x509_cert::der::{
    asn1::{Any, AnyRef, Utf8StringRef},
    DateTime, Decode, Encode, Reader, Tag,
};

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
        issue(directory, artifact);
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

    pub(crate) fn issue(&self, artifact: &Path) {
        issue(self.proof.parent().unwrap(), artifact)
    }

    /// Read the retained response with OpenSSL, independently of Signet and Sigstore.
    pub(crate) fn generation_time(&self) -> DateTime {
        let output = openssl(
            self.proof.parent().unwrap(),
            &["ts", "-reply", "-in", "proof.tsr", "-text"],
        );
        let text = std::str::from_utf8(&output).unwrap();
        let timestamp = text
            .lines()
            .find_map(|line| line.strip_prefix("Time stamp:"))
            .unwrap();
        let fields: Vec<_> = timestamp.split_ascii_whitespace().collect();
        let [month, day, time, year, "GMT"] = fields.as_slice() else {
            panic!("unexpected OpenSSL genTime: {timestamp}");
        };
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|value| value == month)
        .unwrap()
            + 1;
        let numbers: Vec<_> = time
            .split(':')
            .map(|part| part.parse::<u8>().unwrap())
            .collect();
        let [hour, minute, second] = numbers.as_slice() else {
            panic!("unexpected OpenSSL genTime clock: {time}");
        };
        DateTime::new(
            year.parse().unwrap(),
            u8::try_from(month).unwrap(),
            day.parse().unwrap(),
            *hour,
            *minute,
            *second,
        )
        .unwrap()
    }

    /// Produce a full response of the requested size using optional status text.
    /// The signed token is copied verbatim from the fixture response.
    pub(crate) fn proof_of_size(&self, size: usize) -> Vec<u8> {
        let token = AnyRef::from_der(&self.proof_bytes)
            .unwrap()
            .sequence(|reader| {
                let _: AnyRef<'_> = reader.decode()?;
                reader.decode::<AnyRef<'_>>()
            })
            .unwrap()
            .to_der()
            .unwrap();
        let encode = |count| {
            let text = "x".repeat(count);
            let message = Utf8StringRef::new(&text).unwrap().to_der().unwrap();
            let mut status = 0u8.to_der().unwrap();
            status.extend(sequence(message));
            let mut body = sequence(status);
            body.extend(&token);
            sequence(body)
        };
        let mut count = size - token.len();
        // Crossing a DER length boundary changes the envelope's own size.
        for _ in 0..3 {
            let encoded = encode(count);
            if encoded.len() == size {
                return encoded;
            }
            count = size - (encoded.len() - count);
        }
        panic!("could not construct a {size}-byte timestamp response");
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

fn sequence(content: Vec<u8>) -> Vec<u8> {
    Any::new(Tag::Sequence, content).unwrap().to_der().unwrap()
}

fn issue(directory: &Path, artifact: &Path) {
    openssl(
        directory,
        &[
            "ts",
            "-query",
            "-sha256",
            "-cert",
            "-data",
            artifact.to_str().unwrap(),
            "-out",
            "input.tsq",
        ],
    );
    openssl(
        directory,
        &[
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
        ],
    );
}

fn openssl(directory: &Path, args: &[&str]) -> Vec<u8> {
    let result = Command::new("openssl")
        .current_dir(directory)
        .env("LC_ALL", "C")
        .env("OPENSSL_CONF", directory.join("issuer.cnf"))
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "{args:?}: {result:?}");
    result.stdout
}
