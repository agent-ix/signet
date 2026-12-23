// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What a certificate says about a security key binds every later signature.
//! The key is a software stand-in; no hardware is shown to behave this way.
#![cfg(unix)]
#[path = "common/certificates.rs"]
mod certificates;
mod common;
#[path = "common/security_key.rs"]
mod security_key;

use certificates::{Authority, Certificate};
use common::Fixture;
use ix_signet::acceptance::{self, PolicySources, ReceiverClock};
use ix_signet::grading::PurposeKind;
use ix_signet::identity::certificate::Certificates;
use ix_signet::identity::evidence::{Binding, Credential, KeyOwnership};
use ix_signet::keys::{KeyRole, KeyType};
use ix_signet::replay::ReplayStore;
use ix_signet::statement::{
    Profile, Request, Response, SignatureEntry, SignerKey, Statement, StatementFields,
};
use ix_trace_rs::trace;
use security_key::{SecurityKey, TOUCHED, VERIFIED};
use serde_json::json;

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> ix_signet::Result<u64> {
        Ok(self.0)
    }
}

#[test]
#[trace("FR-025-AC-5", "FR-019-AC-2")]
fn a_key_certified_for_verification_never_approves_with_a_touch() {
    let fixture = Fixture::new();
    let base = std::fs::canonicalize(fixture.directory.path()).unwrap();
    let authority = Authority::new(&base, &fixture.tool, 100_000);
    // The policy allows both modes. The certificate decides which one binds.
    let mut policy = authority.policy();
    policy["subjects"][0]["keys"] = json!([
        {"role": "primary", "mode": "yubikey_uv", "declared_class": "yubikey_fido2"},
        {"role": "primary", "mode": "yubikey_touch", "declared_class": "yubikey_fido2"},
    ]);
    authority.write("organisation.json", &policy);

    let device = SecurityKey::new(7);
    let file = base.join("device.pub");
    std::fs::write(&file, format!("{}\n", device.public_key())).unwrap();
    let statement = Statement::try_from(StatementFields {
        signers: vec![SignerKey {
            role: KeyRole::Primary,
            key_type: KeyType::Ed25519Sk,
            fingerprint: fixture.tool.fingerprint(&file).unwrap(),
        }],
        ..fixture.fields()
    })
    .unwrap();
    let request = Request::new(statement, Profile::FullV2).unwrap();
    let response = |flags| {
        let signature = device.sign(
            request.statement().fields().purpose.namespace(),
            &request.signing_bytes().unwrap(),
            flags,
        );
        Response::new(
            request.clone(),
            vec![SignatureEntry {
                role: KeyRole::Primary,
                signature,
            }],
        )
        .unwrap()
    };
    let approves = |serial, mode, flags| {
        let certificate = authority.certify(
            &file,
            &Certificate::software(serial)
                .with("class", "yubikey_fido2")
                .with("mode", mode),
        );
        let authorities = Certificates::open(&authority.directory, &fixture.tool).unwrap();
        let binding = authorities
            .resolve(
                &Credential::Certificate {
                    certificate: &certificate,
                    public_key: &device.public_key(),
                },
                150,
                None,
            )
            .unwrap();
        let receiver = Binding::enrollment(
            &[binding],
            authorities.policy(),
            "operator",
            PurposeKind::CliApproval,
        )
        .unwrap();
        let store = ReplayStore::new(&base.join(format!("replay-{serial}"))).unwrap();
        acceptance::accept(
            &response(flags),
            &receiver,
            &PolicySources::default().select().unwrap(),
            "local",
            &At(150),
            &fixture.tool,
            &store,
        )
        .is_ok_and(|verdict| verdict.accepted())
    };
    assert!(approves(7, "yubikey_touch", TOUCHED));
    assert!(!approves(8, "yubikey_uv", TOUCHED));
    assert!(approves(9, "yubikey_uv", VERIFIED));
}
