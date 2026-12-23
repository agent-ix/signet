// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Certificates as key evidence, from a real `ssh-keygen` authority to an
//! accepted Response. Software keys only; the `PM-` numbers are rows of the
//! path matrix.
#![cfg(unix)]
#[path = "common/certificates.rs"]
mod certificates;
mod common;

use std::path::{Path, PathBuf};

use certificates::{Authority, Certificate, ISSUER, PERSON};
use common::Fixture;
use ix_signet::acceptance::{self, PolicySources, ReceiverClock, SelectedPolicy};
use ix_signet::grading::PurposeKind;
use ix_signet::identity::archive::{Archive, Verifier};
use ix_signet::identity::certificate::{
    install_revocations, Certificates, CertifiedCredential, CertifiedKeys,
};
use ix_signet::identity::evidence::{Binding, Credential, KeyOwnership, NonApproval, Outcome};
use ix_signet::identity::{IdentityPolicy, LocalPolicy, PolicyState, ReceiverEnrollment};
use ix_signet::replay::ReplayStore;
use ix_signet::session::HomeOperation;
use ix_signet::statement::{digest, Response, Statement};
use ix_signet::workflow::{self, CertificatePreview};
use ix_signet::{session, Error, ErrorCode, ErrorLayer};
use ix_trace_rs::trace;
use serde_json::json;

const POLICY: (ErrorCode, ErrorLayer) = (ErrorCode::Policy, ErrorLayer::Policy);
const DIFFERS: (ErrorCode, ErrorLayer) = (ErrorCode::Artifact, ErrorLayer::Policy);
const REPLAYED: (ErrorCode, ErrorLayer) = (ErrorCode::Replay, ErrorLayer::Replay);
const DAY: u64 = 86_400;

struct At(u64);
impl ReceiverClock for At {
    fn now(&self) -> ix_signet::Result<u64> {
        Ok(self.0)
    }
}
fn kind<T: std::fmt::Debug>(result: Result<T, Error>) -> (ErrorCode, ErrorLayer) {
    let error = result.unwrap_err();
    (error.code, error.layer)
}

/// One signer, one authority and the receiver that trusts it.
struct Bench {
    signer: Fixture,
    authority: Authority,
    base: PathBuf,
    public_file: PathBuf,
    public_key: String,
}
impl Bench {
    fn new() -> Self {
        let signer = Fixture::new();
        let base = std::fs::canonicalize(signer.directory.path()).unwrap();
        let authority = Authority::new(&base, &signer.tool, 100_000);
        let public_file = base.join("keys/key.pub");
        let public_key = certificates::line(&public_file);
        Self {
            signer,
            authority,
            base,
            public_file,
            public_key,
        }
    }
    fn certify(&self, how: &Certificate) -> String {
        self.authority.certify(&self.public_file, how)
    }
    fn resolve(&self, certificate: &str, at: u64) -> Result<Binding, NonApproval> {
        self.resolve_as(certificate, &self.public_key, at, None)
    }
    fn resolve_as(
        &self,
        certificate: &str,
        public_key: &str,
        at: u64,
        subject: Option<&str>,
    ) -> Result<Binding, NonApproval> {
        Certificates::open(&self.authority.directory, &self.signer.tool)?.resolve(
            &Credential::Certificate {
                certificate,
                public_key,
            },
            at,
            subject,
        )
    }
    fn keys(&self, certificate: String) -> CertifiedKeys {
        CertifiedKeys::new(
            workflow::signer_enrollment(&self.signer.policy).unwrap(),
            vec![CertifiedCredential {
                certificate,
                public_key: self.public_key.clone(),
            }],
        )
        .unwrap()
    }
    fn handed_over(&self, name: &str, certificate: String) -> PathBuf {
        let path = self.base.join(name);
        std::fs::write(&path, serde_json::to_vec(&self.keys(certificate)).unwrap()).unwrap();
        path
    }
    fn import(
        &self,
        policy: &LocalPolicy,
        file: &Path,
        now: u64,
    ) -> Result<CertificatePreview, Error> {
        workflow::import_certificates(
            policy,
            &self.signer.tool,
            file,
            &self.authority.directory,
            now,
            &digest(&std::fs::read(file).unwrap()),
        )
    }
    fn receiver(&self, certificate: String) -> LocalPolicy {
        let policy = LocalPolicy::new(&self.base.join("receiver"));
        let file = self.handed_over("certified.json", certificate);
        self.import(&policy, &file, 150).unwrap();
        policy
    }
    /// A Response the signer's key made over a statement open from 100 to 200.
    fn response(&self) -> Response {
        self.signer.response(self.signer.statement())
    }
}

#[test]
#[trace("FR-019-AC-1", "FR-019-AC-3", "FR-025-AC-1", "FR-025-AC-4")]
fn a_certificate_resolves_to_every_fact_the_authority_stated() {
    let bench = Bench::new();
    let certificate = bench.certify(&Certificate::software(7));
    let binding = bench.resolve(&certificate, 150).unwrap();
    assert_eq!(binding.provider().organisation, "example");
    assert_eq!(binding.provider().issuer, ISSUER);
    assert_eq!(binding.subject(), PERSON);
    assert_eq!(binding.principal(), "operator");
    assert_eq!(binding.device(), "laptop-1");
    assert_eq!(binding.key().fingerprint, bench.signer.fingerprint());
    assert_eq!(binding.credential_digest(), digest(certificate.as_bytes()));
    // The interval ends with the certificate, before the list does.
    assert_eq!((binding.valid_from(), binding.valid_until()), (100, 86_500));
    for (at, outcome) in [
        (99, Some(Outcome::Invalid)),
        (100, None),
        (86_499, None),
        (86_500, Some(Outcome::Expired)),
    ] {
        let answer = bench.resolve(&certificate, at);
        assert_eq!(answer.err().map(|refused| refused.outcome()), outcome);
    }

    let other_subject = bench.resolve_as(&certificate, &bench.public_key, 150, Some("other"));
    assert_eq!(other_subject.unwrap_err().reasons(), ["another_subject"]);
    let plain = Certificates::open(&bench.authority.directory, &bench.signer.tool)
        .unwrap()
        .resolve(
            &Credential::Key {
                public_key: &bench.public_key,
            },
            150,
            None,
        );
    assert_eq!(plain.unwrap_err().outcome(), Outcome::Unsupported);
}

#[test]
#[trace("FR-025-AC-4", "FR-019-AC-2")]
fn anything_but_the_authoritys_own_layout_refuses() {
    let bench = Bench::new();
    let changed = |change: fn(&mut Certificate)| {
        let mut how = Certificate::software(7);
        change(&mut how);
        bench.certify(&how)
    };
    let layout = "certificate_layout";
    let rows: [(&str, fn(&mut Certificate), &str); 17] = [
        ("host", |how| how.host = true, layout),
        ("no principal", |how| how.principals = None, layout),
        (
            "two principals",
            |how| how.principals = Some("operator,other".into()),
            layout,
        ),
        ("no end", |how| how.valid = None, layout),
        (
            "critical option",
            |how| how.options = vec!["critical:x@example=1".into()],
            layout,
        ),
        (
            "a standard permission",
            |how| how.options = vec!["permit-pty".into()],
            layout,
        ),
        (
            "missing extension",
            |how| drop(how.extensions.remove(2)),
            layout,
        ),
        (
            "unknown extension",
            |how| {
                how.extensions
                    .push(("signet-other@agent-ix.dev".into(), "x".into()));
            },
            layout,
        ),
        (
            "extension of another suffix",
            |how| how.extensions[0].0 = "signet-account-kind@example.dev".into(),
            layout,
        ),
        (
            "value with a line end",
            |how| how.extensions[2].1 = "laptop\n1".into(),
            layout,
        ),
        (
            "unknown mode",
            |how| how.extensions[4].1 = "telepathy".into(),
            layout,
        ),
        (
            "key id of another serial",
            |how| how.key_id = Some("signet-ca/8".into()),
            layout,
        ),
        (
            "key id that imitates lines",
            |how| {
                how.key_id = Some("signet-ca/7\"\n        Serial: 7".into());
            },
            layout,
        ),
        (
            "too long",
            |how| how.valid = Some((100, 2_592_101)),
            "certificate_life",
        ),
        (
            "another issuer",
            |how| how.extensions[3].1 = "https://login.example/realms/other".into(),
            "wrong_issuer",
        ),
        (
            "class of another mode",
            |how| how.extensions[1].1 = "yubikey_fido2".into(),
            "key_not_allowed",
        ),
        (
            "unknown subject",
            |how| how.extensions[6].1 = "operator".into(),
            "unknown_subject",
        ),
    ];
    for (name, change, reason) in rows {
        let refused = bench.resolve(&changed(change), 150).expect_err(name);
        assert_eq!(refused.reasons(), [reason], "{name}");
        assert_eq!(refused.outcome(), Outcome::Invalid, "{name}");
    }

    let certificate = bench.certify(&Certificate::software(7));
    // One changed byte in the authority's signature.
    let mut altered = certificate.clone().into_bytes();
    let at = altered.len() - 12;
    altered[at] = if altered[at] == b'A' { b'B' } else { b'A' };
    let altered = String::from_utf8(altered).unwrap();
    assert_eq!(
        bench.resolve(&altered, 150).unwrap_err().reasons(),
        ["certificate"]
    );
    // The certificate of one key with the line of another.
    let other = certificates::generate(&bench.base.join("other"), "ed25519");
    assert_eq!(
        bench
            .resolve_as(&certificate, &other, 150, None)
            .unwrap_err()
            .reasons(),
        ["certificate_of_another_key"]
    );
    // An authority the receiver's policy does not name.
    let elsewhere = bench.base.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let foreign = Authority::new(&elsewhere, &bench.signer.tool, 100_000)
        .certify(&bench.public_file, &Certificate::software(7));
    assert_eq!(
        bench.resolve(&foreign, 150).unwrap_err().reasons(),
        ["unknown_authority"]
    );
}

#[test]
#[trace("FR-019-AC-2", "FR-025-AC-5")]
fn the_certified_account_kind_and_principal_must_match_the_policy() {
    let bench = Bench::new();
    let service = bench.certify(&Certificate::software(7).with("account-kind", "nonhuman"));
    assert_eq!(
        bench.resolve(&service, 150).unwrap_err().reasons(),
        ["conflicting_account_kind"]
    );
    let mut how = Certificate::software(8);
    how.principals = Some("someone".into());
    assert_eq!(
        bench
            .resolve(&bench.certify(&how), 150)
            .unwrap_err()
            .reasons(),
        ["wrong_principal"]
    );

    // A policy and a certificate that both say "not a person" still give no
    // approver.
    let mut policy = bench.authority.policy();
    policy["subjects"][0]["account_kind"] = json!("nonhuman");
    bench.authority.write("organisation.json", &policy);
    let binding = bench.resolve(&service, 150).unwrap();
    let authorities = Certificates::open(&bench.authority.directory, &bench.signer.tool).unwrap();
    let refused = Binding::enrollment(
        &[binding],
        authorities.policy(),
        "operator",
        PurposeKind::CliApproval,
    );
    assert_eq!(refused.unwrap_err().reasons(), ["not_human"]);
}

/// PM-405, PM-411.
#[test]
#[trace("FR-025-AC-3")]
fn a_receiver_uses_only_a_signed_current_list_that_never_goes_back() {
    let bench = Bench::new();
    let certificate = bench.certify(&Certificate::software(7));
    let list = "revocations-main.json";
    let authority = &bench.authority;
    let reasons = || {
        bench
            .resolve(&certificate, 150)
            .map(drop)
            .map_err(|refused| refused.reasons().to_vec())
    };
    for revoked in [
        "serial: 7\n".to_owned(),
        format!("hash: {}\n", bench.signer.fingerprint()),
    ] {
        authority.write(list, &authority.list(2, 0, DAY, &revoked));
        assert_eq!(reasons(), Err(vec!["revoked"]));
    }
    authority.write(list, &authority.list(2, 0, 150, ""));
    assert_eq!(reasons(), Err(vec!["revocation_list"]));
    authority.write(list, &authority.list(2, 151, DAY, ""));
    assert_eq!(reasons(), Err(vec!["revocation_list_from_the_future"]));

    let signed = authority.list(2, 0, DAY, "");
    for (field, value) in [
        ("number", json!(3)),
        ("next_update", json!(DAY + 1)),
        ("ca", json!(bench.signer.fingerprint())),
    ] {
        let mut altered = signed.clone();
        altered[field] = value;
        authority.write(list, &altered);
        assert_eq!(reasons(), Err(vec!["revocation_list_signature"]), "{field}");
    }
    // Another list's body, and a signature by the signer's own key.
    let mut swapped = signed.clone();
    swapped["krl"] = authority.list(3, 0, DAY, "serial: 7\n")["krl"].clone();
    authority.write(list, &swapped);
    assert_eq!(reasons(), Err(vec!["revocation_list"]));
    let mut unsigned = signed.clone();
    unsigned["signature"] = json!("");
    authority.write(list, &unsigned);
    assert_eq!(reasons(), Err(vec!["revocation_list_signature"]));
    std::fs::remove_file(authority.directory.join(list)).unwrap();
    assert_eq!(reasons(), Err(vec!["no_revocation_list"]));

    // Installing: forward only, and the same list again changes nothing.
    let file = bench.base.join("list.json");
    let install = |document: &serde_json::Value| {
        std::fs::write(&file, serde_json::to_vec(document).unwrap()).unwrap();
        install_revocations(&authority.directory, &file, &bench.signer.tool, 150)
    };
    let second = authority.list(2, 0, DAY, "");
    assert_eq!(install(&second).unwrap().number, 2);
    assert_eq!(install(&second).unwrap().number, 2);
    let installed = std::fs::read(authority.directory.join(list)).unwrap();
    assert_eq!(kind(install(&authority.list(1, 0, DAY, ""))), POLICY);
    assert_eq!(
        kind(install(&authority.list(2, 0, DAY, "serial: 9\n"))),
        POLICY
    );
    assert_eq!(kind(install(&unsigned)), POLICY);
    assert_eq!(
        std::fs::read(authority.directory.join(list)).unwrap(),
        installed
    );
    assert_eq!(
        install(&authority.list(3, 0, DAY, "serial: 7\n"))
            .unwrap()
            .number,
        3
    );
    assert_eq!(reasons(), Err(vec!["revoked"]));
}

/// PM-406.
#[test]
#[trace("FR-014-AC-6", "FR-014-AC-5", "FR-012-AC-1", "FR-007-AC-11")]
fn an_import_previews_then_stores_what_every_use_resolves_again() {
    let bench = Bench::new();
    let file = bench.handed_over("certified.json", bench.certify(&Certificate::software(7)));
    let policy = LocalPolicy::new(&bench.base.join("receiver"));
    let preview = workflow::preview_certificates(
        &policy,
        &bench.signer.tool,
        &file,
        &bench.authority.directory,
        150,
    )
    .unwrap();
    assert!(!preview.imported && !policy.directory().exists());
    assert_eq!(
        (preview.authority.as_str(), preview.subject.as_str()),
        ("main", PERSON)
    );
    assert_eq!(
        preview.purposes,
        [PurposeKind::CliApproval, PurposeKind::Release]
    );
    assert_eq!(preview.valid_until, 86_500);
    assert_eq!(preview.keys[0].fingerprint, bench.signer.fingerprint());

    assert!(bench.import(&policy, &file, 150).unwrap().imported);
    assert!(matches!(policy.observe(), PolicyState::Certified(_)));
    assert_eq!(
        workflow::signer_enrollment(&policy).unwrap(),
        workflow::signer_enrollment(&bench.signer.policy).unwrap()
    );
    for (operation, admission) in workflow::home_offers(&policy) {
        let refused = matches!(
            operation,
            HomeOperation::Enroll | HomeOperation::ImportRequest | HomeOperation::TrustExport
        );
        assert_eq!(admission.is_err(), refused, "{}", operation.as_str());
    }
    // It verifies and never signs, and states no trust without the certificates.
    assert_eq!(kind(policy.snapshot()), POLICY);
    assert_eq!(kind(policy.receiver()), POLICY);
    let resolve = |purpose, now| policy.resolve_receiver(purpose, &At(now), &bench.signer.tool);
    resolve(PurposeKind::CliApproval, 150).unwrap();
    assert_eq!(kind(resolve(PurposeKind::EaApproval, 150)), POLICY);
    assert_eq!(kind(resolve(PurposeKind::CliApproval, 86_500)), POLICY);

    // A changed file, a claim that differs, a used directory.
    let confirmed = workflow::import_certificates(
        &LocalPolicy::new(&bench.base.join("fresh")),
        &bench.signer.tool,
        &file,
        &bench.authority.directory,
        150,
        &digest(b"another file"),
    );
    assert_eq!(kind(confirmed), (ErrorCode::Identity, ErrorLayer::Identity));
    assert_eq!(
        kind(bench.import(&LocalPolicy::new(&bench.base.join("fresh")), &file, 90_000)),
        POLICY
    );
    assert!(!bench.base.join("fresh").exists());
    let used = bench.base.join("used");
    session::private_dir(&used, ErrorLayer::Policy).unwrap();
    std::fs::write(used.join("note"), "x").unwrap();
    assert_eq!(
        kind(bench.import(&LocalPolicy::new(&used), &file, 150)),
        DIFFERS
    );
}

/// PM-407, PM-408.
#[test]
#[trace("FR-014-AC-7")]
fn only_a_later_certificate_of_the_same_identity_replaces_one() {
    let bench = Bench::new();
    let policy = bench.receiver(bench.certify(&Certificate::software(7)));
    let record = policy.directory().join("certified-signer.json");
    let before = std::fs::read(&record).unwrap();
    let import = |name: &str, how: &Certificate| {
        let file = bench.handed_over(name, bench.certify(how));
        bench.import(&policy, &file, 160)
    };
    for (name, how) in [
        ("same end", Certificate::software(8)),
        ("earlier end", Certificate::software(8).valid(100, 1_000)),
        (
            "other device",
            Certificate::software(8)
                .valid(100, 90_000)
                .with("device", "laptop-2"),
        ),
    ] {
        assert_eq!(kind(import(name, &how)), DIFFERS, "{name}");
        assert_eq!(std::fs::read(&record).unwrap(), before, "{name}");
    }
    let refused = Certificate::software(8)
        .valid(100, 90_000)
        .with("subject", "x");
    assert_eq!(kind(import("other subject", &refused)), POLICY);
    assert_eq!(std::fs::read(&record).unwrap(), before);

    import("renewed", &Certificate::software(8).valid(100, 90_000)).unwrap();
    assert_ne!(std::fs::read(&record).unwrap(), before);
    policy
        .resolve_receiver(PurposeKind::CliApproval, &At(89_000), &bench.signer.tool)
        .unwrap();
}

/// PM-409, PM-410.
#[test]
#[trace("FR-025-AC-7", "FR-002-AC-5", "FR-019-AC-2")]
fn trust_that_ended_or_changed_accepts_nothing_and_consumes_nothing() {
    let bench = Bench::new();
    let policy = bench.receiver(bench.certify(&Certificate::software(7).valid(100, 180)));
    let response = bench.response();
    let verifier: SelectedPolicy = PolicySources::default().select().unwrap();
    let replay_home = bench.base.join("replay");
    let accept = |receiver: &ReceiverEnrollment, now: u64| {
        acceptance::accept(
            &response,
            receiver,
            &verifier,
            "local",
            &At(now),
            &bench.signer.tool,
            &ReplayStore::new(&replay_home).unwrap(),
        )
    };
    let resolve = |now| {
        policy
            .resolve_receiver(PurposeKind::CliApproval, &At(now), &bench.signer.tool)
            .unwrap()
    };
    let resolved = resolve(150);
    // The Request is open until 200; the certificate ended at 180.
    assert_eq!(kind(accept(&resolved, 180)), POLICY);
    let reevaluated = acceptance::reevaluate(
        &response,
        &resolved,
        &verifier,
        "local",
        &At(180),
        &bench.signer.tool,
    );
    assert_eq!(kind(reevaluated), POLICY);

    // A list installed after the resolution stops the commit.
    let authority = &bench.authority;
    authority.write("revocations-main.json", &authority.list(2, 0, DAY, ""));
    assert_eq!(kind(accept(&resolved, 160)), POLICY);
    // Nothing was consumed: a fresh resolution accepts once.
    let fresh = resolve(160);
    assert!(accept(&fresh, 160).unwrap().accepted());
    assert_eq!(
        kind(accept(&fresh, 160)),
        (ErrorCode::Replay, ErrorLayer::Replay)
    );
}

#[test]
#[trace("FR-025-AC-7", "FR-002-AC-5")]
fn a_purpose_without_a_nonce_is_checked_at_the_commit_too() {
    let bench = Bench::new();
    let policy = bench.receiver(bench.certify(&Certificate::software(7)));
    let statement = Statement::try_from(bench.signer.release_fields()).unwrap();
    let response = bench.signer.response(statement);
    let resolved = policy
        .resolve_receiver(PurposeKind::Release, &At(150), &bench.signer.tool)
        .unwrap();
    let authority = &bench.authority;
    authority.write("revocations-main.json", &authority.list(2, 0, DAY, ""));
    let verdict = acceptance::accept(
        &response,
        &resolved,
        &PolicySources::default().select().unwrap(),
        "local",
        &At(150),
        &bench.signer.tool,
        &ReplayStore::new(&bench.base.join("replay")).unwrap(),
    );
    assert_eq!(kind(verdict), POLICY);
}

/// PM-413, PM-414.
#[test]
#[trace("FR-019-AC-6", "FR-025-AC-7", "FR-017-AC-6")]
fn a_recorded_decision_is_judged_after_the_certificate_and_the_policy_ended() {
    let bench = Bench::new();
    let keys = bench.keys(bench.certify(&Certificate::software(7).valid(100, 180)));
    let selected = PolicySources::default().select().unwrap();
    let store = ReplayStore::new(&bench.base.join("replay")).unwrap();
    let archive = Archive::new(&bench.base.join("records"), &bench.base.join("anchors")).unwrap();
    let accept = |response: &Response, now| {
        let clock = At(now);
        archive.accept_certified(
            response,
            &keys,
            &bench.authority.directory,
            &Verifier {
                policy: &selected,
                audience: "local",
                clock: &clock,
                tool: &bench.signer.tool,
                replay: &store,
            },
        )
    };
    let response = bench.response();

    // Another person's signature: a verdict, no record.
    let other = bench.response();
    let forged = Response::new(response.request().clone(), other.signatures().to_vec()).unwrap();
    let (verdict, name) = accept(&forged, 150).unwrap();
    assert!(!verdict.accepted() && name.is_none());

    let (verdict, name) = accept(&response, 150).unwrap();
    assert!(verdict.accepted());
    let name = name.unwrap();
    assert_eq!(kind(accept(&response, 151)), REPLAYED);
    assert_eq!(kind(accept(&bench.response(), 180)), POLICY);

    // The certificate is revoked and the receiver's policy is gone. The record
    // still holds what was true at 150.
    let authority = &bench.authority;
    authority.write(
        "revocations-main.json",
        &authority.list(2, 0, DAY, "serial: 7\n"),
    );
    std::fs::remove_file(authority.directory.join("organisation.json")).unwrap();
    let replayed = archive.replay(&name, &bench.signer.tool).unwrap();
    assert_eq!((replayed.recorded_at(), replayed.subject()), (150, PERSON));
    assert_eq!(replayed.principal(), "operator");
    assert_eq!(
        std::fs::read_dir(bench.base.join("records"))
            .unwrap()
            .count(),
        1
    );

    let anchor = bench.base.join("anchors").join(&name["sha256:".len()..]);
    std::fs::remove_file(anchor).unwrap();
    assert_eq!(
        kind(archive.replay(&name, &bench.signer.tool)),
        (ErrorCode::Artifact, ErrorLayer::Policy)
    );
}
