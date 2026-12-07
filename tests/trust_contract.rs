// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Public enrollment hand-over between an approver's and a receiver's
//! directories. Software keys only; the `PM-` numbers are rows of the path
//! matrix.
#![cfg(unix)]
mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::Fixture;
use ix_signet::acceptance::PolicySources;
use ix_signet::enrollment::{EnrollmentRoute, PublicEnrollment};
use ix_signet::identity::{IdentityPolicy, LocalPolicy, PolicyState};
use ix_signet::keys::{default_class, SignerMode};
use ix_signet::statement::{digest, Response, SignatureEntry, MAX_INPUT};
use ix_signet::workflow::{self, Expectation, Receipt, Receiving};
use ix_signet::{session, Error, ErrorCode, ErrorLayer};
use ix_trace_rs::trace;
use serde_json::{json, Value};

const IDENTITY: (ErrorCode, ErrorLayer) = (ErrorCode::Identity, ErrorLayer::Identity);
const INVALID: (ErrorCode, ErrorLayer) = (ErrorCode::Invalid, ErrorLayer::Request);
const POLICY: (ErrorCode, ErrorLayer) = (ErrorCode::Policy, ErrorLayer::Policy);
const DIFFERS: (ErrorCode, ErrorLayer) = (ErrorCode::Artifact, ErrorLayer::Policy);

fn kind<T: std::fmt::Debug>(result: Result<T, Error>) -> (ErrorCode, ErrorLayer) {
    let error = result.unwrap_err();
    (error.code, error.layer)
}
/// Every file below `directory` with its bytes.
fn contents(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    found
}

/// The digest a preview of these bytes would show.
fn previewed(file: &Path) -> String {
    digest(&std::fs::read(file).unwrap())
}

/// An approver with a software signer and its exported public enrollment.
struct HandOver {
    approver: Fixture,
    base: PathBuf,
    file: PathBuf,
    fingerprint: String,
}
impl HandOver {
    fn new() -> Self {
        let approver = Fixture::new();
        let base = std::fs::canonicalize(approver.directory.path()).unwrap();
        let file = base.join("public.json");
        workflow::export_trust(&approver.policy, &file).unwrap();
        let fingerprint = approver.fingerprint().to_owned();
        Self {
            approver,
            base,
            file,
            fingerprint,
        }
    }
    fn expectation(&self) -> Expectation<'_> {
        Expectation {
            fingerprint: &self.fingerprint,
            mode: SignerMode::Software,
            declared_class: default_class(SignerMode::Software),
            companion_fingerprint: None,
        }
    }
    fn receiver(&self, name: &str) -> LocalPolicy {
        LocalPolicy::new(&self.base.join(name))
    }
    fn import(&self, policy: &LocalPolicy, file: &Path) -> ix_signet::Result<()> {
        workflow::import_trust(
            policy,
            &self.approver.tool,
            file,
            &self.expectation(),
            &previewed(file),
        )
        .map(drop)
    }
    /// A copy of the exported file with one value replaced.
    fn changed(&self, name: &str, change: impl FnOnce(&mut Value)) -> PathBuf {
        let mut document: Value =
            serde_json::from_slice(&std::fs::read(&self.file).unwrap()).unwrap();
        change(&mut document);
        let path = self.base.join(name);
        std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        path
    }
}

/// PM-180.
#[test]
#[trace("FR-014-AC-1", "FR-015-AC-6", "FR-013-AC-6")]
fn export_is_public_and_byte_identical() {
    let hand = HandOver::new();
    let before = contents(hand.approver.policy.directory());
    let again = hand.base.join("again.json");
    let public = workflow::export_trust(&hand.approver.policy, &again).unwrap();
    let bytes = std::fs::read(&hand.file).unwrap();
    assert_eq!(bytes, std::fs::read(&again).unwrap());
    assert_eq!(PublicEnrollment::decode(&bytes).unwrap(), public);
    let text = String::from_utf8(bytes).unwrap();
    // No local path, handle or key comment.
    for private in [
        hand.base.display().to_string(),
        "handle".to_owned(),
        "native_identity".to_owned(),
        "fixture".to_owned(),
    ] {
        assert!(!text.contains(&private), "{private}");
    }
    assert_eq!(contents(hand.approver.policy.directory()), before);
}

/// PM-181.
#[test]
#[trace("FR-014-AC-1", "FR-006-AC-9", "FR-012-AC-4")]
fn export_refuses_a_non_signer_policy_or_unusable_path() {
    let hand = HandOver::new();
    let output = hand.base.join("refused.json");
    let verifier = hand.receiver("verifier");
    hand.import(&verifier, &hand.file).unwrap();
    let incomplete = hand.receiver("incomplete");
    session::private_dir(incomplete.directory(), ErrorLayer::Policy).unwrap();
    session::write_new(
        &incomplete.directory().join("allowed-signers"),
        &hand.approver.enrollment.allowed_signers(),
        ErrorLayer::Policy,
    )
    .unwrap();
    let damaged = hand.receiver("damaged");
    session::private_dir(damaged.directory(), ErrorLayer::Policy).unwrap();
    session::write_new(
        &damaged.directory().join("enrollment.json"),
        b"{}",
        ErrorLayer::Policy,
    )
    .unwrap();
    for policy in [hand.receiver("absent"), incomplete, damaged, verifier] {
        assert_eq!(kind(workflow::export_trust(&policy, &output)), POLICY);
        assert!(!output.exists());
    }
    let unusable = (ErrorCode::Invalid, ErrorLayer::Output);
    let existing = std::fs::read(&hand.file).unwrap();
    let link = hand.base.join("link.json");
    std::os::unix::fs::symlink(hand.base.join("nowhere"), &link).unwrap();
    for path in [
        hand.file.clone(),
        link,
        hand.base.join("missing/public.json"),
    ] {
        assert_eq!(
            kind(workflow::export_trust(&hand.approver.policy, &path)),
            unusable,
            "{path:?}"
        );
    }
    assert_eq!(std::fs::read(&hand.file).unwrap(), existing);
}

/// PM-182: the preview writes nothing, the import makes a verifier that
/// accepts the approver's signature, and repeating it writes nothing.
#[test]
#[trace("FR-014-AC-2", "FR-014-AC-3", "FR-014-AC-4", "FR-014-AC-5")]
fn import_writes_a_verifier_policy() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    let preview = workflow::preview_trust(
        &receiver,
        &hand.approver.tool,
        &hand.file,
        &hand.expectation(),
    )
    .unwrap();
    assert!(!preview.imported && !receiver.directory().exists());
    assert_eq!(preview.principal, "operator");
    let [key] = preview.keys.as_slice() else {
        panic!("one key");
    };
    assert_eq!(key.fingerprint, hand.fingerprint);
    assert_eq!(key.tier, key.key_type.tier());
    assert!(key.promise.contains("no user presence"), "{}", key.promise);
    assert!(key.promise.contains("declaration"), "{}", key.promise);

    assert_eq!(preview.digest, previewed(&hand.file));
    let imported = workflow::import_trust(
        &receiver,
        &hand.approver.tool,
        &hand.file,
        &hand.expectation(),
        &preview.digest,
    )
    .unwrap();
    assert!(imported.imported);
    assert!(matches!(receiver.observe(), PolicyState::Verifier(_)));
    let written = contents(receiver.directory());
    hand.import(&receiver, &hand.file).unwrap();
    assert_eq!(contents(receiver.directory()), written);

    // The receiver verifies a response of that signer with this policy.
    let mut session = hand.approver.request();
    hand.approver.sign_session(&mut session).unwrap();
    let response: Response = workflow::response(&session).unwrap();
    let signature: &SignatureEntry = &response.signatures()[0];
    assert!(signature
        .signature
        .starts_with("-----BEGIN SSH SIGNATURE-----"));
    let sources = PolicySources::default();
    let verdict = workflow::receive(
        Receiving {
            home: &hand.base.join("receiver-home"),
            policy: &receiver,
            verifier: &sources,
            audience: "local",
        },
        &hand.approver.tool,
        &response,
        Receipt::Accept,
    )
    .unwrap();
    assert!(verdict.accepted());
}

/// PM-183.
#[test]
#[trace("FR-014-AC-2", "FR-012-AC-4")]
fn a_mismatch_writes_nothing() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    let other = Fixture::new();
    let wrong = other.fingerprint().to_owned();
    for expectation in [
        Expectation {
            fingerprint: &wrong,
            ..hand.expectation()
        },
        Expectation {
            mode: SignerMode::YubikeyTouch,
            ..hand.expectation()
        },
        Expectation {
            declared_class: default_class(SignerMode::YubikeyTouch),
            ..hand.expectation()
        },
    ] {
        for result in [
            workflow::preview_trust(&receiver, &hand.approver.tool, &hand.file, &expectation),
            workflow::import_trust(
                &receiver,
                &hand.approver.tool,
                &hand.file,
                &expectation,
                &previewed(&hand.file),
            ),
        ] {
            assert_eq!(kind(result), IDENTITY);
        }
        assert!(!receiver.directory().exists());
    }
    // The file states a fingerprint its own key does not have, and the
    // receiver expects that statement: the tool's reading decides.
    let stated = hand.changed("stated.json", |document| {
        document["keys"][0]["fingerprint"] = json!(wrong);
    });
    let expectation = Expectation {
        fingerprint: &wrong,
        ..hand.expectation()
    };
    assert_eq!(
        kind(workflow::import_trust(
            &receiver,
            &hand.approver.tool,
            &stated,
            &expectation,
            &previewed(&stated),
        )),
        IDENTITY
    );
    assert!(!receiver.directory().exists());
}

/// PM-184.
#[test]
#[trace("FR-014-AC-2", "FR-015-AC-6")]
fn an_unknown_field_oversize_or_noncanonical_line_writes_nothing() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    let line = hand
        .approver
        .enrollment
        .primary()
        .public
        .allowed_signers_line
        .clone();
    let with_line = |name: &str, line: String| {
        hand.changed(name, |document| {
            document["keys"][0]["allowed_signers_line"] = json!(line);
        })
    };
    let hostile = [
        hand.changed("field.json", |document| document["extra"] = json!(1)),
        hand.changed("version.json", |document| document["version"] = json!(1)),
        with_line("comment.json", format!("{line} somebody@host")),
        with_line(
            "option.json",
            line.replacen("namespaces=", "cert-authority,namespaces=", 1),
        ),
        with_line("principal.json", line.replacen("operator", "intruder", 1)),
    ];
    for file in hostile {
        assert_eq!(kind(hand.import(&receiver, &file)), INVALID, "{file:?}");
        assert!(!receiver.directory().exists());
    }
    let large = hand.base.join("large.json");
    std::fs::write(&large, vec![b' '; MAX_INPUT + 1]).unwrap();
    assert_eq!(
        kind(hand.import(&receiver, &large)),
        (ErrorCode::Oversized, ErrorLayer::Request)
    );
    assert!(!receiver.directory().exists());
}

/// PM-186.
#[test]
#[trace("FR-014-AC-4")]
fn different_content_is_never_overwritten() {
    let hand = HandOver::new();
    let other = HandOver::new();
    // A verifier of another signer.
    let receiver = hand.receiver("receiver");
    other.import(&receiver, &other.file).unwrap();
    let before = contents(receiver.directory());
    assert_eq!(kind(hand.import(&receiver, &hand.file)), DIFFERS);
    assert_eq!(contents(receiver.directory()), before);
    // An unfinished pair of another signer.
    let unfinished = hand.receiver("unfinished");
    session::private_dir(unfinished.directory(), ErrorLayer::Policy).unwrap();
    session::write_new(
        &unfinished.directory().join("allowed-signers"),
        &other.approver.enrollment.allowed_signers(),
        ErrorLayer::Policy,
    )
    .unwrap();
    assert_eq!(kind(hand.import(&unfinished, &hand.file)), DIFFERS);
    assert!(!unfinished.directory().join("trusted-signer.json").exists());
    // A signer policy is never turned into a verifier.
    let signer = contents(other.approver.policy.directory());
    assert_eq!(
        kind(hand.import(&other.approver.policy, &hand.file)),
        POLICY
    );
    assert_eq!(contents(other.approver.policy.directory()), signer);
}

/// PM-187.
#[test]
#[trace("FR-014-AC-3", "FR-012-AC-4")]
fn a_verifier_policy_never_signs_enrolls_or_publishes() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    hand.import(&receiver, &hand.file).unwrap();
    let before = contents(receiver.directory());
    let root = hand.base.join("receiver-home/sessions");
    let request = ix_signet::statement::Request::new(
        hand.approver.live(),
        ix_signet::statement::Profile::FullV2,
    )
    .unwrap();
    assert_eq!(
        kind(workflow::import_request(&root, &hand.approver.tool, &receiver, request).map(drop)),
        POLICY
    );
    let plan = EnrollmentRoute::new(SignerMode::Software)
        .plan("operator")
        .unwrap();
    assert_eq!(
        kind(
            workflow::begin_enrollment(&root, &hand.approver.tool, &plan, &receiver, None)
                .map(drop)
        ),
        POLICY
    );
    let signing = hand.approver.request();
    assert_eq!(
        kind(workflow::prepare_sign(&signing, &hand.approver.tool, &receiver).map(drop)),
        POLICY
    );
    assert!(!root.exists());
    assert_eq!(contents(receiver.directory()), before);
}

/// PM-189: a missing or extra expectation, and a never-sole primary alone.
#[test]
#[trace("FR-014-AC-2", "FR-015-AC-2")]
fn expectations_must_name_every_key_and_no_other() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    let extra = Expectation {
        companion_fingerprint: Some(&hand.fingerprint),
        ..hand.expectation()
    };
    assert_eq!(
        kind(workflow::import_trust(
            &receiver,
            &hand.approver.tool,
            &hand.file,
            &extra,
            &previewed(&hand.file),
        )),
        IDENTITY
    );
    // A dual file with no expectation for its companion. Its keys are never
    // read: the expectations are compared first.
    let namespaces = ix_signet::statement::NAMESPACES.join(",");
    let line = |name: &str| format!("operator namespaces=\"{namespaces}\" {name} AAAA");
    let primary = format!("SHA256:{}A", "P".repeat(42));
    let companion = format!("SHA256:{}A", "C".repeat(42));
    let key = |role: &str, mode: &str, key_type: &str, class: &str, print: &str, name: &str| {
        json!({"role": role, "mode": mode, "key_type": key_type, "declared_class": class,
               "fingerprint": print, "allowed_signers_line": line(name)})
    };
    let native_class = "windows_hello_tpm";
    let never_sole = key(
        "primary",
        "yubikey_touch",
        "ecdsa_sk",
        native_class,
        &primary,
        "sk-ecdsa-sha2-nistp256@openssh.com",
    );
    let beside = key(
        "companion",
        "software",
        "mldsa44_ed25519",
        "software",
        &companion,
        "ssh-mldsa44-ed25519",
    );
    let write = |name: &str, keys: Vec<Value>| {
        hand.changed(name, |document| document["keys"] = Value::Array(keys))
    };
    let expectation = Expectation {
        fingerprint: &primary,
        mode: SignerMode::YubikeyTouch,
        declared_class: serde_json::from_value(json!(native_class)).unwrap(),
        companion_fingerprint: None,
    };
    let dual = write("dual.json", vec![beside, never_sole.clone()]);
    let alone = write("alone.json", vec![never_sole]);
    for (file, refused) in [(dual, IDENTITY), (alone, INVALID)] {
        assert_eq!(
            kind(workflow::import_trust(
                &receiver,
                &hand.approver.tool,
                &file,
                &expectation,
                &previewed(&file),
            )),
            refused,
            "{file:?}"
        );
    }
    assert!(!receiver.directory().exists());
}

/// PM-249: the file is replaced between the preview and the confirmation by one
/// that passes every other check. Only the previewed bytes are written.
#[test]
#[trace("FR-014-AC-5", "FR-014-AC-2")]
fn a_file_changed_since_the_preview_writes_nothing() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    let preview = || {
        workflow::preview_trust(
            &receiver,
            &hand.approver.tool,
            &hand.file,
            &hand.expectation(),
        )
        .unwrap()
    };
    let shown = preview();
    rename_principal(&hand.file, "intruder");
    // The replacement is a valid file for the same keys.
    assert_eq!(preview().principal, "intruder");
    let result = workflow::import_trust(
        &receiver,
        &hand.approver.tool,
        &hand.file,
        &hand.expectation(),
        &shown.digest,
    );
    assert_eq!(kind(result), IDENTITY);
    assert!(!receiver.directory().exists());
}

/// Rewrite a public enrollment for another principal, keys unchanged.
fn rename_principal(file: &Path, principal: &str) {
    let text = std::fs::read_to_string(file).unwrap();
    let mut document: Value = serde_json::from_str(&text).unwrap();
    let line = document["keys"][0]["allowed_signers_line"]
        .as_str()
        .unwrap()
        .replacen("operator", principal, 1);
    document["keys"][0]["allowed_signers_line"] = json!(line);
    document["principal"] = json!(principal);
    std::fs::write(file, serde_json::to_vec(&document).unwrap()).unwrap();
}

/// PM-250: a directory that holds anything an import does not leave is refused
/// untouched; an empty one and a stopped import's leftovers are not.
#[test]
#[trace("FR-014-AC-2", "FR-014-AC-4")]
fn only_a_fresh_or_partly_imported_directory_is_taken() {
    let hand = HandOver::new();
    let private = |policy: &LocalPolicy| {
        session::private_dir(policy.directory(), ErrorLayer::Policy).unwrap();
    };
    let used = hand.receiver("used");
    private(&used);
    std::fs::write(used.directory().join("known_hosts"), "unrelated").unwrap();
    let nested = hand.receiver("nested");
    private(&nested);
    std::fs::create_dir(nested.directory().join("lock")).unwrap();
    // A finished import beside a file added later.
    let added = hand.receiver("added");
    hand.import(&added, &hand.file).unwrap();
    std::fs::write(added.directory().join("notes"), "unrelated").unwrap();
    for policy in [&used, &nested, &added] {
        let before = contents(policy.directory());
        assert_eq!(kind(hand.import(policy, &hand.file)), DIFFERS);
        assert_eq!(contents(policy.directory()), before);
    }

    let empty = hand.receiver("empty");
    private(&empty);
    hand.import(&empty, &hand.file).unwrap();
    assert!(matches!(empty.observe(), PolicyState::Verifier(_)));
    // What a killed writer leaves: the first file, the lock and a staged file.
    let stopped = hand.receiver("stopped");
    hand.import(&stopped, &hand.file).unwrap();
    std::fs::remove_file(stopped.directory().join("trusted-signer.json")).unwrap();
    std::fs::write(stopped.directory().join(".signet-staged-killed"), "half").unwrap();
    hand.import(&stopped, &hand.file).unwrap();
    assert!(matches!(stopped.observe(), PolicyState::Verifier(_)));
}

/// A signer or verifier directory written with a line that lacks the
/// second-signature namespace is not a policy.
#[test]
#[trace("FR-015-AC-6")]
fn a_policy_whose_lines_lack_the_second_signature_namespace_is_not_read() {
    let hand = HandOver::new();
    let receiver = hand.receiver("receiver");
    hand.import(&receiver, &hand.file).unwrap();
    let without = |text: String| {
        assert!(text.contains(",engineering-assurance-second-signature"));
        text.replace(",engineering-assurance-second-signature", "")
    };
    let rewrite = |path: PathBuf| {
        let text = without(std::fs::read_to_string(&path).unwrap());
        std::fs::write(path, text).unwrap();
    };
    // The signer record stays bound to the rewritten lines, so only the line
    // itself can refuse.
    let signer = hand.approver.policy.directory();
    let lines = signer.join("allowed-signers");
    let old = without(std::fs::read_to_string(&lines).unwrap());
    std::fs::write(&lines, &old).unwrap();
    let record = signer.join("enrollment.json");
    let mut document: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    document["allowed_signers_digest"] = json!(ix_signet::statement::digest(old.as_bytes()));
    std::fs::write(&record, without(document.to_string())).unwrap();
    let refused = hand.approver.policy.snapshot().map(drop);
    assert_eq!(kind(refused), POLICY);

    rewrite(receiver.directory().join("allowed-signers"));
    rewrite(receiver.directory().join("trusted-signer.json"));
    assert_eq!(kind(receiver.receiver().map(drop)), POLICY);
}
