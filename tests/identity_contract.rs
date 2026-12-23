// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The adapter contract, exercised through the scripted provider with a fixed
//! clock and no network. The `PM-` numbers are rows of the path matrix.
#![cfg(unix)]
mod common;

use common::Fixture;
use ix_signet::acceptance::{self, PolicySources, SelectedPolicy};
use ix_signet::grading::PurposeKind;
use ix_signet::identity::archive::{Archive, Verifier};
use ix_signet::identity::evidence::{Binding, Credential, KeyOwnership, NonApproval, Outcome};
use ix_signet::identity::policy::{AccountKind, OrganisationPolicy};
use ix_signet::identity::provider::{ConfiguredProvider, PendingHandle, Poll};
use ix_signet::identity::push::{
    self, KeycloakPush, Polled, Proof, PushProfile, PushReceiver, PushRequest,
};
use ix_signet::identity::scripted::{ScriptedClock, ScriptedProvider, KEYS_SOURCE};
use ix_signet::replay::ReplayStore;
use ix_signet::statement::{Purpose, Statement, StatementFields};
use ix_signet::{ErrorCode, ErrorLayer};
use ix_trace_rs::trace;
use serde_json::{json, Value};

const ISSUER: &str = "https://login.example/realms/signet";
const PERSON: &str = "person-1";
const CLIENT: &str = "signet-push";

type Change = fn(&mut Value);

fn document(capabilities: &Value) -> Value {
    let keys = json!([{"role": "primary", "mode": "software", "declared_class": "software"}]);
    let account = |subject: &str, principal: &str, kind: &str, purposes: Value| {
        json!({
            "issuer": ISSUER,
            "subject": subject,
            "principal": principal,
            "account_kind": kind,
            "classified_by": "staff register",
            "purposes": purposes,
            "keys": keys,
        })
    };
    json!({
        "version": 1,
        "organisation": "example",
        "revision": 7,
        "providers": [{
            "issuer": ISSUER,
            "audience": CLIENT,
            "algorithms": ["EdDSA"],
            "acr": "1",
            "freshness_seconds": 3600,
            "capabilities": capabilities,
        }],
        "authorities": [],
        "subjects": [
            account(PERSON, "operator", "human", json!(["cli_approval", "release"])),
            account("bot-1", "operator", "nonhuman", json!(["cli_approval"])),
            account("agent-1", "operator", "unknown", json!(["cli_approval"])),
            account("person-2", "colleague", "human", json!(["cli_approval"])),
        ],
    })
}
fn load(document: &Value) -> OrganisationPolicy {
    OrganisationPolicy::decode(&serde_json::to_vec(document).unwrap()).unwrap()
}
fn policy() -> OrganisationPolicy {
    load(&document(&json!(["approval"])))
}

/// One receiver with a scripted provider and a fixed clock at 150.
struct Bench {
    signer: Fixture,
    policy: OrganisationPolicy,
    provider: ScriptedProvider,
    clock: ScriptedClock,
}
impl Bench {
    fn new() -> Self {
        Self {
            signer: Fixture::new(),
            policy: policy(),
            provider: ScriptedProvider::new(1),
            clock: ScriptedClock::new(150),
        }
    }
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.signer
            .directory
            .path()
            .canonicalize()
            .unwrap()
            .join(name)
    }
    fn configured(&self) -> ConfiguredProvider<'_> {
        ConfiguredProvider::new(
            &self.policy,
            ISSUER,
            None,
            Some(&self.provider),
            &self.path("started"),
        )
        .unwrap()
    }
    fn request_of(&self, statement: Statement, subject: &str) -> PushRequest {
        PushRequest::new(statement, self.policy.provider_of(ISSUER), subject).unwrap()
    }
    fn request(&self) -> PushRequest {
        self.request_of(self.signer.statement(), PERSON)
    }
    fn receiver(&self) -> PushReceiver<'_> {
        PushReceiver {
            policy: &self.policy,
            audience: "local",
            profile: &PushProfile::SCRIPTED,
        }
    }
    /// A person's approval signed at 150 that ends at 400.
    fn claims(request: &PushRequest) -> Value {
        ScriptedProvider::approval(request, CLIENT, 150, 400)
    }
    fn proof(&self, claims: &Value) -> Result<Proof, NonApproval> {
        Proof::read(
            self.provider.sign(claims),
            self.provider.keys(),
            KEYS_SOURCE,
            &PushProfile::SCRIPTED,
            &self.policy,
            ISSUER,
            150,
        )
    }
    fn store(&self) -> ReplayStore {
        ReplayStore::new(&self.path("replay")).unwrap()
    }
    /// The code, layer and message of the refusal of these claims.
    fn refusal(&self, request: &PushRequest, claims: &Value) -> String {
        let proof = match self.proof(claims) {
            Ok(proof) => proof,
            Err(refused) => return refused.to_string(),
        };
        let error =
            push::accept(request, &proof, self.receiver(), &self.clock, &self.store()).unwrap_err();
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::Policy, ErrorLayer::Policy)
        );
        error.message.into()
    }
    fn accepts(&self, request: &PushRequest, claims: &Value) -> bool {
        self.proof(claims).is_ok_and(|proof| {
            push::accept(request, &proof, self.receiver(), &self.clock, &self.store()).is_ok()
        })
    }
}
fn pending(poll: Result<Poll, NonApproval>) {
    assert!(matches!(poll.unwrap(), Poll::Pending));
}

#[test]
#[trace("FR-019-AC-1")]
fn a_provider_offers_exactly_its_capabilities_and_no_failure_picks_another() {
    let bench = Bench::new();
    let started = bench.path("started");
    let other = ScriptedProvider::new(2);
    let owner = load(&document(&json!(["ownership"])));
    let request = bench.request();
    let line = "ssh-ed25519 AAAA";
    let credential = Credential::Key { public_key: line };

    let ownership =
        ConfiguredProvider::new(&owner, ISSUER, Some(&bench.provider), None, &started).unwrap();
    let refused = ownership.start(&request, &bench.clock).unwrap_err();
    assert_eq!(refused, NonApproval::new(Outcome::Unsupported, "approval"));
    let approval = bench.configured();
    let refused = approval.resolve(&credential, 150, None).unwrap_err();
    assert_eq!(refused, NonApproval::new(Outcome::Unsupported, "ownership"));
    let mut handle = approval.start(&request, &bench.clock).unwrap();
    let refused = ownership
        .poll(&mut handle, &request, &bench.clock)
        .unwrap_err();
    assert_eq!(refused, NonApproval::new(Outcome::Unsupported, "approval"));

    let empty = serde_json::to_vec(&document(&json!([]))).unwrap();
    assert!(OrganisationPolicy::decode(&empty).is_err());
    for (policy, ownership, push) in [
        (&bench.policy, true, true),
        (&bench.policy, true, false),
        (&bench.policy, false, false),
        (&owner, false, false),
        (&owner, true, true),
    ] {
        let ownership = ownership.then_some(&other as &dyn KeyOwnership);
        let push = push.then_some(&other as &dyn push::PushApproval);
        assert!(ConfiguredProvider::new(policy, ISSUER, ownership, push, &started).is_err());
    }
    assert!(ConfiguredProvider::new(
        &bench.policy,
        "https://other.example",
        None,
        Some(&other),
        &started
    )
    .is_err());

    // The failing provider ends the request. The healthy one is never asked.
    bench
        .provider
        .script(Err(NonApproval::new(Outcome::Unavailable, "provider")));
    bench.clock.set(160);
    let refused = approval
        .poll(&mut handle, &request, &bench.clock)
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Unavailable);
    let refused = approval
        .poll(&mut handle, &request, &bench.clock)
        .unwrap_err();
    assert_eq!(refused.reasons(), ["request_ended"]);
    assert_eq!((bench.provider.polls(), other.polls()), (1, 0));
    assert!(other.sent().is_empty());
}

#[test]
#[trace("FR-019-AC-2", "FR-019-AC-3")]
fn ownership_needs_one_authorized_person_for_this_provider_and_instant() {
    let bench = Bench::new();
    let policy = load(&document(&json!(["ownership"])));
    let key = &bench.signer.enrollment.primary().public;
    let line = key.allowed_signers_line.clone();
    let mut fields = line.rsplitn(3, ' ');
    let (blob, name) = (fields.next().unwrap(), fields.next().unwrap());
    let public_key = format!("{name} {blob}");
    let started = bench.path("started");
    let resolve = |provider: &ScriptedProvider, at, subject: Option<&str>| {
        ConfiguredProvider::new(&policy, ISSUER, Some(provider), None, &started)
            .unwrap()
            .resolve(
                &Credential::Key {
                    public_key: &public_key,
                },
                at,
                subject,
            )
    };
    let owned = |accounts: &[(&str, AccountKind)]| {
        let mut provider = ScriptedProvider::new(1);
        for (subject, kind) in accounts {
            provider.own(policy.provider_of(ISSUER), subject, *kind, key, 100, 200);
        }
        provider
    };
    let enroll = |binding: Binding, purpose| {
        Binding::enrollment(&[binding], &policy, "operator", purpose)
            .map(drop)
            .map_err(|refused| refused.reasons()[0])
    };
    let kind = PurposeKind::CliApproval;

    let person = owned(&[(PERSON, AccountKind::Human)]);
    let binding = resolve(&person, 199, Some(PERSON)).unwrap();
    enroll(binding.clone(), kind).unwrap();
    assert_eq!(
        enroll(binding, PurposeKind::EaApproval),
        Err("purpose_not_allowed")
    );
    for (at, subject, outcome) in [
        (99, None, Outcome::Invalid),
        (200, None, Outcome::Expired),
        (150, Some("person-2"), Outcome::Invalid),
    ] {
        assert_eq!(
            resolve(&person, at, subject).unwrap_err().outcome(),
            outcome
        );
    }
    let twice = owned(&[
        (PERSON, AccountKind::Human),
        ("person-2", AccountKind::Human),
    ]);
    assert_eq!(
        resolve(&twice, 150, None).unwrap_err().outcome(),
        Outcome::Ambiguous
    );
    for (subject, stated, reason) in [
        ("bot-1", AccountKind::Nonhuman, "not_human"),
        ("agent-1", AccountKind::Unknown, "not_human"),
        // The evidence and the policy disagree about the account.
        ("bot-1", AccountKind::Human, "not_human"),
        (PERSON, AccountKind::Unknown, "not_human"),
        ("person-2", AccountKind::Human, "wrong_principal"),
        // A renamed account that only looks like the person.
        ("operator", AccountKind::Human, "unknown_subject"),
        (
            "operator@example.org",
            AccountKind::Human,
            "unknown_subject",
        ),
    ] {
        let binding = resolve(&owned(&[(subject, stated)]), 150, None).unwrap();
        let refused = Binding::enrollment(&[binding], &policy, "operator", kind).unwrap_err();
        assert_eq!(refused.reasons(), [reason], "{subject}");
    }
    let mut foreign = ScriptedProvider::new(1);
    let elsewhere = policy.provider_of("https://other.example");
    foreign.own(elsewhere, PERSON, AccountKind::Human, key, 100, 200);
    assert_eq!(
        resolve(&foreign, 150, None).unwrap_err().reasons(),
        ["wrong_provider"]
    );
}

/// Ownership of a key says nothing about a signature.
#[test]
#[trace("FR-019-AC-3")]
fn ownership_never_replaces_the_signature() {
    let bench = Bench::new();
    let policy = load(&document(&json!(["ownership"])));
    let key = &bench.signer.enrollment.primary().public;
    let mut provider = ScriptedProvider::new(1);
    provider.own(
        policy.provider_of(ISSUER),
        PERSON,
        AccountKind::Human,
        key,
        100,
        200,
    );
    let fields = key.allowed_signers_line.rsplitn(3, ' ').collect::<Vec<_>>();
    let public_key = format!("{} {}", fields[1], fields[0]);
    let binding = provider
        .resolve(
            &Credential::Key {
                public_key: &public_key,
            },
            150,
            None,
        )
        .unwrap();
    let receiver =
        Binding::enrollment(&[binding], &policy, "operator", PurposeKind::CliApproval).unwrap();
    let accept = |response| {
        acceptance::accept(
            &response,
            &receiver,
            &PolicySources::default().select().unwrap(),
            "local",
            &bench.clock,
            &bench.signer.tool,
            &bench.store(),
        )
        .unwrap()
        .accepted()
    };
    let other = bench.signer.response(bench.signer.statement());
    let response = bench.signer.response(bench.signer.statement());
    let forged = ix_signet::statement::Response::new(
        response.request().clone(),
        other.signatures().to_vec(),
    )
    .unwrap();
    assert!(!accept(forged));
    assert!(accept(response));
}

#[test]
#[trace("FR-019-AC-4")]
fn start_sends_the_exact_summary_and_details_once_or_nothing() {
    let bench = Bench::new();
    let configured = bench.configured();
    let request = bench.request();
    configured.start(&request, &bench.clock).unwrap();
    let sent = bench.provider.sent();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0.contains("\"cargo check\" in \"/src\" ["));
    assert_eq!(
        sent[0],
        (request.message().into(), request.details().clone())
    );
    let fields = request.request().statement().fields();
    let details = serde_json::to_value(request.details()).unwrap();
    assert_eq!(details["type"], "signet_approval");
    assert_eq!(details["purpose"], "cli_approval");
    assert_eq!(details["audience"], json!(fields.audience));
    assert_eq!(details["nonce"], json!(fields.nonce));

    // Contact may be lost after a start. The person is never asked twice, not
    // even by another process.
    for provider in [&configured, &bench.configured()] {
        let refused = provider.start(&request, &bench.clock).unwrap_err();
        assert_eq!(
            refused,
            NonApproval::new(Outcome::Unavailable, "already_started")
        );
    }

    let with = |change: fn(&mut StatementFields)| {
        let mut fields = bench.signer.fields();
        change(&mut fields);
        Statement::try_from(fields).unwrap()
    };
    // The window: closed before 100 and from 200 on.
    for (now, opens) in [(99, false), (100, true), (199, true), (200, false)] {
        bench.clock.set(now);
        let started = configured.start(&bench.request(), &bench.clock);
        assert_eq!(started.is_ok(), opens, "{now}");
    }
    bench.clock.set(150);
    let count = bench.provider.sent().len();
    let provider = || bench.policy.provider_of(ISSUER);
    let release = Statement::try_from(bench.signer.release_fields()).unwrap();
    let refused = PushRequest::new(release, provider(), PERSON).unwrap_err();
    assert_eq!(refused.reasons(), ["no_nonce_or_expiry"]);
    // 64 characters fit and 65 do not. Nothing is cut or rewritten.
    let long = |length: usize| {
        let mut fields = bench.signer.fields();
        fields.purpose = Purpose::CliApproval {
            command: "c".repeat(length),
            working_directory: "/src".into(),
        };
        PushRequest::new(Statement::try_from(fields).unwrap(), provider(), PERSON)
    };
    let fits = (1..64).take_while(|length| long(*length).is_ok()).count();
    assert_eq!(long(fits).unwrap().message().len(), 64);
    assert_eq!(
        long(fits + 1).unwrap_err(),
        NonApproval::new(Outcome::Unsupported, "message_not_representable")
    );
    for subject in ["bot-1", "agent-1", "person-2", "nobody"] {
        let request = bench.request_of(bench.signer.statement(), subject);
        assert!(configured.start(&request, &bench.clock).is_err());
    }
    let colleague = with(|fields| fields.principal = "colleague".into());
    let request = bench.request_of(colleague, PERSON);
    assert!(configured.start(&request, &bench.clock).is_err());
    assert_eq!(bench.provider.sent().len(), count);
}

#[test]
#[trace("FR-019-AC-4", "FR-019-AC-5")]
fn polling_keeps_the_interval_and_each_slow_down_adds_five_seconds() {
    let bench = Bench::new();
    let configured = bench.configured();
    let request = bench.request();
    let mut handle = configured.start(&request, &bench.clock).unwrap();
    assert_eq!((handle.interval(), handle.next_poll()), (5, 155));
    // The statement ends at 200, before the provider's 300 seconds.
    assert_eq!(handle.expires_at(), 200);

    let mut now = 155;
    for (polls, interval) in [(1, 10), (2, 15), (3, 20)] {
        bench.clock.set(now - 1);
        pending(configured.poll(&mut handle, &request, &bench.clock));
        assert_eq!(bench.provider.polls(), polls - 1, "an early poll was sent");
        bench.provider.script(Ok(Polled::SlowDown));
        bench.clock.set(now);
        pending(configured.poll(&mut handle, &request, &bench.clock));
        assert_eq!(bench.provider.polls(), polls);
        assert_eq!(handle.interval(), interval);
        now += interval;
    }
    // The interval stays after an ordinary pending answer, and the end holds.
    assert_eq!(now, 200);
    bench.clock.set(200);
    let ended = configured
        .poll(&mut handle, &request, &bench.clock)
        .unwrap_err();
    assert_eq!(ended.outcome(), Outcome::Expired);
    assert_eq!(bench.provider.polls(), 3);

    // A denial ends the request, and a handle answers its own request only.
    bench.clock.set(150);
    let (first, second) = (bench.request(), bench.request());
    let mut handle = configured.start(&first, &bench.clock).unwrap();
    bench.clock.set(160);
    let swapped = configured
        .poll(&mut handle, &second, &bench.clock)
        .unwrap_err();
    assert_eq!(swapped.reasons(), ["handle_of_another_request"]);
    bench
        .provider
        .script(Err(NonApproval::new(Outcome::Denied, "person")));
    let denied = configured
        .poll(&mut handle, &first, &bench.clock)
        .unwrap_err();
    assert_eq!(denied.outcome(), Outcome::Denied);
    bench.clock.set(170);
    assert!(configured.poll(&mut handle, &first, &bench.clock).is_err());
    assert_eq!(bench.provider.polls(), 4);
}

fn proof_from(bench: &Bench, handle: &mut PendingHandle, request: &PushRequest) -> Proof {
    match bench.configured().poll(handle, request, &bench.clock) {
        Ok(Poll::Proof(proof)) => *proof,
        other => panic!("the script answers with a token: {other:?}"),
    }
}

#[test]
#[trace("FR-019-AC-5", "FR-019-AC-2", "FR-023-AC-2")]
fn every_claim_must_state_this_transaction_by_this_person() {
    let bench = Bench::new();
    let request = bench.request();
    let good = Bench::claims(&request);
    let changes: [(&str, Change, &str); 21] = [
        (
            "subject",
            |c| c["sub"] = json!("person-2"),
            "another_subject",
        ),
        ("bot", |c| c["sub"] = json!("bot-1"), "another_subject"),
        ("role", |c| c["signet_roles"] = json!([]), "not_human"),
        (
            "issuer",
            |c| c["iss"] = json!("https://other.example"),
            "token_issuer",
        ),
        ("audience", |c| c["aud"] = json!("other"), "token_audience"),
        ("party", |c| c["azp"] = json!("other"), "token_audience"),
        ("type", |c| c["typ"] = json!("Bearer"), "token_type"),
        (
            "no consent",
            |c| c["transaction_consent"] = json!(null),
            "no_consent",
        ),
        (
            "consent",
            |c| c["transaction_consent"] = json!("denied"),
            "no_consent",
        ),
        (
            "no methods",
            |c| c["amr"] = json!(null),
            "authentication_method",
        ),
        (
            "weak method",
            |c| c["amr"] = json!(["pwd"]),
            "authentication_method",
        ),
        (
            "one method",
            |c| c["amr"] = json!(["user"]),
            "authentication_method",
        ),
        (
            "mixed methods",
            |c| c["amr"] = json!(["user", "hwk", 1]),
            "authentication_method",
        ),
        (
            "no message",
            |c| c["approved_message"] = json!(null),
            "message_not_echoed",
        ),
        (
            "message",
            |c| c["approved_message"] = json!("ok"),
            "message_not_echoed",
        ),
        (
            "no details",
            |c| c["authorization_details"] = json!(null),
            "details_not_echoed",
        ),
        (
            "empty details",
            |c| c["authorization_details"] = json!([]),
            "details_not_echoed",
        ),
        (
            "details",
            |c| c["authorization_details"][0]["audience"] = json!("other"),
            "details_not_echoed",
        ),
        (
            "extra detail",
            |c| c["authorization_details"][0]["note"] = json!("x"),
            "details_not_echoed",
        ),
        (
            "two details",
            |c| {
                let one = c["authorization_details"][0].clone();
                c["authorization_details"] = json!([one, one]);
            },
            "details_not_echoed",
        ),
        (
            // What a Keycloak mapper can be told to write: the client's own
            // text, signed, under names that are no echo.
            "client text",
            |c| {
                c["request_message"] = c["approved_message"].take();
                c["signet_tx"] = c["authorization_details"].take();
            },
            "message_not_echoed",
        ),
    ];
    for (name, change, reason) in changes {
        let mut claims = good.clone();
        change(&mut claims);
        let refusal = bench.refusal(&request, &claims);
        assert!(refusal.contains(reason), "{name}: {refusal}");
    }
    // Nothing above used the nonce.
    assert!(bench.accepts(&request, &good));
}

#[test]
#[trace("FR-019-AC-5")]
fn a_proof_answers_one_request_for_one_audience_once() {
    let bench = Bench::new();
    let request = bench.request();
    let proof = bench.proof(&Bench::claims(&request)).unwrap();
    let store = bench.store();
    let accept = |request: &PushRequest, receiver| {
        push::accept(request, &proof, receiver, &bench.clock, &store)
    };
    assert!(accept(&bench.request(), bench.receiver()).is_err());
    let elsewhere = PushReceiver {
        audience: "elsewhere",
        ..bench.receiver()
    };
    assert!(accept(&request, elsewhere).is_err());
    let keycloak = PushReceiver {
        profile: &PushProfile::KEYCLOAK,
        ..bench.receiver()
    };
    let refused = accept(&request, keycloak).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable);

    let results: Vec<_> = std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    push::accept(
                        &request,
                        &proof,
                        bench_receiver(&bench.policy),
                        &ScriptedClock::new(150),
                        &store,
                    )
                })
            })
            .collect();
        attempts.into_iter().map(|a| a.join().unwrap()).collect()
    });
    let accepted: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].subject(), PERSON);
    assert_eq!(accepted[0].principal(), "operator");
    assert_eq!(accepted[0].request_digest(), request.digest());
    assert_eq!(accepted[0].accepted_at(), 150);
    for refused in results.iter().filter_map(|r| r.as_ref().err()) {
        assert_eq!(refused.code, ErrorCode::Replay);
    }
}
fn bench_receiver(policy: &OrganisationPolicy) -> PushReceiver<'_> {
    PushReceiver {
        policy,
        audience: "local",
        profile: &PushProfile::SCRIPTED,
    }
}

/// A push consumes its nonce for every purpose, also where a signature would
/// not.
#[test]
#[trace("FR-019-AC-5")]
fn a_push_is_single_use_for_every_purpose() {
    let bench = Bench::new();
    let statement = Statement::try_from(StatementFields {
        nonce: bench.signer.fields().nonce,
        ..bench.signer.release_fields()
    })
    .unwrap();
    assert!(!statement.fields().purpose.single_use());
    let request = bench.request_of(statement, PERSON);
    let claims = Bench::claims(&request);
    assert!(bench.accepts(&request, &claims));
    assert!(!bench.accepts(&request, &claims));
}

/// PM-413, PM-414.
#[test]
#[trace("FR-019-AC-6")]
fn a_recorded_push_is_judged_again_after_the_provider_rotated_its_key() {
    let bench = Bench::new();
    let selected: SelectedPolicy = PolicySources::default().select().unwrap();
    let store = bench.store();
    let verifier = Verifier {
        policy: &selected,
        audience: "local",
        clock: &bench.clock,
        tool: &bench.signer.tool,
        replay: &store,
    };
    let (records, anchors) = (bench.path("records"), bench.path("anchors"));
    let open = || {
        Archive::new(&records, &anchors)
            .unwrap()
            .with_profile(PushProfile::SCRIPTED)
    };
    assert!(Archive::new(&records, &records.join("inside")).is_err());
    let request = bench.request();
    let proof = bench.proof(&Bench::claims(&request)).unwrap();
    let (accepted, name) = open()
        .accept_push(&request, &proof, &bench.policy, &verifier)
        .unwrap();

    // Years later: the token, the statement and the provider's key are gone.
    bench.clock.set(9_000_000);
    let replayed = open().replay(&name, &bench.signer.tool).unwrap();
    assert_eq!(replayed.recorded_at(), 150);
    assert_eq!(replayed.subject(), accepted.subject());
    assert_eq!(replayed.principal(), "operator");
    assert_eq!(replayed.request_digest(), request.digest());
    assert_eq!(replayed.policy_revision(), 7);
    let keycloak = Archive::new(&records, &anchors).unwrap();
    assert!(keycloak.replay(&name, &bench.signer.tool).is_err());

    // The nonce is used, and the refused second acceptance leaves no record.
    bench.clock.set(151);
    let again = open().accept_push(&request, &proof, &bench.policy, &verifier);
    assert_eq!(again.unwrap_err().code, ErrorCode::Replay);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 1);

    let hex = name.strip_prefix("sha256:").unwrap();
    let anchor = anchors.join(hex);
    let changed: [(&str, Change); 9] = [
        ("decided_at", |r| r["decided_at"] = json!(9_000_000)),
        ("subject kind", |r| {
            r["organisation"]["subjects"][0]["account_kind"] = json!("nonhuman");
        }),
        ("audience", |r| r["evidence"]["audience"] = json!("other")),
        ("subject", |r| r["evidence"]["subject"] = json!("person-2")),
        ("keys", |r| {
            r["evidence"]["provider_keys"]["keys"] = json!([])
        }),
        ("no token", |r| {
            r["evidence"].as_object_mut().unwrap().remove("token");
        }),
        ("no keys", |r| {
            r["evidence"]
                .as_object_mut()
                .unwrap()
                .remove("provider_keys");
        }),
        ("no policy", |r| {
            r.as_object_mut().unwrap().remove("organisation");
        }),
        ("renderer", |r| r["renderer"] = json!("signet/3")),
    ];
    let original = std::fs::read(records.join(format!("{hex}.json"))).unwrap();
    for (what, change) in changed {
        let mut record: Value = serde_json::from_slice(&original).unwrap();
        change(&mut record);
        let bytes = serde_json::to_vec(&record).unwrap();
        // In place, the digest differs.
        std::fs::write(records.join(format!("{hex}.json")), &bytes).unwrap();
        let refused = open().replay(&name, &bench.signer.tool).unwrap_err();
        assert_eq!(
            (refused.code, refused.layer),
            (ErrorCode::Artifact, ErrorLayer::Policy),
            "{what}"
        );
        // Under its own digest it has no anchor, and with a forged anchor the
        // evidence itself refuses.
        let digest = ix_signet::statement::digest(&bytes);
        let own = digest.strip_prefix("sha256:").unwrap();
        for (path, content) in [
            (records.join(format!("{own}.json")), bytes.clone()),
            (anchors.join(own), digest.clone().into_bytes()),
        ] {
            assert!(
                open().replay(&digest, &bench.signer.tool).is_err(),
                "{what}"
            );
            ix_signet::session::write_new(&path, &content, ErrorLayer::Policy).unwrap();
        }
        assert!(
            open().replay(&digest, &bench.signer.tool).is_err(),
            "{what}"
        );
    }
    std::fs::write(records.join(format!("{hex}.json")), &original).unwrap();
    open().replay(&name, &bench.signer.tool).unwrap();
    std::fs::remove_file(anchor).unwrap();
    assert!(open().replay(&name, &bench.signer.tool).is_err());
}

/// The nine cases that every adapter must answer alike.
#[test]
#[trace("FR-019-AC-7", "FR-019-AC-5")]
fn the_scripted_provider_plays_each_named_case_through_the_same_verifier() {
    let bench = Bench::new();
    let configured = bench.configured();
    let store = bench.store();
    // One request through Start, one poll and the verifier at `now`.
    let play = |change: Change, now: u64| {
        bench.clock.set(150);
        let request = bench.request();
        let mut handle = configured.start(&request, &bench.clock).unwrap();
        bench.clock.set(155);
        let mut claims = Bench::claims(&request);
        change(&mut claims);
        bench.provider.answer(&claims);
        let proof = proof_from(&bench, &mut handle, &request);
        bench.clock.set(now);
        let accept = || push::accept(&request, &proof, bench.receiver(), &bench.clock, &store);
        (accept().map(drop), accept().map(drop))
    };
    let reason =
        |played: (ix_signet::Result<()>, ix_signet::Result<()>)| played.0.unwrap_err().message;

    // 1 and 8: a person approves, and the nonce serves once.
    let (first, second) = play(|_| (), 160);
    first.unwrap();
    assert_eq!(second.unwrap_err().code, ErrorCode::Replay);
    // 2: a bot.
    assert!(reason(play(|c| c["signet_roles"] = json!(["bot"]), 160)).contains("not_human"));
    // 3: the token lives until 400 and the statement only until 200.
    play(|_| (), 199).0.unwrap();
    assert!(reason(play(|_| (), 200)).contains("expired"));
    // 4: a login that repeats the text without consent to it.
    let login: Change = |c| c["transaction_consent"] = json!(null);
    assert!(reason(play(login, 160)).contains("no_consent"));
    // 6: no echo.
    let omitted: Change = |c| {
        c.as_object_mut().unwrap().remove("approved_message");
    };
    assert!(reason(play(omitted, 160)).contains("message_not_echoed"));
    // 7: the text with its short code matches and the full digest does not.
    let digest: Change = |c| {
        let stated = c["authorization_details"][0]["statement_digest"]
            .as_str()
            .unwrap();
        let last = if stated.ends_with('0') { "1" } else { "0" };
        let changed = format!("{}{last}", &stated[..stated.len() - 1]);
        c["authorization_details"][0]["statement_digest"] = json!(changed);
    };
    assert!(reason(play(digest, 160)).contains("details_not_echoed"));
    // 5 and 9 have their own tests above: repeated `slow_down` and rotation.

    // A policy names an issuer. It has no word for a profile or an adapter.
    for (place, name) in [("providers", "profile"), ("providers", "adapter")] {
        let mut document = document(&json!(["approval"]));
        document[place][0][name] = json!("scripted");
        let bytes = serde_json::to_vec(&document).unwrap();
        assert!(OrganisationPolicy::decode(&bytes).is_err());
    }
}

/// PM-412.
#[test]
#[trace("FR-023-AC-1", "FR-023-AC-2")]
fn keycloak_refuses_every_push_with_all_its_reasons() {
    const REASONS: [&str; 3] = [
        "message_not_representable",
        "details_not_carried",
        "no_independent_echo",
    ];
    let bench = Bench::new();
    let configured = ConfiguredProvider::new(
        &bench.policy,
        ISSUER,
        None,
        Some(&KeycloakPush),
        &bench.path("started"),
    )
    .unwrap();
    let request = bench.request();
    for _ in 0..2 {
        let refused = configured.start(&request, &bench.clock).unwrap_err();
        assert_eq!(
            refused,
            NonApproval::because(Outcome::Unsupported, &REASONS)
        );
        let error = ix_signet::Error::from(refused);
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::Unavailable, ErrorLayer::Policy)
        );
        for reason in REASONS {
            assert!(error.message.contains(reason));
        }
    }
    // Even a token with every claim a person's approval would have.
    let refused = Proof::read(
        bench.provider.sign(&Bench::claims(&request)),
        bench.provider.keys(),
        KEYS_SOURCE,
        &PushProfile::KEYCLOAK,
        &bench.policy,
        ISSUER,
        150,
    )
    .unwrap_err();
    assert_eq!(refused.reasons(), REASONS);
}

#[test]
#[trace("FR-022-AC-5")]
fn a_proof_and_a_handle_show_no_token() {
    let bench = Bench::new();
    let configured = bench.configured();
    let request = bench.request();
    let mut handle = configured.start(&request, &bench.clock).unwrap();
    assert!(!format!("{handle:?}").contains("handle-sha256"));
    bench.clock.set(155);
    bench.provider.answer(&Bench::claims(&request));
    let proof = proof_from(&bench, &mut handle, &request);
    // Every token of this fixture starts with the same header.
    let token = serde_json::to_string(&bench.provider.sign(&json!({}))).unwrap();
    let header = token.trim_matches('"').split('.').next().unwrap();
    assert!(!format!("{proof:?}").contains(header));
}
