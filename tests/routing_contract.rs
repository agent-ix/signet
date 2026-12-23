// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Approval routing between two homes: the exchange documents, the waiting
//! command, and what the person's device lets in. Software keys only; security
//! keys, `ssh` and the terminal dialogue with them are in the harness.
#![cfg(unix)]
mod common;
#[path = "common/routing.rs"]
mod routing;

use std::cell::Cell;
use std::path::PathBuf;
use std::process::Command;

use common::Fixture;
use ix_signet::acceptance::ReceiverClock;
use ix_signet::routing::inbox::{
    Choice, EntryState, Held, Inbox, Question, MAX_ADMISSIONS, MAX_UNDECIDED,
};
use ix_signet::routing::{Decision, Delivery, ExchangeReply, Name};
use ix_signet::session::lock_file;
use ix_signet::statement::{
    digest, Profile, Purpose, Request, Response, SignatureEntry, Statement, StatementFields,
};
use ix_signet::{ErrorCode, ErrorLayer};
use ix_trace_rs::trace;
use routing::{
    answer, command_at, ended, file_link, request_id, until, Ended, Pair, COMMAND, DIRECTORY,
};
use serde_json::{json, Value};

fn outcome(ended: &Ended) -> &str {
    ended.payload.as_ref().unwrap()["outcome"].as_str().unwrap()
}
/// Code and layer of the last diagnostic on stderr.
fn refusal(ended: &Ended) -> String {
    assert!(ended.payload.is_none(), "a refusal carries a payload");
    let last: Value = serde_json::from_str(ended.stderr.lines().last().unwrap()).unwrap();
    format!(
        "{}/{}",
        last["code"].as_str().unwrap(),
        last["layer"].as_str().unwrap()
    )
}
fn wait(pair: &Pair, request: &Request) -> Ended {
    pair.run(&[
        "--json",
        "approval",
        "wait",
        "--request",
        request_id(request),
    ])
}
/// End the waiting process as a crash would, leaving its request open.
fn crash(mut child: std::process::Child) {
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
#[trace("FR-027-AC-1")]
fn an_exchange_document_is_strict_and_refuses_whole() {
    let pair = Pair::new();
    let (child, request) = pair.ask("300");
    let request = serde_json::to_value(&request).unwrap();
    let reply = |count: usize| json!({"version": 1, "requests": vec![&request; count]});
    ExchangeReply::decode(reply(16).to_string().as_bytes(), false).unwrap();
    let mut delivered = reply(1);
    delivered["delivery"] = json!("busy");
    ExchangeReply::decode(delivered.to_string().as_bytes(), true).unwrap();
    let mut unknown = reply(1);
    unknown["extra"] = json!(1);
    let mut word = reply(1);
    word["delivery"] = json!("approved");
    let huge = format!("{}{}", reply(1), " ".repeat(1_048_576));
    for (bytes, answered) in [
        (reply(17).to_string(), false),
        (reply(1).to_string(), true),
        (delivered.to_string(), false),
        (unknown.to_string(), false),
        (word.to_string(), true),
        (json!({"version": 2, "requests": []}).to_string(), false),
        (r#"{"version":1,"requests":[],"requests":[]}"#.into(), false),
        (r#"{"version":1}"#.into(), false),
        (huge.clone(), false),
    ] {
        let refused = ExchangeReply::decode(bytes.as_bytes(), answered).unwrap_err();
        assert_eq!(refused.layer, ErrorLayer::Request);
    }

    let record = pair.asker().join(format!(
        "outbox/{}.json",
        request["statement"]["request_id"].as_str().unwrap()
    ));
    let before = std::fs::read(&record).unwrap();
    for document in [
        r#"{"version":2}"#.to_owned(),
        r#"{"version":1,"extra":1}"#.into(),
        r#"{"version":1,"version":1}"#.into(),
        r#"{"version":1,"answer":{}}"#.into(),
        "{}".into(),
        String::new(),
        huge,
    ] {
        let served = pair.serve(document.as_bytes());
        assert_eq!(served.code, 3);
        assert!(refusal(&served).ends_with("/request"));
        assert_eq!(std::fs::read(&record).unwrap(), before);
    }
    let served = pair.serve(br#"{"version":1}"#);
    assert_eq!((served.code, served.stderr.as_str()), (0, ""));
    assert_eq!(served.payload.unwrap(), reply(1));
    crash(child);
}

#[test]
#[trace(
    "FR-027-AC-2",
    "FR-028-AC-1",
    "FR-028-AC-2",
    "FR-029-AC-1",
    "FR-029-AC-5"
)]
fn each_outcome_has_its_exit_code_and_one_payload() {
    let pair = Pair::new();
    let mut ends = Vec::new();
    for (decision, code, word) in [
        (Decision::Approve, 0, "approved"),
        (Decision::Deny, 10, "denied"),
    ] {
        let (child, request) = pair.ask("300");
        let signed = answer(&pair.device, &request, decision);
        assert_eq!(pair.deliver(signed), Delivery::Stored);
        let end = ended(child);
        assert_eq!((end.code, outcome(&end)), (code, word));
        ends.push((end, request));
    }
    // Nobody answers, and an answer after the window is no answer.
    let (child, request) = pair.ask("5");
    let late = answer(&pair.device, &request, Decision::Approve);
    let end = ended(child);
    assert_eq!((end.code, outcome(&end)), (11, "no_answer"));
    assert_eq!(end.payload.as_ref().unwrap()["reason"], "expired");
    assert_eq!(pair.deliver(late), Delivery::NotWaiting);
    ends.push((end, request));

    for (end, request) in &ends {
        let payload = end.payload.as_ref().unwrap();
        assert_eq!(payload["version"], 1);
        assert_eq!(payload["request_id"], request_id(request));
        assert_eq!(
            payload["request_digest"],
            digest(&request.signing_bytes().unwrap())
        );
        // The word a script could match stands only in an approval.
        assert_eq!(payload.get("verdict").is_some(), end.code == 0);
        assert_eq!(payload.to_string().contains("approved"), end.code == 0);
        for line in end.stderr.lines() {
            let status: Value = serde_json::from_str(line).unwrap();
            assert_eq!(status["request_id"], request_id(request));
            assert_eq!(status["approver"], "phone");
            assert_eq!(
                status["expires_at"],
                json!(request.statement().fields().expires_at)
            );
        }
        for hidden in ["marker", "SIGNET / v2"] {
            assert!(!end.stderr.contains(hidden), "{}", end.stderr);
        }
        // Closed: no later wait returns a result again.
        let again = wait(&pair, request);
        assert_eq!(
            (again.code, refusal(&again).as_str()),
            (2, "interrupted/session")
        );
    }

    let plain = pair.run(&[
        "approval",
        "request",
        "--command",
        COMMAND,
        "--working-directory",
        DIRECTORY,
        "--audience",
        "builder",
        "--lifetime",
        "1",
    ]);
    assert_eq!(plain.code, 11);
    assert!(plain.stderr.contains("approver phone"), "{}", plain.stderr);
    assert!(plain.stderr.contains("no answer: expired"));
    assert!(!plain.stderr.contains("marker"));
}

#[test]
#[trace("FR-028-AC-3", "FR-029-AC-2", "FR-029-AC-5")]
fn no_bad_answer_ends_a_wait_and_a_good_one_still_does() {
    let pair = Pair::new();
    let stranger = Fixture::new();
    let (child, request) = pair.ask("300");
    let (other_child, other) = pair.ask("300");
    crash(other_child);

    // Another request, and this request with one changed field: never stored.
    let mut fields: StatementFields = request.statement().clone().into();
    fields.purpose = Purpose::CliApproval {
        command: format!("{COMMAND} --all"),
        working_directory: DIRECTORY.into(),
    };
    let changed = Request::new(fields.try_into().unwrap(), Profile::FullV2).unwrap();
    for decision in Decision::ALL {
        assert_eq!(
            pair.deliver(answer(&pair.device, &changed, decision)),
            Delivery::Mismatched
        );
    }

    let approval = answer(&pair.device, &request, Decision::Approve);
    let resigned = |signed: &Request, signature: String| {
        let role = approval.signatures()[0].role;
        Response::new(signed.clone(), vec![SignatureEntry { role, signature }]).unwrap()
    };
    let signature = approval.signatures()[0].signature.clone();
    // The stranger's key signs under a policy that names the person's key.
    let forged = {
        let payload = stranger.directory.path().join("payload");
        std::fs::write(&payload, request.signing_bytes().unwrap()).unwrap();
        let namespace = request.statement().fields().purpose.namespace();
        let handle = &stranger.enrollment.primary().handle;
        assert_eq!(
            common::sign(&stranger.tool, handle, &payload, namespace).unwrap(),
            Some(0)
        );
        std::fs::read_to_string(payload.with_extension("sig")).unwrap()
    };
    let other_signature = answer(&pair.device, &other, Decision::Approve).signatures()[0]
        .signature
        .clone();
    for (name, bad) in [
        ("another key", resigned(&request, forged)),
        ("another request", resigned(&request, other_signature)),
        (
            "an approval passed off as a denial",
            resigned(&request.denial().unwrap(), signature.clone()),
        ),
        ("no signature", resigned(&request, "unsigned".into())),
    ] {
        assert_eq!(pair.deliver(bad), Delivery::Stored, "{name}");
        // Judged and refused: the request is listed again.
        until(name, || pair.listed().contains(&request).then_some(()));
    }
    assert_eq!(pair.deliver(approval), Delivery::Stored);
    let end = ended(child);
    assert_eq!((end.code, outcome(&end)), (0, "approved"));
    let last = &end.payload.unwrap()["last_refusal"];
    assert!(last["code"].is_string() && last["layer"].is_string());
}

#[test]
#[trace("FR-028-AC-4")]
fn an_approval_is_returned_at_most_once() {
    let pair = Pair::new();
    let (child, request) = pair.ask("300");
    crash(child);
    let signed = answer(&pair.device, &request, Decision::Approve);
    assert_eq!(pair.deliver(signed), Delivery::Stored);
    let start = || {
        pair.command(&[
            "--json",
            "approval",
            "wait",
            "--request",
            request_id(&request),
        ])
        .spawn()
        .unwrap()
    };
    let (first, second) = (start(), start());
    let mut codes = [ended(first), ended(second)].map(|end| {
        assert_eq!(end.payload.is_some(), end.code == 0);
        end.code
    });
    codes.sort_unstable();
    assert_eq!(codes, [0, 2]);

    // The same signature already accepted by `verify`: one nonce for both.
    let (child, request) = pair.ask("300");
    crash(child);
    let signed = answer(&pair.device, &request, Decision::Approve);
    let file = pair.asker().join("response.json");
    std::fs::write(&file, serde_json::to_vec(&signed).unwrap()).unwrap();
    let policy = pair.asker().join("approvers/phone");
    let verified = pair.run(&[
        "--json",
        "--policy",
        policy.to_str().unwrap(),
        "verify",
        "--audience",
        "builder",
        "--response",
        file.to_str().unwrap(),
    ]);
    assert_eq!(verified.code, 0, "{}", verified.stderr);
    pair.deliver(signed);
    let consumed = wait(&pair, &request);
    assert_eq!(
        (consumed.code, refusal(&consumed).as_str()),
        (2, "replay/replay")
    );
    let again = wait(&pair, &request);
    assert_eq!(refusal(&again), "interrupted/session");
}

#[test]
#[trace("FR-028-AC-5", "FR-028-AC-7")]
fn a_request_that_cannot_be_asked_leaves_nothing() {
    let pair = Pair::new();
    let ask = |extra: &[&str]| {
        let mut arguments = vec![
            "--json",
            "approval",
            "request",
            "--command",
            COMMAND,
            "--working-directory",
            DIRECTORY,
            "--audience",
            "builder",
        ];
        arguments.extend(extra);
        let end = pair.run(&arguments);
        let refused = refusal(&end);
        assert!(!pair.asker().join("outbox").exists(), "{extra:?}");
        (end.code, refused)
    };
    let policy = (2, "policy/policy".to_owned());
    let invalid = (3, "invalid/request".to_owned());
    assert_eq!(ask(&["--approver", "tablet"]), policy);
    for name in ["", "../phone", "Phone", ".phone", "a/b", &"a".repeat(65)] {
        assert_eq!(ask(&["--approver", name]), invalid, "{name}");
        assert!(name.parse::<Name>().is_err());
    }
    for lifetime in ["0", "3601", "ten", "-1", "18446744073709551615"] {
        assert_eq!(ask(&["--lifetime", lifetime]), invalid, "{lifetime}");
    }
    // A signer policy: this machine would hold the key that answers.
    let approvers = pair.asker().join("approvers");
    common::write_policy(&approvers.join("self"), &Fixture::new().enrollment);
    assert_eq!(ask(&["--approver", "self"]), policy);
    // Two directories and no name.
    assert_eq!(ask(&[]), policy);
    std::fs::remove_dir_all(&approvers).unwrap();
    assert_eq!(ask(&[]), policy);
}

#[test]
#[trace("FR-028-AC-6")]
fn a_local_failure_keeps_the_answer_for_a_later_wait() {
    let pair = Pair::new();
    let (child, request) = pair.ask("300");
    crash(child);
    pair.deliver(answer(&pair.device, &request, Decision::Approve));
    let id = request_id(&request);

    let broken = pair.asker().join("broken.json");
    std::fs::write(&broken, "{}").unwrap();
    let end = pair.run(&[
        "--json",
        "--verifier-policy",
        broken.to_str().unwrap(),
        "approval",
        "wait",
        "--request",
        id,
    ]);
    assert!(refusal(&end).ends_with("/policy"), "{}", end.stderr);

    let replay = pair.asker().join("replay");
    ix_signet::session::private_dir(&replay, ErrorLayer::Replay).unwrap();
    let held = lock_file(&replay.join("lock"), ErrorLayer::Replay).unwrap();
    assert_eq!(refusal(&wait(&pair, &request)), "locked/replay");
    drop(held);

    let end = wait(&pair, &request);
    assert_eq!((end.code, outcome(&end)), (0, "approved"));
}

#[test]
#[trace("FR-028-AC-8", "FR-029-AC-5")]
fn an_interrupt_withdraws_and_a_kill_does_not() {
    let pair = Pair::new();
    let (child, request) = pair.ask("300");
    let interrupted = Command::new("/bin/kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(interrupted.success());
    let end = ended(child);
    assert_eq!((end.code, outcome(&end)), (11, "no_answer"));
    assert_eq!(end.payload.as_ref().unwrap()["reason"], "withdrawn");
    assert!(pair.listed().is_empty());
    let late = answer(&pair.device, &request, Decision::Approve);
    assert_eq!(pair.deliver(late), Delivery::NotWaiting);

    let (child, request) = pair.ask("300");
    crash(child);
    assert_eq!(pair.listed(), [request]);
}

/// A device with sources whose replies are files, and a clock the test moves.
struct Device {
    fixture: Fixture,
    clock: At,
}
struct At(Cell<u64>);
impl ReceiverClock for At {
    fn now(&self) -> ix_signet::Result<u64> {
        Ok(self.0.get())
    }
}
impl Device {
    fn new() -> Self {
        Self {
            fixture: Fixture::new(),
            // Behind the system clock, so a request of this clock's near
            // future can also be signed.
            clock: At(Cell::new(common::now() - 60)),
        }
    }
    fn inbox(&self) -> Inbox<'_> {
        Inbox::new(
            self.fixture.directory.path(),
            &self.fixture.root,
            &self.clock,
        )
    }
    fn reply_path(&self, source: &str) -> PathBuf {
        self.fixture
            .directory
            .path()
            .join(format!("reply-{source}.json"))
    }
    fn source(&self, name: &str) {
        self.inbox()
            .add_source(
                name.parse().unwrap(),
                "builder".into(),
                file_link(&self.reply_path(name)),
            )
            .unwrap();
        self.lists(name, &[]);
    }
    fn lists(&self, source: &str, requests: &[Request]) {
        let reply = json!({"version": 1, "requests": requests});
        std::fs::write(self.reply_path(source), reply.to_string()).unwrap();
    }
    /// A request this device admits, with one change.
    fn asked(&self, change: impl FnOnce(&mut StatementFields)) -> Request {
        let now = self.clock.0.get();
        let mut fields = StatementFields {
            audience: "builder".into(),
            issued_at: now,
            expires_at: Some(now + 3_600),
            ..self.fixture.fields()
        };
        change(&mut fields);
        Request::new(Statement::try_from(fields).unwrap(), Profile::FullV2).unwrap()
    }
    fn plain(&self, count: usize) -> Vec<Request> {
        (0..count).map(|_| self.asked(|_| {})).collect()
    }
    /// Ask every source; return each source's held-back counts.
    fn sync(&self) -> Vec<Vec<(Held, usize)>> {
        self.inbox()
            .sync(&self.fixture.policy)
            .unwrap()
            .into_iter()
            .map(|report| {
                assert!(report.reached);
                report.held_back.into_iter().collect()
            })
            .collect()
    }
    fn count(&self, state: EntryState) -> usize {
        self.inbox()
            .list()
            .unwrap()
            .iter()
            .filter(|entry| entry.state == state)
            .count()
    }
    fn dismiss_all(&self) {
        while let Some(offer) = self.inbox().next().unwrap() {
            self.inbox().dismiss(offer).unwrap();
        }
    }
}

#[test]
#[trace("FR-027-AC-4")]
fn each_admission_rule_refuses_alone_under_its_own_reason() {
    let device = Device::new();
    device.source("builder");
    let now = device.clock.0.get();
    let stranger = Fixture::new();
    for (request, held) in [
        (
            device.asked(|fields| {
                fields.purpose = Purpose::RelayInstruction {
                    destination: "lead".into(),
                    instruction: "cargo check".into(),
                }
            }),
            Held::Purpose,
        ),
        (device.asked(|_| {}).denial().unwrap(), Held::Purpose),
        (
            device.asked(|fields| fields.audience = "other".into()),
            Held::Audience,
        ),
        (
            device.asked(|fields| fields.principal = "someone".into()),
            Held::Signer,
        ),
        (
            device.asked(|fields| fields.signers = stranger.enrollment.signers()),
            Held::Signer,
        ),
        (
            device.asked(|fields| fields.expires_at = Some(now + 3_601)),
            Held::WindowTooLong,
        ),
        (
            device.asked(|fields| fields.issued_at = now + 1),
            Held::NotYetOpen,
        ),
        (
            device.asked(|fields| {
                fields.issued_at = now - 60;
                fields.expires_at = Some(now);
            }),
            Held::ExpiredOnArrival,
        ),
    ] {
        device.lists("builder", &[request]);
        assert_eq!(device.sync(), [vec![(held, 1)]]);
        assert!(device.inbox().list().unwrap().is_empty(), "{held:?} stored");
        assert!(!held.describe().is_empty());
    }
    // The unchanged request is let in, once.
    let good = device.plain(1);
    device.lists("builder", &good);
    for _ in 0..2 {
        assert_eq!(device.sync(), [vec![]]);
        assert_eq!(device.count(EntryState::Undecided), 1);
    }
    // Another source that repeats it is refused.
    device.source("copy");
    device.lists("copy", &good);
    assert_eq!(device.sync(), [vec![], vec![(Held::HeldElsewhere, 1)]]);
    // A verifier policy answers nothing.
    let verifier = Pair::new();
    let policy = ix_signet::identity::LocalPolicy::new(&verifier.asker().join("approvers/phone"));
    assert_eq!(
        device.inbox().sync(&policy).unwrap_err().code,
        ErrorCode::Policy
    );
}

#[test]
#[trace("FR-027-AC-5", "FR-029-AC-5")]
fn one_source_cannot_flood_the_person_or_starve_another() {
    let device = Device::new();
    for name in ["noisy", "quiet"] {
        device.source(name);
    }
    let brief = || device.asked(|fields| fields.expires_at = Some(fields.issued_at + 900));
    let mut flood: Vec<_> = (0..=MAX_UNDECIDED).map(|_| brief()).collect();
    device.lists("noisy", &flood);
    assert_eq!(device.sync(), [vec![(Held::UndecidedLimit, 1)], vec![]]);
    assert_eq!(device.count(EntryState::Undecided), MAX_UNDECIDED);

    // The quiet source is served and shown first.
    device.clock.0.set(device.clock.0.get() + 1);
    let quiet = device.plain(1);
    device.lists("quiet", &quiet);
    device.sync();
    let offer = device.inbox().next().unwrap().unwrap();
    assert_eq!(offer.source().as_str(), "quiet");
    assert_eq!(offer.also_waiting(), MAX_UNDECIDED);
    drop(offer);

    // Dismissing makes room, up to the hourly limit.
    let hourly = vec![vec![(Held::HourlyLimit, 1)], vec![]];
    while flood.len() <= MAX_ADMISSIONS {
        device.dismiss_all();
        flood.push(brief());
        device.lists("noisy", &flood);
        device.sync();
    }
    device.dismiss_all();
    assert_eq!(device.sync(), hourly);
    assert!(!device.fixture.root.exists(), "a dismissal made a session");

    // Neither removing the source nor the requests' expiry lifts it.
    let inbox = device.inbox();
    let name: Name = "noisy".parse().unwrap();
    inbox.remove_source(&name).unwrap();
    device.source("noisy");
    device.lists("noisy", &flood);
    assert_eq!(device.sync(), hourly);
    let short = device.asked(|fields| fields.expires_at = Some(fields.issued_at + 1_800));
    device.clock.0.set(device.clock.0.get() + 1_700);
    let mut later = vec![short];
    device.lists("noisy", &later);
    assert_eq!(device.sync(), hourly);

    // A reset lifts its own source only.
    inbox.reset_source(&"quiet".parse().unwrap()).unwrap();
    assert_eq!(device.sync(), hourly);
    inbox.reset_source(&name).unwrap();
    device.clock.0.set(device.clock.0.get() + 1);
    assert_eq!(device.sync(), [vec![], vec![]]);
    assert_eq!(device.count(EntryState::Undecided), 1);

    // An approved entry does not count: twelve more still fit.
    let offer = inbox.next().unwrap().unwrap();
    inbox
        .choose(
            &offer,
            Decision::Approve,
            &device.fixture.tool,
            &device.fixture.policy,
        )
        .unwrap();
    for round in 0..=MAX_ADMISSIONS {
        later.extend(device.plain(1));
        device.lists("noisy", &later);
        let over = if round == MAX_ADMISSIONS {
            vec![(Held::HourlyLimit, 1)]
        } else {
            vec![]
        };
        assert_eq!(device.sync()[0], over, "round {round}");
        // The approved one stays held here, so only the others are offered.
        device.dismiss_all();
    }
    drop(offer);
    // An hour after the last one, nothing is held against the source.
    device.clock.0.set(device.clock.0.get() + 7_300);
    device.lists("noisy", &device.plain(1));
    assert_eq!(device.sync()[0], []);
    assert_eq!(inbox.list().unwrap().len(), 1);
}

#[test]
#[trace("FR-027-AC-3", "FR-027-AC-8")]
fn a_request_its_source_no_longer_lists_is_neither_shown_nor_signed() {
    let device = Device::new();
    device.source("builder");
    let requests = device.plain(1);
    device.lists("builder", &requests);
    device.sync();
    let inbox = device.inbox();
    let choose = |offer: &_| {
        inbox.choose(
            offer,
            Decision::Approve,
            &device.fixture.tool,
            &device.fixture.policy,
        )
    };

    // Withdrawn between the question and the signature.
    let offer = inbox.next().unwrap().unwrap();
    device.lists("builder", &[]);
    assert_eq!(choose(&offer).unwrap_err().code, ErrorCode::Interrupted);
    assert!(!device.fixture.root.exists());
    drop(offer);
    assert_eq!(device.count(EntryState::Withdrawn), 1);
    assert!(inbox.next().unwrap().is_none());

    // Listed again, then unreachable: that withdraws nothing.
    device.lists("builder", &requests);
    device.sync();
    std::fs::remove_file(device.reply_path("builder")).unwrap();
    let reports = inbox.sync(&device.fixture.policy).unwrap();
    assert!(!reports[0].reached);
    let offer = inbox.next().unwrap().unwrap();
    let session = choose(&offer).unwrap();
    drop((session, offer));
    assert_eq!(device.count(EntryState::Signing), 1);

    // Begun, then withdrawn: not offered again.
    device.lists("builder", &[]);
    device.sync();
    assert!(inbox.next().unwrap().is_none());
}

#[test]
#[trace("FR-027-AC-9", "FR-027-AC-6")]
fn one_request_gets_one_answer_with_two_reviews_running() {
    let device = Device::new();
    device.source("builder");
    device.lists("builder", &device.plain(1));
    device.sync();
    let (first, second) = (device.inbox(), device.inbox());
    let offer = first.next().unwrap().unwrap();
    assert_eq!(offer.question(), Question::Decide);
    assert!(second.next().unwrap().is_none(), "offered to two reviews");
    let session = first
        .choose(
            &offer,
            Decision::Deny,
            &device.fixture.tool,
            &device.fixture.policy,
        )
        .unwrap();
    drop((session, offer));

    let offer = second.next().unwrap().unwrap();
    assert_eq!(offer.question(), Question::Continue(Decision::Deny));
    let other = second.choose(
        &offer,
        Decision::Approve,
        &device.fixture.tool,
        &device.fixture.policy,
    );
    assert_eq!(other.unwrap_err().code, ErrorCode::Interrupted);
    assert_eq!(
        ix_signet::workflow::list(&device.fixture.root)
            .unwrap()
            .len(),
        1
    );
}

#[test]
#[trace("FR-027-AC-6")]
fn only_a_whole_word_chooses() {
    let approve = Choice::Sign(Decision::Approve);
    let deny = Choice::Sign(Decision::Deny);
    for (line, choice) in [
        ("approve\n", Some(approve)),
        ("  deny \r\n", Some(deny)),
        ("dismiss\n", Some(Choice::Dismiss)),
        ("\n", None),
        ("", None),
        ("y\n", None),
        ("yes\n", None),
        ("Approve\n", None),
        ("approve deny\n", None),
        ("continue\n", None),
    ] {
        assert_eq!(Question::Decide.answer(line), choice, "{line:?}");
    }
    let resumed = Question::Continue(Decision::Deny);
    assert_eq!(resumed.answer("continue\n"), Some(deny));
    assert_eq!(resumed.answer("dismiss\n"), Some(Choice::Dismiss));
    assert_eq!(resumed.answer("approve\n"), None);
    assert_eq!(resumed.answer("\n"), None);
}

#[test]
#[trace("FR-027-AC-2", "FR-027-AC-5")]
fn the_inbox_commands_configure_and_list_without_statement_text() {
    let pair = Pair::new();
    let (child, _) = pair.ask("300");
    let home = pair.device_home();
    let device = |arguments: &[&str]| {
        ended(
            command_at(&home, &["--json"])
                .args(arguments)
                .spawn()
                .unwrap(),
        )
    };
    let link = pair.link();
    let mut add = vec!["inbox", "source", "add", "--name", "builder"];
    add.extend(["--audience", "builder", "--"]);
    add.extend(link.iter().map(String::as_str));
    assert_eq!(device(&add).code, 0);
    assert_eq!(refusal(&device(&add)), "policy/session");
    let listed = device(&["inbox", "source", "list"]).payload.unwrap();
    assert_eq!(listed[0]["command"], json!(link));

    let end = device(&["inbox", "list"]);
    let report = end.payload.unwrap();
    assert_eq!(report["sources"][0]["reached"], true);
    assert_eq!(report["entries"][0]["state"], "undecided");
    assert!(!report.to_string().contains("marker"));

    // A program reading JSON is never asked for a choice.
    assert_eq!(
        refusal(&device(&["inbox", "review", "--once"])),
        "terminal/terminal"
    );
    assert_eq!(
        device(&["inbox", "source", "reset", "--name", "builder"]).code,
        0
    );
    assert_eq!(
        device(&["inbox", "source", "remove", "--name", "builder"]).code,
        0
    );
    assert_eq!(
        refusal(&device(&["inbox", "source", "remove", "--name", "builder"])),
        "artifact/session"
    );
    crash(child);
}

#[test]
#[trace("FR-027-AC-3")]
fn an_unreachable_source_changes_neither_home() {
    let pair = Pair::new();
    let (child, request) = pair.ask("300");
    crash(child);
    let inbox = pair.inbox();
    let mut link = pair.link();
    link.push("unexpected".into());
    inbox
        .add_source("builder".parse().unwrap(), "builder".into(), link)
        .unwrap();
    let reports = inbox.sync(&pair.device.policy).unwrap();
    assert!(!reports[0].reached && reports[0].held_back.is_empty());
    assert!(inbox.list().unwrap().is_empty());
    assert_eq!(pair.listed(), [request]);
}
