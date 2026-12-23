// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Both sides with a write failure at every durable write, and the judgement
//! of an answer. Software keys only; the link is a file the test fills.
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ix_trace_rs::trace;
use uuid::Uuid;

use super::inbox::{EntryState, Inbox, Question};
use super::outbox::{Outbox, Waiting};
use super::*;
use crate::acceptance::{PolicySources, ReceiverClock, SystemClock};
use crate::enrollment::{EnrolledKey, Enrollment, PublicKey};
use crate::identity::LocalPolicy;
use crate::keys::{KeyRole, KeyType, SignerMode};
use crate::openssh::{AuthenticatorClass, KeyUse, OpenSsh};
use crate::session::{fault, private_dir, write_new, OperatorAction, Session};
use crate::statement::NAMESPACES;
use crate::workflow::{self, ApprovalAsk, CompletionEvidence, Expectation};

/// A clock the test moves.
struct At(Cell<u64>);
impl ReceiverClock for At {
    fn now(&self) -> Result<u64> {
        Ok(self.0.get())
    }
}

/// The machine that asks and the person's device, in separate homes.
struct Pair {
    directory: tempfile::TempDir,
    asker: PathBuf,
    device: PathBuf,
    tool: OpenSsh,
    policy: LocalPolicy,
    handle: PathBuf,
}
impl Pair {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(directory.path()).unwrap();
        let [asker, device] = ["asker", "device"].map(|name| base.join(name));
        let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
        let keys = device.join("keys");
        private_dir(&keys, ErrorLayer::Identity).unwrap();
        private_dir(&asker, ErrorLayer::Session).unwrap();
        let handle = keys.join("key");
        let made = Command::new(tool.path())
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
            .arg(&handle)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(made.success());
        let public_key = handle.with_extension("pub");
        let public = std::fs::read_to_string(&public_key).unwrap();
        let mut record = public.split_ascii_whitespace();
        let key = EnrolledKey {
            public: PublicKey {
                role: KeyRole::Primary,
                mode: SignerMode::Software,
                key_type: KeyType::Ed25519,
                declared_class: AuthenticatorClass::Software,
                fingerprint: tool.fingerprint(&public_key).unwrap(),
                allowed_signers_line: format!(
                    "operator namespaces=\"{}\" {} {}",
                    NAMESPACES.join(","),
                    record.next().unwrap(),
                    record.next().unwrap()
                ),
            },
            handle: handle.clone(),
            public_key,
            native_identity: None,
            passphrase_protected: false,
        };
        let enrollment = Enrollment::new("operator", vec![key]).unwrap();
        let policy = LocalPolicy::new(&device.join("policy"));
        private_dir(policy.directory(), ErrorLayer::Policy).unwrap();
        for (name, bytes) in [
            ("allowed-signers", enrollment.allowed_signers()),
            (
                "enrollment.json",
                serde_json::to_vec_pretty(&enrollment).unwrap(),
            ),
        ] {
            write_new(&policy.directory().join(name), &bytes, ErrorLayer::Policy).unwrap();
        }
        let file = base.join("enrollment-public.json");
        workflow::export_trust(&policy, &file).unwrap();
        let expectation = Expectation {
            fingerprint: &enrollment.primary().public.fingerprint,
            mode: SignerMode::Software,
            declared_class: AuthenticatorClass::Software,
            companion_fingerprint: None,
        };
        let approver = LocalPolicy::new(&asker.join("approvers/phone"));
        let preview = workflow::preview_trust(&approver, &tool, &file, &expectation).unwrap();
        workflow::import_trust(&approver, &tool, &file, &expectation, &preview.digest).unwrap();
        Self {
            directory,
            asker,
            device,
            tool,
            policy,
            handle,
        }
    }
    fn outbox(&self) -> Outbox<'static> {
        Outbox::new(&self.asker, &SystemClock)
    }
    fn inbox(&self) -> Inbox<'static> {
        Inbox::new(&self.device, &self.device.join("sessions"), &SystemClock)
    }
    fn ask(&self) -> Result<Waiting> {
        workflow::request_approval(
            &self.asker,
            ApprovalAsk {
                command: "cargo check".into(),
                working_directory: "/src".into(),
                audience: "builder".into(),
                approver: None,
                subject_digest: None,
                lifetime: "300",
            },
        )
    }
    fn sign(&self, session: &mut Session) {
        let selection = workflow::prepare_sign(session, &self.tool, &self.policy).unwrap();
        let payload = session.payload_path();
        let ticket = workflow::begin_sign_work(
            session,
            &self.tool,
            &self.policy,
            &selection,
            OperatorAction::Unknown,
        )
        .unwrap();
        let exit = self
            .tool
            .signing_command(
                ticket.capability(),
                KeyUse {
                    mode: SignerMode::Software,
                    key_type: KeyType::Ed25519,
                    handle: &self.handle,
                },
                &payload,
                selection.namespace(),
            )
            .unwrap()
            .stdin(Stdio::null())
            .output()
            .unwrap()
            .status
            .code();
        ticket
            .complete(&self.tool, &self.policy, CompletionEvidence::observed(exit))
            .unwrap();
    }
    fn settle(&self, id: Uuid) -> Result<Option<ApprovalResult>> {
        self.settle_with(id, &self.tool)
    }
    fn settle_with(&self, id: Uuid, tool: &OpenSsh) -> Result<Option<ApprovalResult>> {
        // One look: a request that still waits is withdrawn by the next.
        let looked = Cell::new(false);
        workflow::await_approval(&self.asker, id, &PolicySources::default(), tool, &|| {
            looked.replace(true)
        })
        .map(|result| (result.reason() != Some(NoAnswer::Withdrawn)).then_some(result))
    }
    /// The host's `ssh-keygen`, except that a run with `-Y <operation>` does
    /// `end` instead.
    fn failing_tool(&self, operation: &str, end: &str) -> OpenSsh {
        let path = self.directory.path().join("failing-keygen");
        let script = format!(
            "#!/bin/sh\ncase \"$*\" in *'-Y {operation} '*) {end} ;; esac\nexec {} \"$@\"\n",
            self.tool.path().display()
        );
        // A child writes the file: a descriptor open for writing here could be
        // inherited by another test's child, and the file would be busy.
        let written = Command::new("/bin/sh")
            .args(["-c", "printf %s \"$1\" > \"$2\" && chmod 700 \"$2\"", "sh"])
            .arg(script)
            .arg(&path)
            .status()
            .unwrap();
        assert!(written.success());
        OpenSsh::new(&path).unwrap()
    }
    /// The link: a file holding what the source replies, and what it was sent.
    fn wire(&self) -> (PathBuf, PathBuf) {
        let base = self.directory.path();
        (base.join("reply.json"), base.join("sent.json"))
    }
    fn configure(&self, inbox: &Inbox<'_>) {
        let (reply, sent) = self.wire();
        let script = format!("cat > '{}'; cat '{}'", sent.display(), reply.display());
        inbox
            .add_source(
                "builder".parse().unwrap(),
                "builder".into(),
                ["/bin/sh", "-c", &script].map(String::from).to_vec(),
            )
            .unwrap();
    }
    fn reply(&self, reply: &ExchangeReply) {
        std::fs::write(self.wire().0, serde_json::to_vec(reply).unwrap()).unwrap();
    }
    fn sent(&self) -> Exchange {
        Exchange::decode(&std::fs::read(self.wire().1).unwrap()).unwrap()
    }
    /// The answer to `request`, signed without the inbox.
    fn answer(&self, request: &Request, decision: Decision) -> Response {
        let mut session = workflow::import_request(
            &self.device.join("sessions"),
            &self.tool,
            &self.policy,
            decision.request(request).unwrap(),
        )
        .unwrap();
        self.sign(&mut session);
        workflow::response(&session).unwrap()
    }
}

/// Run `step` with the write at each index and all later ones failing, then
/// again without. `step` starts over on a fresh pair for each index.
fn at_every_write<T>(
    mut prepare: impl FnMut() -> T,
    step: impl Fn(&T) -> Result<()>,
    after: impl Fn(&T),
) -> u32 {
    let mut failed = 0;
    loop {
        let state = prepare();
        fault::fail_from(failed);
        let outcome = step(&state);
        fault::clear();
        if outcome.is_ok() {
            after(&state);
            return failed;
        }
        after(&state);
        failed += 1;
        assert!(failed < 200, "the step never completes");
    }
}

#[test]
#[trace("FR-027-AC-7", "FR-028-AC-4", "FR-028-AC-6")]
fn a_death_at_any_write_of_the_asking_side_can_be_continued() {
    // Opening: a refused request left nothing, and the next one opens.
    let writes = at_every_write(
        Pair::new,
        |pair| pair.ask().map(drop),
        |pair| {
            let before = pair.outbox().exchange(&Exchange::new(None)).unwrap();
            assert!(before.requests().len() <= 1);
            pair.ask().unwrap();
        },
    );
    assert!(writes >= 2);

    // Storing the answer: sent again, it is stored once and approves once.
    let answered = || {
        let pair = Pair::new();
        let waiting = pair.ask().unwrap();
        let listed = pair.outbox().exchange(&Exchange::new(None)).unwrap();
        let answer = pair.answer(&listed.requests()[0], Decision::Approve);
        (pair, waiting.request_id, Exchange::new(Some(answer)))
    };
    at_every_write(
        answered,
        |(pair, _, sent)| pair.outbox().exchange(sent).map(drop),
        |(pair, id, sent)| {
            for _ in 0..2 {
                let reply = pair.outbox().exchange(sent).unwrap();
                assert_eq!(reply.delivery(), Some(Delivery::Stored));
                assert!(reply.requests().is_empty());
            }
            let result = pair.settle(*id).unwrap().unwrap();
            assert_eq!(result.outcome(), Outcome::Approved);
        },
    );

    // Judging: before the nonce is spent a later wait approves; after it, the
    // request closes as consumed. An approval is never returned twice.
    let stored = || {
        let (pair, id, sent) = answered();
        pair.outbox().exchange(&sent).unwrap();
        (pair, id, Cell::new(0_u32))
    };
    let consumed = Cell::new(0_u32);
    at_every_write(
        stored,
        |(pair, id, approvals)| {
            let result = pair.settle(*id)?.unwrap();
            assert_eq!(result.outcome(), Outcome::Approved);
            approvals.set(1);
            Ok(())
        },
        |(pair, id, approvals)| {
            match pair.settle(*id) {
                Ok(result) => {
                    assert_eq!(result.unwrap().outcome(), Outcome::Approved);
                    approvals.set(approvals.get() + 1);
                }
                Err(error) if error.code == ErrorCode::Replay => {
                    assert_eq!(error.layer, ErrorLayer::Replay);
                    assert_eq!(approvals.get(), 0);
                    consumed.set(consumed.get() + 1);
                }
                Err(error) => assert_eq!(error.code, ErrorCode::Interrupted),
            }
            assert!(approvals.get() <= 1);
            // Closed either way: no wait gets a second result.
            assert_eq!(pair.settle(*id).unwrap_err().code, ErrorCode::Interrupted);
        },
    );
    assert_eq!(consumed.get(), 1, "one write lies between nonce and close");
}

#[test]
#[trace("FR-027-AC-7", "FR-027-AC-9")]
fn a_death_at_any_write_of_the_device_can_be_continued() {
    let waiting = || {
        let pair = Pair::new();
        pair.ask().unwrap();
        pair.configure(&pair.inbox());
        pair.reply(&pair.outbox().exchange(&Exchange::new(None)).unwrap());
        pair
    };
    // Arrival: the same reply again admits the request once.
    at_every_write(
        waiting,
        |pair| pair.inbox().sync(&pair.policy).map(drop),
        |pair| {
            pair.inbox().sync(&pair.policy).unwrap();
            let entries = pair.inbox().list().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].state, EntryState::Undecided);
        },
    );

    // The choice: asked again until a session holds it, final afterwards.
    let admitted = || {
        let pair = waiting();
        pair.inbox().sync(&pair.policy).unwrap();
        pair
    };
    let continued = Cell::new(false);
    at_every_write(
        admitted,
        |pair| {
            let inbox = pair.inbox();
            let offer = inbox.next()?.unwrap();
            inbox
                .choose(&offer, Decision::Deny, &pair.tool, &pair.policy)
                .map(drop)
        },
        |pair| {
            let inbox = pair.inbox();
            let offer = inbox.next().unwrap().unwrap();
            if let Question::Continue(decision) = offer.question() {
                assert_eq!(decision, Decision::Deny);
                continued.set(true);
                let other = inbox.choose(&offer, Decision::Approve, &pair.tool, &pair.policy);
                assert_eq!(other.unwrap_err().code, ErrorCode::Interrupted);
            }
            let mut session = inbox
                .choose(&offer, Decision::Deny, &pair.tool, &pair.policy)
                .unwrap();
            pair.sign(&mut session);
            drop((session, offer));
            assert_eq!(inbox.list().unwrap()[0].state, EntryState::Signed);
            assert!(inbox.next().unwrap().is_none(), "asked twice");
        },
    );
    assert!(continued.get());

    // Delivery: sent on every run until a final delivery is saved.
    let signed = || {
        let pair = admitted();
        let inbox = pair.inbox();
        let offer = inbox.next().unwrap().unwrap();
        let mut session = inbox
            .choose(&offer, Decision::Approve, &pair.tool, &pair.policy)
            .unwrap();
        pair.sign(&mut session);
        drop((session, offer));
        pair.reply(&ExchangeReply::new(Some(Delivery::Busy), Vec::new()));
        inbox.sync(&pair.policy).unwrap();
        assert_eq!(inbox.list().unwrap()[0].state, EntryState::Signed);
        pair.reply(&ExchangeReply::new(Some(Delivery::Stored), Vec::new()));
        pair
    };
    at_every_write(
        signed,
        |pair| pair.inbox().sync(&pair.policy).map(drop),
        |pair| {
            let inbox = pair.inbox();
            if inbox.list().unwrap()[0].state == EntryState::Signed {
                inbox.sync(&pair.policy).unwrap();
            }
            assert_eq!(inbox.list().unwrap()[0].state, EntryState::Delivered);
            assert!(pair.sent().answer().is_some());
            pair.reply(&ExchangeReply::new(None, Vec::new()));
            inbox.sync(&pair.policy).unwrap();
            assert!(pair.sent().answer().is_none(), "sent after delivery");
        },
    );
}

#[test]
#[trace("FR-028-AC-3", "FR-028-AC-4", "FR-028-AC-6")]
fn only_a_verdict_on_the_answer_frees_its_place() {
    let pair = Pair::new();
    let id = pair.ask().unwrap().request_id;
    let outbox = pair.outbox();
    let request = outbox.exchange(&Exchange::new(None)).unwrap().requests()[0].clone();
    let answer = Exchange::new(Some(pair.answer(&request, Decision::Approve)));
    let stored = || outbox.exchange(&answer).unwrap().delivery() == Some(Delivery::Stored);
    let listed = || {
        !outbox
            .exchange(&Exchange::new(None))
            .unwrap()
            .requests()
            .is_empty()
    };
    let settle = |code, layer| {
        outbox.settle(id, &|_, decision, _| {
            assert_eq!(decision, Decision::Approve);
            Err(Error::new(code, layer, "injected"))
        })
    };
    assert!(stored());
    for (code, layer) in [
        (ErrorCode::Timeout, ErrorLayer::Tool),
        (ErrorCode::Unavailable, ErrorLayer::Tool),
        (ErrorCode::Policy, ErrorLayer::Policy),
        (ErrorCode::Storage, ErrorLayer::Replay),
        (ErrorCode::Oversized, ErrorLayer::Replay),
        (ErrorCode::Locked, ErrorLayer::Replay),
        (ErrorCode::Policy, ErrorLayer::Replay),
        (ErrorCode::Storage, ErrorLayer::Session),
    ] {
        let error = settle(code, layer).unwrap_err();
        assert_eq!((error.code, error.layer), (code, layer));
        assert!(!listed(), "{code}/{layer} lost the answer");
    }
    for (code, layer) in [
        (ErrorCode::Invalid, ErrorLayer::Request),
        (ErrorCode::Policy, ErrorLayer::Request),
        (ErrorCode::Signature, ErrorLayer::Tool),
    ] {
        assert!(settle(code, layer).unwrap().is_none());
        assert!(listed(), "{code}/{layer} kept the place");
        assert!(stored());
    }
    // The answer that stayed is still good.
    let result = pair.settle(id).unwrap().unwrap();
    assert_eq!(result.exit_code(), 0);
    let shown = serde_json::to_value(&result).unwrap();
    assert_eq!(shown["last_refusal"]["code"], "signature");
}

#[test]
#[trace("FR-028-AC-6", "FR-003-AC-5")]
fn a_tool_that_judged_nothing_is_no_bad_signature() {
    let pair = Pair::new();
    let id = pair.ask().unwrap().request_id;
    let outbox = pair.outbox();
    let request = outbox.exchange(&Exchange::new(None)).unwrap().requests()[0].clone();
    let answer = Exchange::new(Some(pair.answer(&request, Decision::Approve)));
    assert_eq!(
        outbox.exchange(&answer).unwrap().delivery(),
        Some(Delivery::Stored)
    );
    for (operation, end) in [
        ("check-novalidate", "kill -KILL $$"),
        ("verify", "kill -KILL $$"),
        ("check-novalidate", "exit 127"),
        ("verify", "exit 255"),
    ] {
        let error = pair
            .settle_with(id, &pair.failing_tool(operation, end))
            .unwrap_err();
        assert_eq!(
            (error.code, error.layer),
            (ErrorCode::AttemptFailed, ErrorLayer::Tool),
            "{operation}: {end}"
        );
        assert!(
            outbox
                .exchange(&Exchange::new(None))
                .unwrap()
                .requests()
                .is_empty(),
            "{operation}: {end} lost the answer"
        );
    }
    let result = pair.settle(id).unwrap().unwrap();
    assert_eq!(result.outcome(), Outcome::Approved);
    let shown = serde_json::to_value(&result).unwrap();
    assert!(shown["last_refusal"].is_null());
}

#[test]
#[trace("FR-028-AC-6", "FR-028-AC-8")]
fn a_clock_that_stepped_back_keeps_the_request_and_its_answer() {
    let pair = Pair::new();
    let id = pair.ask().unwrap().request_id;
    let request = pair
        .outbox()
        .exchange(&Exchange::new(None))
        .unwrap()
        .requests()[0]
        .clone();
    let start = request.statement().fields().issued_at;
    let answer = Exchange::new(Some(pair.answer(&request, Decision::Approve)));
    let clock = At(Cell::new(start - 1));
    let outbox = Outbox::new(&pair.asker, &clock);
    let behind = (ErrorCode::Policy, ErrorLayer::Session);
    let unjudged = |outbox: &Outbox<'_>| {
        let error = outbox
            .settle(id, &|_, _, _| panic!("judged by a clock that is behind"))
            .unwrap_err();
        assert_eq!((error.code, error.layer), behind);
    };

    // Before an answer: the request stays, and the device keeps its answer.
    unjudged(&outbox);
    let early = outbox.exchange(&answer).unwrap();
    assert_eq!(early.delivery(), Some(Delivery::Busy));
    assert!(!Delivery::Busy.is_final());
    clock.0.set(start);
    let sent = outbox.exchange(&answer).unwrap();
    assert_eq!(sent.delivery(), Some(Delivery::Stored));

    // With an answer, and when the step comes while it is judged.
    clock.0.set(start - 1);
    unjudged(&outbox);
    clock.0.set(start);
    let error = outbox
        .settle(id, &|_, _, _| {
            clock.0.set(start - 1);
            Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Request,
                "injected",
            ))
        })
        .unwrap_err();
    assert_eq!((error.code, error.layer), behind);
    let result = pair.settle(id).unwrap().unwrap();
    assert_eq!(result.outcome(), Outcome::Approved);

    // An interrupt still withdraws, and says so; at the deadline it is expiry.
    for (at, reason) in [(-1, NoAnswer::Withdrawn), (300, NoAnswer::Expired)] {
        let id = pair.ask().unwrap().request_id;
        let listed = pair.outbox().exchange(&Exchange::new(None)).unwrap();
        let start = listed.requests()[0].statement().fields().issued_at;
        clock.0.set(start.checked_add_signed(at).unwrap());
        assert_eq!(outbox.withdraw(id).unwrap().reason(), Some(reason));
    }
}

#[test]
#[trace("FR-028-AC-7")]
fn killed_requests_stop_counting_at_expiry_and_go_a_day_later() {
    let pair = Pair::new();
    for _ in 0..outbox::MAX_WAITING {
        pair.ask().unwrap();
    }
    let refused = pair.ask().unwrap_err();
    assert_eq!(
        (refused.code, refused.layer),
        (ErrorCode::Policy, ErrorLayer::Session)
    );
    let started = SystemClock.now().unwrap();
    let clock = At(Cell::new(started));
    let outbox = Outbox::new(&pair.asker, &clock);
    let count = || {
        std::fs::read_dir(pair.asker.join("outbox"))
            .unwrap()
            .filter(|file| {
                let name = file.as_ref().unwrap().file_name();
                name.to_string_lossy().ends_with(".json")
            })
            .count()
    };
    let request = outbox.exchange(&Exchange::new(None)).unwrap().requests()[0].clone();
    let another = |issued_at: u64| {
        let mut fields: crate::statement::StatementFields = request.statement().clone().into();
        fields.request_id = Uuid::new_v4().to_string();
        fields.issued_at = issued_at;
        fields.expires_at = Some(issued_at + 60);
        Request::new(
            fields.try_into().unwrap(),
            crate::statement::Profile::FullV2,
        )
        .unwrap()
    };
    clock.0.set(started + 400);
    outbox
        .open("phone".parse().unwrap(), another(started + 400))
        .unwrap();
    assert_eq!(count(), 5);
    clock.0.set(started + 400 + 86_400);
    outbox.exchange(&Exchange::new(None)).unwrap();
    assert_eq!(count(), 1);
    clock.0.set(started + 460 + 86_400);
    outbox.exchange(&Exchange::new(None)).unwrap();
    assert_eq!(count(), 0);
}
