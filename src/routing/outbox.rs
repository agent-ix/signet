// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The asking side: one private file per request. The exchange process only
//! compares and stores an answer; the waiting process alone verifies it.
use std::path::{Path, PathBuf};
use std::time::Duration;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AnswerRefusal, ApprovalResult, Decision, Delivery, Exchange, ExchangeReply, Name, NoAnswer,
    Outcome, MAX_WINDOW, RESULT_VERSION,
};
use crate::acceptance::{window_open, AcceptanceVerdict, ReceiverClock};
use crate::grading::PurposeKind;
use crate::session::{
    atomic_write, lock_file_within, private_dir, read_private, remove_private, FileLock,
};
use crate::statement::{decode, digest, Request, Response};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Most requests of one home that wait at the same time.
pub const MAX_WAITING: usize = 4;
/// How long after its expiry a record is kept, in seconds.
const KEEP: u64 = 86_400;
const RECORD_VERSION: u32 = 1;
/// Longest wait for another process's change, which may verify one answer.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Why a request no longer waits.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Closed {
    Approved,
    Denied,
    /// The nonce was already spent when the answer was judged.
    Consumed,
    Expired,
    Withdrawn,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    approver: Name,
    request: Request,
    answer: Option<Response>,
    last_refusal: Option<AnswerRefusal>,
    closed: Option<Closed>,
}
impl Record {
    fn id(&self) -> &str {
        &self.request.statement().fields().request_id
    }
    /// End of the window; a routed request always has one.
    fn deadline(&self) -> u64 {
        let fields = self.request.statement().fields();
        fields.expires_at.unwrap_or(fields.issued_at)
    }
    fn started(&self, now: u64) -> bool {
        now >= self.request.statement().fields().issued_at
    }
    fn expired(&self, now: u64) -> bool {
        now >= self.deadline()
    }
    fn waiting(&self, now: u64) -> bool {
        self.closed.is_none() && window_open(self.request.statement(), now)
    }
    fn result(
        &self,
        outcome: Outcome,
        reason: Option<NoAnswer>,
        verdict: Option<AcceptanceVerdict>,
    ) -> Result<ApprovalResult> {
        Ok(ApprovalResult {
            version: RESULT_VERSION,
            request_id: self.id().to_owned(),
            request_digest: digest(&self.request.signing_bytes()?),
            outcome,
            reason,
            verdict: verdict.map(Box::new),
            last_refusal: self.last_refusal.clone(),
        })
    }
}

/// The public facts of one waiting request. It holds no statement text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Waiting {
    /// The request.
    pub request_id: Uuid,
    /// Who is asked.
    pub approver: Name,
    /// When the window closes, in Unix seconds.
    pub expires_at: u64,
}

/// What a judged answer means for its request.
enum Judged {
    Accepted(AcceptanceVerdict),
    /// The answer itself does not count; another one still may.
    Refused(Error),
    /// The nonce was spent before.
    Consumed(Error),
    /// This host could not judge it. The answer stays.
    Undecided(Error),
}
#[implements("FR-028-AC-3", "FR-028-AC-4", "FR-028-AC-6")]
fn judged(verdict: Result<AcceptanceVerdict>) -> Judged {
    match verdict {
        Ok(verdict) => match verdict.refusal() {
            None if verdict.accepted() => Judged::Accepted(verdict),
            refusal => Judged::Refused(refusal.unwrap_or_else(|| {
                Error::new(
                    ErrorCode::Policy,
                    ErrorLayer::Request,
                    "the answer was not accepted",
                )
            })),
        },
        Err(error) if error.code == ErrorCode::Replay => Judged::Consumed(error),
        Err(error) if error.layer == ErrorLayer::Request || error.code == ErrorCode::Signature => {
            Judged::Refused(error)
        }
        Err(error) => Judged::Undecided(error),
    }
}

/// The requests of one home.
pub struct Outbox<'a> {
    directory: PathBuf,
    clock: &'a dyn ReceiverClock,
}
impl<'a> Outbox<'a> {
    /// The outbox of `home`. Nothing is created until a request is opened.
    pub fn new(home: &Path, clock: &'a dyn ReceiverClock) -> Self {
        Self {
            directory: home.join("outbox"),
            clock,
        }
    }
    fn lock(&self) -> Result<FileLock> {
        private_dir(&self.directory, ErrorLayer::Session)?;
        lock_file_within(&self.directory.join("lock"), ErrorLayer::Session, LOCK_WAIT)
    }
    fn path(&self, id: Uuid) -> PathBuf {
        self.directory.join(format!("{id}.json"))
    }
    fn read(&self, id: Uuid) -> Result<Record> {
        let unknown = || {
            Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "no such approval request",
            )
        };
        let path = self.path(id);
        if !path.try_exists().unwrap_or(true) {
            return Err(unknown());
        }
        let record: Record = read_private(&path, ErrorLayer::Session)
            .and_then(|bytes| decode(&bytes, ErrorLayer::Session))
            .map_err(|_| unreadable(id))?;
        let fields = record.request.statement().fields();
        if record.version != RECORD_VERSION
            || record.id() != id.to_string()
            || fields.purpose.kind() != PurposeKind::CliApproval
        {
            return Err(unreadable(id));
        }
        Ok(record)
    }
    fn write(&self, id: Uuid, record: &Record) -> Result<()> {
        let bytes = serde_json::to_vec(record).map_err(Error::json_at(ErrorLayer::Session))?;
        atomic_write(&self.path(id), &bytes, ErrorLayer::Session)
    }
    /// Every record, after removing those that expired a day ago.
    #[implements("FR-028-AC-7")]
    fn records(&self, now: u64) -> Result<Vec<(Uuid, Record)>> {
        let mut kept = Vec::new();
        for id in super::ids(&self.directory)? {
            let record = self.read(id)?;
            if now >= record.deadline().saturating_add(KEEP) {
                remove_private(&self.path(id), ErrorLayer::Session)?;
            } else {
                kept.push((id, record));
            }
        }
        Ok(kept)
    }

    /// Save one approval request so the next exchange lists it.
    #[implements("FR-028-AC-7")]
    pub fn open(&self, approver: Name, request: Request) -> Result<Waiting> {
        let fields = request.statement().fields();
        let window = fields
            .expires_at
            .and_then(|end| end.checked_sub(fields.issued_at));
        if fields.purpose.kind() != PurposeKind::CliApproval
            || !window.is_some_and(|window| (1..=MAX_WINDOW).contains(&window))
        {
            return Err(super::invalid(
                "an approval request has a lifetime of 1 to 3600 seconds",
            ));
        }
        let id = Uuid::parse_str(&fields.request_id)
            .map_err(|_| super::invalid("an approval request has a UUID"))?;
        let _lock = self.lock()?;
        let now = self.clock.now()?;
        let waiting = self
            .records(now)?
            .iter()
            .filter(|(_, record)| record.waiting(now))
            .count();
        if waiting >= MAX_WAITING {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Session,
                "4 approval requests of this home already wait for an answer",
            ));
        }
        let record = Record {
            version: RECORD_VERSION,
            approver,
            request,
            answer: None,
            last_refusal: None,
            closed: None,
        };
        self.write(id, &record)?;
        Ok(described(id, &record))
    }
    /// The open request `id`.
    #[implements("FR-028-AC-4")]
    pub fn waiting(&self, id: Uuid) -> Result<Waiting> {
        let _lock = self.lock()?;
        let record = self.read(id)?;
        require_open(&record)?;
        Ok(described(id, &record))
    }

    /// Answer one run of the link: take the answer it carries, and list every
    /// request that still waits for one. This compares and stores; it verifies
    /// nothing, because its process may be configured unlike the waiting one.
    #[implements("FR-027-AC-1", "FR-027-AC-2", "FR-028-AC-3")]
    pub fn exchange(&self, exchange: &Exchange) -> Result<ExchangeReply> {
        let _lock = self.lock()?;
        let now = self.clock.now()?;
        let mut records = self.records(now)?;
        let delivery = exchange
            .answer()
            .map(|answer| self.store(&mut records, answer, now))
            .transpose()?;
        let requests = records
            .into_iter()
            .filter(|(_, record)| record.waiting(now) && record.answer.is_none())
            .map(|(_, record)| record.request)
            .collect();
        Ok(ExchangeReply::new(delivery, requests))
    }
    fn store(
        &self,
        records: &mut [(Uuid, Record)],
        answer: &Response,
        now: u64,
    ) -> Result<Delivery> {
        let signed = answer.request();
        let request_id = &signed.statement().fields().request_id;
        let Some((id, record)) = records
            .iter_mut()
            .find(|(_, record)| record.id() == request_id)
        else {
            return Ok(Delivery::NotWaiting);
        };
        if Decision::of(&record.request, signed)?.is_none() {
            return Ok(Delivery::Mismatched);
        }
        if record.closed.is_some() || record.expired(now) {
            return Ok(Delivery::NotWaiting);
        }
        // A final delivery would make the device drop an answer that still counts.
        if !record.started(now) {
            return Ok(Delivery::Busy);
        }
        match &record.answer {
            // The same answer again: its first delivery was not reported.
            Some(held) if held == answer => Ok(Delivery::Stored),
            Some(_) => Ok(Delivery::Busy),
            None => {
                record.answer = Some(answer.clone());
                self.write(*id, record)?;
                Ok(Delivery::Stored)
            }
        }
    }

    /// Judge the answer that arrived for `id`, if any. `Some` ends the wait,
    /// and is returned at most once: the closed state is saved first.
    ///
    /// `verify` accepts one answer as the decision it is, for the named
    /// approver. The lock is held meanwhile, so one answer is judged once.
    #[implements(
        "FR-028-AC-1",
        "FR-028-AC-3",
        "FR-028-AC-4",
        "FR-028-AC-6",
        "FR-029-AC-5"
    )]
    pub fn settle(
        &self,
        id: Uuid,
        verify: &dyn Fn(&Name, Decision, &Response) -> Result<AcceptanceVerdict>,
    ) -> Result<Option<ApprovalResult>> {
        let _lock = self.lock()?;
        let mut record = self.read(id)?;
        require_open(&record)?;
        if record.expired(self.now_for(&record)?) {
            return self
                .close(id, record, Closed::Expired, NoAnswer::Expired)
                .map(Some);
        }
        let Some(answer) = record.answer.clone() else {
            return Ok(None);
        };
        let Some(decision) = Decision::of(&record.request, answer.request())? else {
            let mismatch = super::invalid("the answer is to another request");
            return self.refuse(id, record, &mismatch);
        };
        match judged(verify(&record.approver, decision, &answer)) {
            Judged::Accepted(verdict) => {
                let (closed, outcome, verdict) = match decision {
                    Decision::Approve => (Closed::Approved, Outcome::Approved, Some(verdict)),
                    Decision::Deny => (Closed::Denied, Outcome::Denied, None),
                };
                record.closed = Some(closed);
                self.write(id, &record)?;
                record.result(outcome, None, verdict).map(Some)
            }
            Judged::Refused(error) => {
                // The clock may have stepped back while the answer was judged.
                self.now_for(&record)?;
                self.refuse(id, record, &error)
            }
            Judged::Consumed(error) => {
                record.closed = Some(Closed::Consumed);
                self.write(id, &record)?;
                Err(error)
            }
            Judged::Undecided(error) => Err(error),
        }
    }
    /// The time, unless the clock reads earlier than the request's start. That
    /// clock was set back; it says nothing about the request or its answer.
    #[implements("FR-028-AC-6")]
    fn now_for(&self, record: &Record) -> Result<u64> {
        let now = self.clock.now()?;
        if record.started(now) {
            return Ok(now);
        }
        Err(Error::new(
            ErrorCode::Policy,
            ErrorLayer::Session,
            "this machine's clock is earlier than the approval request; the request stays open",
        ))
    }
    /// Free the place of an answer that does not count.
    #[implements("FR-028-AC-3")]
    fn refuse(
        &self,
        id: Uuid,
        mut record: Record,
        error: &Error,
    ) -> Result<Option<ApprovalResult>> {
        record.answer = None;
        record.last_refusal = Some(error.into());
        self.write(id, &record)?;
        Ok(None)
    }
    fn close(
        &self,
        id: Uuid,
        mut record: Record,
        closed: Closed,
        reason: NoAnswer,
    ) -> Result<ApprovalResult> {
        record.closed = Some(closed);
        self.write(id, &record)?;
        record.result(Outcome::NoAnswer, Some(reason), None)
    }
    /// Stop waiting for `id`. An answer nobody judged is not a result.
    #[implements("FR-028-AC-8", "FR-029-AC-5")]
    pub fn withdraw(&self, id: Uuid) -> Result<ApprovalResult> {
        let _lock = self.lock()?;
        let record = self.read(id)?;
        require_open(&record)?;
        if record.expired(self.clock.now()?) {
            self.close(id, record, Closed::Expired, NoAnswer::Expired)
        } else {
            self.close(id, record, Closed::Withdrawn, NoAnswer::Withdrawn)
        }
    }
}

fn described(request_id: Uuid, record: &Record) -> Waiting {
    Waiting {
        request_id,
        approver: record.approver.clone(),
        expires_at: record.deadline(),
    }
}
fn unreadable(id: Uuid) -> Error {
    let mut error = Error::new(
        ErrorCode::Artifact,
        ErrorLayer::Session,
        format!("approval request {id} is corrupt or not private; remove its file by hand"),
    );
    error.context.insert("request_id".into(), id.to_string());
    error
}
#[implements("FR-028-AC-4")]
fn require_open(record: &Record) -> Result<()> {
    let state = match record.closed {
        None => return Ok(()),
        Some(Closed::Approved) => "approved",
        Some(Closed::Denied) => "denied",
        Some(Closed::Consumed) => "consumed",
        Some(Closed::Expired) => "expired",
        Some(Closed::Withdrawn) => "withdrawn",
    };
    Err(Error::new(
        ErrorCode::Interrupted,
        ErrorLayer::Session,
        format!("this approval request was already closed as {state}"),
    ))
}
