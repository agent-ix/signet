// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The operations of a command that asks for approval: open one request, wait
//! for its answer, and serve the link that carries it.
use std::path::{Path, PathBuf};
use std::time::Duration;

use ix_trace_rs::implements;
use serde::Serialize;
use uuid::Uuid;

use super::statement_for;
use crate::acceptance::{
    accept_expected, AcceptanceVerdict, ExpectedContext, PolicySources, SystemClock,
};
use crate::identity::{LocalPolicy, PolicyState, VerifierSnapshot};
use crate::openssh::OpenSsh;
use crate::replay::ReplayStore;
use crate::routing::outbox::{Outbox, Waiting};
use crate::routing::{ApprovalResult, Decision, Exchange, ExchangeReply, Name};
use crate::statement::{canonical, canonical_records, digest, Profile, Purpose, Request, Response};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Pause between two looks at the outbox.
const LOOK: Duration = Duration::from_millis(500);

/// What one command line asks the person to approve.
#[derive(Clone, Debug)]
pub struct ApprovalAsk<'a> {
    /// The exact command text.
    pub command: String,
    /// Where it would run.
    pub working_directory: String,
    /// The audience the person's device expects from this machine.
    pub audience: String,
    /// Whom to ask; may be absent when there is one approver.
    pub approver: Option<&'a Name>,
    /// What the request is about; the command and directory when absent.
    pub subject_digest: Option<String>,
    /// Seconds to wait, as typed.
    pub lifetime: &'a str,
}

fn approvers(home: &Path) -> PathBuf {
    home.join("approvers")
}
fn refused(message: impl Into<Box<str>>) -> Error {
    Error::new(ErrorCode::Policy, ErrorLayer::Policy, message)
}
/// The verifier policy of one approver. A signer policy refuses: the machine
/// that asks must not hold the key that answers.
#[implements("FR-028-AC-5")]
fn approver_policy(home: &Path, name: &Name) -> Result<(LocalPolicy, VerifierSnapshot)> {
    let policy = LocalPolicy::new(&approvers(home).join(name.as_str()));
    match policy.observe() {
        PolicyState::Verifier(snapshot) => Ok((policy, snapshot)),
        PolicyState::Damaged(error) => Err(error),
        PolicyState::Absent | PolicyState::Incomplete => {
            Err(refused(format!("approver {name} is not configured")))
        }
        PolicyState::Configured(_) => Err(refused(format!(
            "approver {name} is a signer policy; import the person's public enrollment instead"
        ))),
    }
}
/// The named approver, or the only one.
#[implements("FR-028-AC-5")]
fn select_approver(home: &Path, named: Option<&Name>) -> Result<Name> {
    if let Some(name) = named {
        return Ok(name.clone());
    }
    let storage = Error::io_at(ErrorLayer::Policy);
    let entries = match std::fs::read_dir(approvers(home)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(refused("no approver is configured"))
        }
        Err(error) => return Err(storage(error)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let name = entry.map_err(&storage)?.file_name();
        names.extend(name.to_str().and_then(|name| name.parse::<Name>().ok()));
    }
    match names.as_slice() {
        [] => Err(refused("no approver is configured")),
        [only] => Ok(only.clone()),
        [..] => Err(refused("several approvers are configured; name one")),
    }
}

/// Create one approval request and leave it for the link. Nothing exists when
/// it refuses.
#[implements("FR-028-AC-5", "FR-028-AC-7")]
pub fn request_approval(home: &Path, ask: ApprovalAsk<'_>) -> Result<Waiting> {
    #[derive(Serialize)]
    struct Subject<'a> {
        command: &'a str,
        working_directory: &'a str,
    }
    canonical_records!(Subject<'_>);
    let approver = select_approver(home, ask.approver)?;
    let (_, snapshot) = approver_policy(home, &approver)?;
    let subject_digest = match ask.subject_digest {
        Some(digest) => digest,
        None => digest(&canonical(&Subject {
            command: &ask.command,
            working_directory: &ask.working_directory,
        })?),
    };
    let statement = statement_for(
        &snapshot.enrollment,
        Purpose::CliApproval {
            command: ask.command,
            working_directory: ask.working_directory,
        },
        ask.audience,
        subject_digest,
        ask.lifetime,
    )?;
    Outbox::new(home, &SystemClock).open(approver, Request::new(statement, Profile::FullV2)?)
}

/// Wait until the request ends. `cancelled` is asked between two looks; a
/// cancelled wait withdraws the request. A failure of this host leaves the
/// request and its answer as they are, so a later wait can go on.
#[implements(
    "FR-028-AC-1",
    "FR-028-AC-3",
    "FR-028-AC-6",
    "FR-028-AC-8",
    "FR-029-AC-2"
)]
pub fn await_approval(
    home: &Path,
    request_id: Uuid,
    verifier: &PolicySources,
    tool: &OpenSsh,
    cancelled: &dyn Fn() -> bool,
) -> Result<ApprovalResult> {
    let outbox = Outbox::new(home, &SystemClock);
    let verify = |approver: &Name, decision: Decision, answer: &Response| {
        verify_answer(home, approver, verifier, tool, decision, answer)
    };
    loop {
        if cancelled() {
            return outbox.withdraw(request_id);
        }
        if let Some(result) = outbox.settle(request_id, &verify)? {
            return Ok(result);
        }
        std::thread::sleep(LOOK);
    }
}
/// The acceptance path, with the purpose, audience and subject this machine
/// asked for. The answer's Request equals one this machine derived, so its
/// fields are this machine's own.
#[implements("FR-028-AC-3", "FR-029-AC-2")]
fn verify_answer(
    home: &Path,
    approver: &Name,
    verifier: &PolicySources,
    tool: &OpenSsh,
    decision: Decision,
    answer: &Response,
) -> Result<AcceptanceVerdict> {
    let (policy, _) = approver_policy(home, approver)?;
    let fields = answer.request().statement().fields();
    accept_expected(
        answer,
        &policy.receiver()?,
        &verifier.select()?,
        ExpectedContext {
            purpose: decision.purpose(),
            audience: &fields.audience,
            subject_digest: &fields.subject_digest,
        },
        &SystemClock,
        tool,
        &ReplayStore::new(&home.join("replay"))?,
    )
}

/// The open request a wait continues.
pub fn waiting_approval(home: &Path, request_id: Uuid) -> Result<Waiting> {
    Outbox::new(home, &SystemClock).waiting(request_id)
}
/// Serve one run of the link: one document in, one document out.
#[implements("FR-027-AC-1", "FR-028-AC-8")]
pub fn answer_exchange(home: &Path, document: &[u8]) -> Result<ExchangeReply> {
    Outbox::new(home, &SystemClock).exchange(&Exchange::decode(document)?)
}
