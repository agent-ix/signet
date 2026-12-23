// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One approval request from the machine that asks to the person's device, and
//! the signed answer back. The link between them is untrusted: it can drop,
//! delay, repeat or invent documents. An answer counts only through
//! [`crate::acceptance::accept_expected`] at the machine that asked.
//!
//! [`outbox`] is the asking side, [`inbox`] the person's side and [`link`] runs
//! the command between them. This module holds what both sides share.
use std::io::Read;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::acceptance::AcceptanceVerdict;
use crate::grading::PurposeKind;
use crate::statement::{decode, Request, Response, MAX_INPUT};
use crate::{Error, ErrorCode, ErrorLayer, Result};

pub mod inbox;
pub mod link;
pub mod outbox;

/// Version of [`Exchange`] and [`ExchangeReply`].
pub const EXCHANGE_VERSION: u32 = 1;
/// Most requests one reply may list.
pub const MAX_LISTED: usize = 16;
/// Longest window of a routed request, in seconds.
pub const MAX_WINDOW: u64 = 3_600;

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)
}

/// A name the person chose for an approver or a source. It is also a file name.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Name(String);
impl Name {
    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for Name {
    type Error = Error;
    #[implements("FR-028-AC-5")]
    fn try_from(text: String) -> Result<Self> {
        let plain =
            |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte);
        if text.is_empty() || text.len() > 64 || text.starts_with('.') || !text.bytes().all(plain) {
            return Err(invalid(
                "a name is 1 to 64 lowercase letters, digits, dots, underscores or hyphens",
            ));
        }
        Ok(Self(text))
    }
}
impl std::str::FromStr for Name {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        Self::try_from(text.to_owned())
    }
}
impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.0
    }
}
impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the person's device sends: at most one signed answer.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answer: Option<Response>,
}
impl Exchange {
    /// A document carrying `answer`.
    pub const fn new(answer: Option<Response>) -> Self {
        Self {
            version: EXCHANGE_VERSION,
            answer,
        }
    }
    /// Decode one whole document strictly.
    #[implements("FR-027-AC-1")]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let exchange: Self = decode(bytes, ErrorLayer::Request)?;
        if exchange.version != EXCHANGE_VERSION {
            return Err(invalid("unsupported exchange version"));
        }
        Ok(exchange)
    }
    /// The answer it carries.
    pub const fn answer(&self) -> Option<&Response> {
        self.answer.as_ref()
    }
}

/// What the asking machine did with an answer. It says nothing about whether
/// the answer verifies.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    /// Kept for the waiting process, or already kept.
    Stored,
    /// Not kept now: another answer is waiting to be judged, or this machine's
    /// clock is behind the request. Send it again.
    Busy,
    /// The request is closed, expired or unknown.
    NotWaiting,
    /// The request is known, with other content than the answer signs.
    Mismatched,
}
impl Delivery {
    /// Whether sending the answer again can change nothing.
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Busy)
    }
}

/// What the asking machine returns.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeReply {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delivery: Option<Delivery>,
    requests: Vec<Request>,
}
impl ExchangeReply {
    pub(crate) fn new(delivery: Option<Delivery>, requests: Vec<Request>) -> Self {
        Self {
            version: EXCHANGE_VERSION,
            delivery,
            requests,
        }
    }
    /// Decode one whole document strictly. `answered` says whether an answer
    /// was sent: only then does a reply name a delivery.
    #[implements("FR-027-AC-1")]
    pub fn decode(bytes: &[u8], answered: bool) -> Result<Self> {
        let reply: Self = decode(bytes, ErrorLayer::Request)?;
        if reply.version != EXCHANGE_VERSION
            || reply.requests.len() > MAX_LISTED
            || reply.delivery.is_some() != answered
        {
            return Err(invalid(
                "unsupported exchange version, too many requests, or a delivery out of place",
            ));
        }
        Ok(reply)
    }
    /// What became of the answer that was sent.
    pub const fn delivery(&self) -> Option<Delivery> {
        self.delivery
    }
    /// Every request that waits for an answer.
    pub fn requests(&self) -> &[Request] {
        &self.requests
    }
}

/// Read one exchange document, refusing at the first byte over its bound.
#[implements("FR-027-AC-1")]
pub fn read_document(input: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(u64::try_from(MAX_INPUT).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::io_at(ErrorLayer::Request))?;
    if bytes.len() > MAX_INPUT {
        return Err(Error::new(
            ErrorCode::Oversized,
            ErrorLayer::Request,
            "exchange document exceeds 1 MiB",
        ));
    }
    Ok(bytes)
}

/// The two signed answers to a CLI approval request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The person signed the request.
    Approve,
    /// The person signed its derived denial.
    Deny,
}
impl Decision {
    /// Both.
    pub const ALL: [Self; 2] = [Self::Approve, Self::Deny];
    /// The Request this decision signs, derived from the approval request.
    #[implements("FR-029-AC-1")]
    pub fn request(self, asked: &Request) -> Result<Request> {
        match self {
            Self::Approve => Ok(asked.clone()),
            Self::Deny => asked.denial(),
        }
    }
    /// Which decision `signed` is about `asked`, by equality with what this side
    /// derives itself. No field of the answer is trusted to say it.
    #[implements("FR-028-AC-3", "FR-029-AC-2")]
    pub fn of(asked: &Request, signed: &Request) -> Result<Option<Self>> {
        for decision in Self::ALL {
            if decision.request(asked)? == *signed {
                return Ok(Some(decision));
            }
        }
        Ok(None)
    }
    /// The purpose the acceptance path must expect.
    pub const fn purpose(self) -> PurposeKind {
        match self {
            Self::Approve => PurposeKind::CliApproval,
            Self::Deny => PurposeKind::CliDenial,
        }
    }
    /// The word the person types.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

/// How a request ended for the command that waited.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A verified approval.
    Approved,
    /// A verified denial.
    Denied,
    /// No verified answer. This process says so; nobody signed it.
    NoAnswer,
}
/// Why there was no answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoAnswer {
    /// The window closed.
    Expired,
    /// The requester stopped waiting.
    Withdrawn,
}
/// Code and layer of the last answer that was judged and refused.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerRefusal {
    code: String,
    layer: String,
}
impl From<&Error> for AnswerRefusal {
    fn from(error: &Error) -> Self {
        Self {
            code: error.code.as_str().into(),
            layer: error.layer.as_str().into(),
        }
    }
}
/// Version of [`ApprovalResult`].
const RESULT_VERSION: u32 = 1;
/// The one payload of a finished wait.
#[derive(Clone, Debug, Serialize)]
pub struct ApprovalResult {
    version: u32,
    request_id: String,
    request_digest: String,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<NoAnswer>,
    /// Only for an approval: the grade inside a denial's verdict reads
    /// `approved`, and a script could match that word.
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<Box<AcceptanceVerdict>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_refusal: Option<AnswerRefusal>,
}
impl ApprovalResult {
    /// How the request ended.
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }
    /// Why there was no answer.
    pub const fn reason(&self) -> Option<NoAnswer> {
        self.reason
    }
    /// The exit code of the waiting command. Only zero is an approval.
    #[implements("FR-028-AC-1")]
    pub const fn exit_code(&self) -> u8 {
        match self.outcome {
            Outcome::Approved => 0,
            Outcome::Denied => 10,
            Outcome::NoAnswer => 11,
        }
    }
    /// The outcome as one status line.
    #[implements("FR-028-AC-2")]
    pub const fn status(&self) -> &'static str {
        match (self.outcome, self.reason) {
            (Outcome::Approved, _) => "approved",
            (Outcome::Denied, _) => "denied",
            (Outcome::NoAnswer, Some(NoAnswer::Withdrawn)) => "no answer: withdrawn",
            (Outcome::NoAnswer, _) => "no answer: expired",
        }
    }
}

/// The records of one directory: every file named `<uuid>.json`, in id order.
fn ids(directory: &std::path::Path) -> Result<Vec<uuid::Uuid>> {
    let storage = Error::io_at(ErrorLayer::Session);
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(&storage)? {
        let name = entry.map_err(&storage)?.file_name();
        let id = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|name| uuid::Uuid::parse_str(name).ok());
        if let Some(id) = id.filter(|id| name.to_str() == Some(format!("{id}.json").as_str())) {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

#[cfg(all(test, unix))]
mod tests;
