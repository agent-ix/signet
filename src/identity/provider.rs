// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One provider as the receiver configured it: its adapters, its capabilities
//! and the timing of its push requests.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;

use super::evidence::{Binding, Credential, KeyOwnership, NonApproval, Outcome};
use super::policy::{Capability, OrganisationPolicy, Provider};
use super::push::{Polled, Proof, PushApproval, PushProfile, PushRequest};
use super::token::Secret;
use crate::acceptance::{window_open, ReceiverClock};
use crate::session::{private_dir, write_new};
use crate::{Error, ErrorCode, ErrorLayer, Result};

type Evidence<T> = std::result::Result<T, NonApproval>;

/// Seconds between polls when a provider states none, and the seconds that each
/// request to slow down adds (CIBA Core, sections 7.3 and 11).
const INTERVAL_STEP: u64 = 5;

fn unsupported(operation: &'static str) -> NonApproval {
    NonApproval::new(Outcome::Unsupported, operation)
}

/// A started request. It exists in memory only and answers one request.
#[derive(Debug)]
pub struct PendingHandle {
    provider: Provider,
    request_digest: String,
    handle: Secret,
    interval: u64,
    next_poll: u64,
    expires_at: u64,
    ended: bool,
}
impl PendingHandle {
    /// Least seconds between two polls, as it now stands.
    pub const fn interval(&self) -> u64 {
        self.interval
    }
    /// First instant at which the next poll reaches the provider.
    pub const fn next_poll(&self) -> u64 {
        self.next_poll
    }
    /// First instant at which the request has ended.
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
/// The state of a started request.
#[derive(Debug)]
pub enum Poll {
    /// Nobody has answered.
    Pending,
    /// The provider's signed answer, not yet judged.
    Proof(Box<Proof>),
}

/// One provider with the adapters its capabilities call for. Nothing here ever
/// turns to another provider.
pub struct ConfiguredProvider<'a> {
    provider: Provider,
    policy: &'a OrganisationPolicy,
    ownership: Option<&'a dyn KeyOwnership>,
    push: Option<&'a dyn PushApproval>,
    started: PathBuf,
}
impl std::fmt::Debug for ConfiguredProvider<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredProvider")
            .field("provider", &self.provider)
            .field("ownership", &self.ownership.is_some())
            .field("push", &self.push.is_some())
            .finish_non_exhaustive()
    }
}
impl<'a> ConfiguredProvider<'a> {
    /// Join adapters to the provider the policy names. The adapters must be
    /// exactly those of its capabilities. `started` is a private directory that
    /// remembers which requests were sent.
    #[implements("FR-019-AC-1")]
    pub fn new(
        policy: &'a OrganisationPolicy,
        issuer: &str,
        ownership: Option<&'a dyn KeyOwnership>,
        push: Option<&'a dyn PushApproval>,
        started: &Path,
    ) -> Result<Self> {
        let refused = |message| Error::new(ErrorCode::Invalid, ErrorLayer::Policy, message);
        let capabilities = &policy
            .provider(issuer)
            .ok_or_else(|| refused("the organisation policy has no such provider"))?
            .capabilities;
        if capabilities.contains(Capability::Ownership) != ownership.is_some()
            || capabilities.contains(Capability::Approval) != push.is_some()
        {
            return Err(refused(
                "the adapters are not those of the provider's capabilities",
            ));
        }
        private_dir(started, ErrorLayer::Replay)?;
        Ok(Self {
            provider: policy.provider_of(issuer),
            policy,
            ownership,
            push,
            started: started.to_owned(),
        })
    }
    /// The provider.
    pub const fn provider(&self) -> &Provider {
        &self.provider
    }
    /// The push profile, for judging a proof.
    pub fn profile(&self) -> Option<&'a PushProfile> {
        self.push.map(PushApproval::profile)
    }
    /// Who controls this exact credential, by this provider alone.
    #[implements("FR-019-AC-1", "FR-019-AC-3")]
    pub fn resolve(
        &self,
        credential: &Credential<'_>,
        at: u64,
        expected_subject: Option<&str>,
    ) -> Evidence<Binding> {
        let binding = self
            .ownership
            .ok_or_else(|| unsupported("ownership"))?
            .resolve(credential, at, expected_subject)?;
        if binding.provider != self.provider {
            return Err(NonApproval::new(Outcome::Invalid, "wrong_provider"));
        }
        Ok(binding)
    }
    /// Send one request, at most once whatever becomes of it.
    #[implements("FR-019-AC-1", "FR-019-AC-4", "FR-023-AC-1")]
    pub fn start(
        &self,
        request: &PushRequest,
        clock: &dyn ReceiverClock,
    ) -> Evidence<PendingHandle> {
        let push = self.push.ok_or_else(|| unsupported("approval"))?;
        push.profile().require_qualified()?;
        if *request.provider() != self.provider {
            return Err(NonApproval::new(Outcome::Invalid, "wrong_provider"));
        }
        let now = clock
            .now()
            .map_err(|_| NonApproval::new(Outcome::Unavailable, "clock"))?;
        let statement = request.request().statement();
        let fields = statement.fields();
        if !window_open(statement, now) {
            return Err(NonApproval::new(Outcome::Expired, "request"));
        }
        self.policy.human(
            &self.provider.issuer,
            request.subject(),
            &fields.principal,
            fields.purpose.kind(),
        )?;
        self.mark(request)?;
        let started = push.start(request)?;
        let interval = started.interval.unwrap_or(INTERVAL_STEP);
        let ends = now.saturating_add(started.expires_in);
        Ok(PendingHandle {
            provider: self.provider.clone(),
            request_digest: request.digest().to_owned(),
            handle: started.handle,
            interval,
            next_poll: now.saturating_add(interval),
            expires_at: fields.expires_at.map_or(ends, |end| end.min(ends)),
            ended: false,
        })
    }
    /// Remember durably that this request is being sent.
    #[implements("FR-019-AC-4")]
    fn mark(&self, request: &PushRequest) -> Evidence<()> {
        let name = request.digest().replace(':', "-");
        let marker = self.started.join(name);
        write_new(&marker, b"", ErrorLayer::Replay).map_err(|_| {
            let reason = if std::fs::symlink_metadata(&marker).is_ok() {
                "already_started"
            } else {
                "start_not_recorded"
            };
            NonApproval::new(Outcome::Unavailable, reason)
        })
    }
    /// Ask once. Before the interval has passed the provider is not asked. Any
    /// answer other than pending ends the handle.
    #[implements("FR-019-AC-1", "FR-019-AC-4", "FR-019-AC-5")]
    pub fn poll(
        &self,
        handle: &mut PendingHandle,
        request: &PushRequest,
        clock: &dyn ReceiverClock,
    ) -> Evidence<Poll> {
        let push = self.push.ok_or_else(|| unsupported("approval"))?;
        if handle.provider != self.provider || handle.request_digest != request.digest() {
            return Err(NonApproval::new(
                Outcome::Invalid,
                "handle_of_another_request",
            ));
        }
        if handle.ended {
            return Err(NonApproval::new(Outcome::Invalid, "request_ended"));
        }
        let now = clock
            .now()
            .map_err(|_| NonApproval::new(Outcome::Unavailable, "clock"))?;
        if now >= handle.expires_at {
            handle.ended = true;
            return Err(NonApproval::new(Outcome::Expired, "request"));
        }
        if now < handle.next_poll {
            return Ok(Poll::Pending);
        }
        let answer = push.poll(&handle.handle);
        if matches!(answer, Ok(Polled::SlowDown)) {
            handle.interval = handle.interval.saturating_add(INTERVAL_STEP);
        }
        handle.next_poll = now.saturating_add(handle.interval);
        match answer {
            Ok(Polled::Pending | Polled::SlowDown) => Ok(Poll::Pending),
            Ok(Polled::Token {
                token,
                keys,
                keys_source,
            }) => {
                handle.ended = true;
                Proof::read(
                    token,
                    keys,
                    &keys_source,
                    push.profile(),
                    self.policy,
                    &self.provider.issuer,
                    now,
                )
                .map(|proof| Poll::Proof(Box::new(proof)))
            }
            Err(refused) => {
                handle.ended = true;
                Err(refused)
            }
        }
    }
}
