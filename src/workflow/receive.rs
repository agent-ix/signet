// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The receiver's side of a Response, assembled once for every driver: its own
//! policy directory, verifier policy, clock, tool and replay store.
use std::path::Path;

use ix_trace_rs::implements;

use crate::acceptance::{self, AcceptanceVerdict, PolicySources, SystemClock};
use crate::identity::LocalPolicy;
use crate::openssh::OpenSsh;
use crate::replay::ReplayStore;
use crate::statement::Response;
use crate::Result;

/// Whether a verification consumes the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    /// Accept: an approved single-use request is consumed.
    Accept,
    /// Grade again; nothing is read from or written to the replay store.
    Reevaluate,
}
/// What the receiver, and never the Response, selects.
#[derive(Clone, Copy, Debug)]
pub struct Receiving<'a> {
    /// Private state directory holding the replay store.
    pub home: &'a Path,
    /// The receiver's policy directory.
    pub policy: &'a LocalPolicy,
    /// Where the verifier policy may come from.
    pub verifier: &'a PolicySources,
    /// The audience the receiver expects.
    pub audience: &'a str,
}
/// Verify one Response as the receiver.
#[implements("FR-012-AC-2", "FR-017-AC-5", "FR-017-AC-6", "FR-014-AC-6")]
pub fn receive(
    receiving: Receiving<'_>,
    tool: &OpenSsh,
    response: &Response,
    receipt: Receipt,
) -> Result<AcceptanceVerdict> {
    let verifier = receiving.verifier.select()?;
    let receiver = receiving.policy.resolve_receiver(
        response.request().statement().fields().purpose.kind(),
        &SystemClock,
        tool,
    )?;
    match receipt {
        Receipt::Accept => {
            let replay = ReplayStore::new(&receiving.home.join("replay"))?;
            acceptance::accept(
                response,
                &receiver,
                &verifier,
                receiving.audience,
                &SystemClock,
                tool,
                &replay,
            )
        }
        Receipt::Reevaluate => acceptance::reevaluate(
            response,
            &receiver,
            &verifier,
            receiving.audience,
            &SystemClock,
            tool,
        ),
    }
}
