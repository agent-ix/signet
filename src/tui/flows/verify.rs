// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The receiver's side: accept a response, or grade it again.
use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens;
use super::super::view::Screen;
use super::{read_response, View};
use crate::session::HomeOperation;
use crate::workflow::{self, Receipt, Receiving};

#[implements("FR-007-AC-10", "FR-017-AC-6", "FR-012-AC-2")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::Verify)?;
    let path = view.ask("Public response JSON file path", "")?;
    let audience = view.ask("Independently expected audience", "local")?;
    let (receipt, operation) = view.pick(
        "How should it be verified?",
        vec![
            (
                "Accept it (consumes a single-use request)".to_owned(),
                (Receipt::Accept, HomeOperation::Verify),
            ),
            (
                "Re-evaluate it (accepts and consumes nothing)".to_owned(),
                (Receipt::Reevaluate, HomeOperation::Reevaluate),
            ),
        ],
    )?;
    view.require(operation)?;
    let response = read_response(&path)?;
    let tool = view.selected.tool()?;
    let selected = view.selected;
    let verdict = view.progress(
        "Checking signature, identity, rendering and replay policy…",
        || {
            workflow::receive(
                Receiving {
                    home: selected.home,
                    policy: &selected.policy,
                    verifier: selected.verifier,
                    audience: &audience,
                },
                &tool,
                &response,
                receipt,
            )
        },
    )?;
    Ok(screens::verification_screen(&verdict))
}
