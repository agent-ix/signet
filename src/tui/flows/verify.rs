// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The receiver's side: accept a response, or grade it again.
use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens;
use super::super::view::form::{choice, text, Draft, Field};
use super::super::view::{Screen, Section};
use super::{read_response, View};
use crate::session::HomeOperation;
use crate::statement::{render, Profile};
use crate::workflow::{self, Receipt, Receiving};

struct Verify {
    path: String,
    audience: String,
    mode: usize,
}
impl Draft for Verify {
    #[implements("FR-007-AC-5")]
    fn title(&self) -> &'static str {
        "Verify response"
    }
    #[implements("FR-007-AC-5")]
    fn submit(&self) -> &'static str {
        if self.mode == 0 {
            "Check response"
        } else {
            "Accept if approved"
        }
    }
    #[implements("FR-007-AC-5", "FR-017-AC-6")]
    fn fields(&mut self) -> Vec<Field<'_>> {
        vec![
            text(
                "Response file",
                &mut self.path,
                "Choose the signed response returned by the signer.",
            ),
            text(
                "Expected audience",
                &mut self.audience,
                "Use the intended verifier name you expected independently of this file.",
            )
            .atom(),
            choice(
                "Operation",
                &mut self.mode,
                ["Check only", "Accept if approved"],
                "Check only grades the response. Accept can consume a single use.",
            ),
        ]
    }
    #[implements("FR-007-AC-5", "FR-017-AC-6")]
    fn summary(&self, _width: u16) -> Vec<Section> {
        vec![Section::Text(
            if self.mode == 0 {
                "Checks signatures and current policy without recording acceptance."
            } else {
                "Acceptance uses a single-use request once. You can still check it again later."
            }
            .into(),
        )]
    }
}
#[implements("FR-007-AC-10", "FR-017-AC-6", "FR-012-AC-2")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::Verify)?;
    let mut draft = Verify {
        path: String::new(),
        audience: "local".into(),
        mode: 0,
    };
    view.edit(&mut draft)?;
    let Verify {
        path,
        audience,
        mode,
    } = draft;
    let (receipt, operation) = if mode == 0 {
        (Receipt::Reevaluate, HomeOperation::Reevaluate)
    } else {
        (Receipt::Accept, HomeOperation::Verify)
    };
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
    let statement = response.request().statement();
    let mut evidence = screens::verification_screen(&verdict);
    evidence
        .sections
        .insert(0, Section::Note("F2  Return to report".into()));
    evidence
        .sections
        .push(Section::Heading("EXACT REQUEST".into()));
    evidence
        .sections
        .push(Section::ExactText(render(statement, Profile::FullV2)?));
    view.app.evidence = Some(evidence);
    Ok(screens::report(&verdict, statement, receipt))
}
