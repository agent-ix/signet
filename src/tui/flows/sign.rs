// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Sign an offered session or an imported request file, one confirmation and
//! handoff per step.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::owner::{FlowError, FlowResult};
use super::super::screens::{self, field};
use super::super::view::{Screen, ScreenKind, Section};
use super::{session_label, session_notes, View};
use crate::openssh::OpenSsh;
use crate::session::{read_bounded, HomeOperation, Operation, OperatorAction, Session};
use crate::statement::Request;
use crate::workflow::{self, FreshOutput, Prompts};
use crate::ErrorLayer;

#[implements("FR-007-AC-11", "FR-007-AC-10")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    let entries = view.offering(&[Operation::Sign])?;
    let options = std::iter::once(("Import a request file".to_owned(), None))
        .chain(
            entries
                .iter()
                .map(|entry| (session_label(entry), Some(entry.session_id))),
        )
        .collect();
    let chosen = view.pick_from(
        ScreenKind::Choice,
        "Choose what to sign",
        session_notes(&entries),
        options,
    )?;
    let root = view.selected.sessions();
    let (tool, mut session) = match chosen {
        Some(id) => {
            // What was listed may have changed since.
            view.require_session(id, Operation::Sign)?;
            (view.selected.tool()?, Session::open(&root, id)?)
        }
        None => {
            view.require(HomeOperation::ImportRequest)?;
            let path = view.ask(
                "Request file path",
                "Open the file you received. You will review its exact contents before signing.",
            )?;
            let request = Request::decode(&read_bounded(Path::new(&path), ErrorLayer::Request)?)?;
            let tool = view.selected.tool()?;
            let policy = &view.selected.policy;
            let session = view.progress("Importing the exact request…", || {
                workflow::import_for_signing(&root, &tool, policy, request, Prompts::Interactive)
            })?;
            (tool, session)
        }
    };
    sign(view, &tool, &mut session)
}

/// Sign each remaining step after its own confirmation. The report of an
/// attempt that reached OpenSSH is optional and never hides its refusal.
#[implements(
    "FR-007-AC-3",
    "FR-007-AC-4",
    "FR-007-AC-6",
    "FR-007-AC-14",
    "FR-015-AC-8",
    "FR-018-AC-15"
)]
pub(super) fn sign(
    view: &mut View<'_, '_>,
    tool: &OpenSsh,
    session: &mut Session,
) -> FlowResult<Screen> {
    let policy = &view.selected.policy;
    loop {
        let text = workflow::signing_text(session)?;
        let summary = workflow::summary(session);
        let (mode, declared_class, number, count) = workflow::prompt_step(session)?;
        let step = screens::KeyStep {
            mode,
            declared_class,
            number,
            count,
            enrolling: false,
        };
        let mut confirmation = screens::signing_confirmation(&text);
        confirmation
            .sections
            .push(Section::Note(step.instruction().into()));
        if let Some(role) = summary.role {
            confirmation.sections.insert(
                0,
                screens::status(
                    "Signing now",
                    &format!("{role:?} key · Step {number} of {count}"),
                    super::Tone::Neutral,
                ),
            );
        }
        confirmation.sections.push(Section::SigningStep {
            current: number,
            total: count,
        });
        view.confirm(confirmation)?;
        let heading = screens::prompt_heading("Sign request", &summary, mode);
        let attempt = view.owner.hand_off(|| {
            screens::prompt(&heading, Some(&text), view.app.color, &step)?;
            workflow::sign_step(session, tool, policy, OperatorAction::Unknown)
        })?;
        if attempt.reportable() {
            let report = view.pick_from(
                ScreenKind::Choice,
                "Optional interaction note",
                vec![
                    match &attempt.refusal {
                        Some(error) => screens::error_section("Attempt", error),
                        None => Section::Text("Signature step completed.".into()),
                    },
                    Section::Note(
                        "This note records what you did. Skip it to continue without a note."
                            .into(),
                    ),
                ],
                vec![
                    ("Skip note".to_owned(), OperatorAction::Unknown),
                    (
                        "I completed the requested interaction".to_owned(),
                        OperatorAction::Confirmed,
                    ),
                    (
                        "I attempted cancellation".to_owned(),
                        OperatorAction::CancelAttempted,
                    ),
                ],
            );
            let report = match report {
                Ok(report) => report,
                // Back records no claim and goes on.
                Err(FlowError::Back) => OperatorAction::Unknown,
                Err(other) => return Err(other),
            };
            session.report_action(report)?;
        }
        // A refused signature follows a completed interaction, so the report
        // comes before the refusal.
        if let Some(refusal) = attempt.refusal {
            return Err(refusal.into());
        }
        if attempt.next.is_none() {
            return finished(view, session);
        }
    }
}

/// Offer the Response of a verified session.
#[implements("FR-007-AC-11", "FR-006-AC-9")]
fn finished(view: &mut View<'_, '_>, session: &Session) -> FlowResult<Screen> {
    let response = workflow::response(session)?;
    let summary = workflow::summary(session);
    let mut signed = screens::session_screen(&summary, None);
    signed.sections.splice(
        0..0,
        screens::request_summary(response.request().statement()),
    );
    signed.sections.insert(
        0,
        Section::Text(
            "Verified locally. The requester decides whether to accept the response.".into(),
        ),
    );
    let write = view.pick_from(
        ScreenKind::Session,
        "Signed and verified",
        signed.sections.clone(),
        vec![
            ("Save response for requester".to_owned(), true),
            ("Finish".to_owned(), false),
        ],
    );
    match write {
        Ok(true) => {}
        Ok(false) | Err(FlowError::Back) => return Ok(signed),
        Err(other) => return Err(other),
    }
    let path = match view.ask(
        "Save response to",
        "Choose a new file to return to the requester.",
    ) {
        Ok(path) => path,
        Err(FlowError::Back) => return Ok(signed),
        Err(other) => return Err(other),
    };
    view.progress("Writing the verified Response…", || {
        FreshOutput::reserve(Path::new(&path))?.write(&response)
    })?;
    let mut sections = screens::request_summary(response.request().statement());
    sections.push(field("Output", path));
    Ok(screens::result(
        "Response written",
        sections,
        "Return the file to your requester.",
    ))
}
